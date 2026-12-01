package asset

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/service/directory"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

var local = access.Local("tester")

// fakeComputer 是假目录里的一个计算机对象（仅 _test.go 使用：产品代码里走真实的 directory.Service）。
type fakeComputer struct {
	guid, dn, name, dns, os, osVer string
	usn                            int64
	when                           time.Time
	uac                            uint32
	logon                          *time.Time
}

type fakeDir struct {
	mu        sync.Mutex
	objs      map[string]*fakeComputer // by guid
	server    string
	pageSize  int
	truncate  bool
	filters   []string
	failAfter int // >0：第 N 次 Search 起返回错误
	calls     int
	usn       int64
}

func newFakeDir() *fakeDir {
	return &fakeDir{objs: map[string]*fakeComputer{}, server: "dc1.corp.example", pageSize: 2}
}

func (f *fakeDir) put(c fakeComputer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c.uac == 0 {
		c.uac = 4096
	}
	cc := c
	f.objs[c.guid] = &cc
}

func (f *fakeDir) nextUSN() int64 { f.usn++; return 1000 + f.usn }

func (f *fakeDir) del(guid string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.objs, guid)
}

func attr(name string, vals ...string) directory.Attr {
	a := directory.Attr{Name: name}
	for _, v := range vals {
		a.Values = append(a.Values, adattr.Value{Raw: v, Display: v})
	}
	return a
}

var (
	usnRe  = regexp.MustCompile(`uSNChanged>=(\d+)`)
	whenRe = regexp.MustCompile(`whenChanged>=(\d{14})`)
)

func (f *fakeDir) Info(string) directory.ConnInfo { return directory.ConnInfo{Server: f.server} }

func (f *fakeDir) Search(_ context.Context, _ access.Actor, req directory.SearchRequest) (directory.Page, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.failAfter > 0 && f.calls >= f.failAfter {
		return directory.Page{}, fmt.Errorf("连接中断")
	}
	if req.Cursor == "" {
		f.filters = append(f.filters, req.Filter)
	}
	var all []*fakeComputer
	for _, c := range f.objs {
		all = append(all, c)
	}
	// 稳定顺序。
	for i := range all {
		for j := i + 1; j < len(all); j++ {
			if all[j].dn < all[i].dn {
				all[i], all[j] = all[j], all[i]
			}
		}
	}
	var sel []*fakeComputer
	for _, c := range all {
		if m := usnRe.FindStringSubmatch(req.Filter); m != nil {
			n, _ := strconv.ParseInt(m[1], 10, 64)
			if c.usn < n {
				continue
			}
		}
		if m := whenRe.FindStringSubmatch(req.Filter); m != nil {
			t, _ := time.Parse("20060102150405", m[1])
			if c.when.Before(t) {
				continue
			}
		}
		sel = append(sel, c)
	}
	start := 0
	if req.Cursor != "" {
		start, _ = strconv.Atoi(req.Cursor)
	}
	end := start + f.pageSize
	done := false
	if end >= len(sel) {
		end, done = len(sel), true
	}
	pg := directory.Page{Done: done, Truncated: f.truncate}
	if !done {
		pg.Cursor = strconv.Itoa(end)
	}
	for _, c := range sel[start:end] {
		guidAttr := directory.Attr{Name: "objectGUID", Values: []adattr.Value{{Raw: c.guid, Display: strings.ToUpper(c.guid), Kind: adattr.KindGUID}}}
		e := directory.Entry{DN: c.dn, Attributes: []directory.Attr{guidAttr}}
		if len(req.Attributes) != 1 {
			e.Attributes = append(e.Attributes, attr("objectClass", "top", "computer"), attr("name", c.name), attr("dNSHostName", c.dns),
				attr("operatingSystem", c.os), attr("operatingSystemVersion", c.osVer), attr("userAccountControl", strconv.Itoa(int(c.uac))),
				attr("uSNChanged", strconv.FormatInt(c.usn, 10)), attr("whenChanged", c.when.UTC().Format("20060102150405.0Z")))
			if c.logon != nil {
				e.Attributes = append(e.Attributes, attr("lastLogonTimestamp", c.logon.UTC().Format(time.RFC3339)))
			}
		}
		pg.Entries = append(pg.Entries, e)
	}
	return pg, nil
}

type env struct {
	svc  *Service
	db   store.Store
	rec  *audit.Recorder
	dir  *fakeDir
	dom  store.Domain
	now  time.Time
	tick int64
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	dir := newFakeDir()
	e := &env{db: db, rec: rec, dir: dir, now: time.Date(2026, 5, 1, 8, 0, 0, 0, time.UTC)}
	e.svc = New(db, access.NewGuard(db, rec, nil, nil), dir)
	e.svc.now = func() time.Time { e.now = e.now.Add(time.Minute); return e.now }
	dom := store.Domain{ID: store.NewID(), ProjectID: store.DefaultProjectID, Name: "corp", DNSName: "corp.example", BaseDN: "DC=corp,DC=example",
		Servers: []store.Server{{Host: "dc1.corp.example"}}, Port: 636, Transport: "ldaps", AuthType: "simple", TimeoutSec: 10,
		CreatedAt: store.Now(), UpdatedAt: store.Now()}
	if err := db.Domains().Create(context.Background(), dom); err != nil {
		t.Fatal(err)
	}
	e.dom = dom
	return e
}

func (e *env) computer(host, guid, ou string) fakeComputer {
	e.tick++
	return fakeComputer{guid: guid, dn: "CN=" + host + "," + ou, name: host, dns: strings.ToLower(host) + ".corp.example", os: "Windows 11 Pro",
		osVer: "10.0 (22631)", usn: e.dir.nextUSN(), when: e.now.Add(time.Duration(e.tick) * time.Second)}
}

func ctx() context.Context { return context.Background() }

func mustSync(t *testing.T, e *env, full bool) SyncResult {
	t.Helper()
	r, err := e.svc.Sync(ctx(), local, e.dom.ID, SyncOptions{Full: full}, nil)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	return r
}

func byHost(t *testing.T, e *env, host string) Asset {
	t.Helper()
	res, err := e.svc.List(ctx(), local, ListRequest{Filter: Filter{Query: host}})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range res.Items {
		if strings.EqualFold(a.Hostname, host) {
			return a
		}
	}
	t.Fatalf("找不到资产 %s（%d 条）", host, len(res.Items))
	return Asset{}
}

func TestSyncAddModifyDeleteRestore(t *testing.T) {
	e := newEnv(t)
	ou := "OU=Workstations,OU=Corp,DC=corp,DC=example"
	e.dir.put(e.computer("WS01", "aaaaaaaa-0000-0000-0000-000000000001", ou))
	e.dir.put(e.computer("WS02", "aaaaaaaa-0000-0000-0000-000000000002", ou))
	e.dir.put(e.computer("SRV01", "aaaaaaaa-0000-0000-0000-000000000003", "OU=Servers,OU=Corp,DC=corp,DC=example"))

	r := mustSync(t, e, false)
	if r.Mode != "full" || r.Added != 3 || r.Total != 3 || r.MarkedDeleted != 0 {
		t.Fatalf("首次同步应全量新增 3 个: %+v", r)
	}
	a := byHost(t, e, "WS01")
	if a.Source != "ldap" || a.Directory == nil || a.Directory.State != "present" || a.Probe != nil || a.Authorization != "unauthorized" {
		t.Fatalf("目录对象与在线维度要分开、默认未授权: %+v", a)
	}
	if a.ObjectGUID != "aaaaaaaa-0000-0000-0000-000000000001" || a.FQDN != "ws01.corp.example" || a.DomainName != "corp.example" || a.OU != ou {
		t.Fatalf("字段映射: %+v", a)
	}
	if a.FieldSources["os"].Source != "ldap" || a.FieldSources["os"].At == "" {
		t.Fatalf("字段来源与更新时间: %+v", a.FieldSources)
	}

	// 台账自己的字段（备注/标签/收藏/IP）不被同步覆盖。
	if _, err := e.svc.SetNote(ctx(), local, a.ID, "财务部"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetTags(ctx(), local, a.ID, []string{"财务", "重要"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetFavorite(ctx(), local, a.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Update(ctx(), local, a.ID, ManualInput{Hostname: a.Hostname, FQDN: a.FQDN, OS: a.OS, OSVersion: a.OSVersion, OU: a.OU, DomainName: a.DomainName, IP: "10.0.0.5", Note: "财务部", Tags: []string{"财务", "重要"}}); err != nil {
		t.Fatalf("目录对象允许只改 IP: %v", err)
	}

	// 修改：WS01 换了系统版本，并被移到别的 OU（GUID 不变）；新增 WS03；删除 WS02。
	c := *e.dir.objs["aaaaaaaa-0000-0000-0000-000000000001"]
	c.osVer, c.os = "10.0 (26100)", "Windows 11 Enterprise"
	c.dn, c.usn, c.when = "CN=WS01,OU=Lab,DC=corp,DC=example", e.dir.nextUSN(), e.now.Add(time.Hour)
	e.dir.put(c)
	e.dir.put(e.computer("WS03", "aaaaaaaa-0000-0000-0000-000000000004", ou))
	e.dir.del("aaaaaaaa-0000-0000-0000-000000000002")

	r = mustSync(t, e, false)
	if r.Mode != "incremental" || r.Added != 1 || r.Updated != 1 || r.MarkedDeleted != 1 || r.Total != 4 {
		t.Fatalf("增量应识别 +1 ~1 -1: %+v", r)
	}
	if f := e.dir.filters[len(e.dir.filters)-1]; !strings.Contains(f, "uSNChanged>=") {
		t.Fatalf("同一台域控应按 uSNChanged 增量: %q", f)
	}
	w1 := byHost(t, e, "WS01")
	if w1.OS != "Windows 11 Enterprise" || w1.OU != "OU=Lab,DC=corp,DC=example" || w1.ID != a.ID {
		t.Fatalf("按 GUID 认出被移动的对象并更新: %+v", w1)
	}
	if w1.Note != "财务部" || w1.IP != "10.0.0.5" || !w1.Favorite || len(w1.Tags) != 2 {
		t.Fatalf("同步不应动台账自己的字段: %+v", w1)
	}
	w2 := byHost(t, e, "WS02")
	if w2.Directory.State != "deleted" || w2.Directory.DeletedAt == "" {
		t.Fatalf("消失的对象标记为目录中已删除，而不是删掉资产: %+v", w2.Directory)
	}
	if got := mustList(t, e, Filter{DirState: "deleted"}); len(got) != 1 || got[0].Hostname != "WS02" {
		t.Fatalf("按目录状态筛选: %+v", got)
	}

	// 对象还原（回收站还原 GUID 不变）。
	c2 := e.computer("WS02", "aaaaaaaa-0000-0000-0000-000000000002", ou)
	e.dir.put(c2)
	r = mustSync(t, e, false)
	if r.Restored != 1 || r.MarkedDeleted != 0 {
		t.Fatalf("还原: %+v", r)
	}
	if byHost(t, e, "WS02").Directory.State != "present" {
		t.Fatal("还原后应是 present")
	}

	// 无变更：增量不读任何对象。
	r = mustSync(t, e, false)
	if r.Mode != "incremental" || r.Added+r.Updated+r.MarkedDeleted+r.Restored != 0 {
		t.Fatalf("无变更: %+v", r)
	}
	// 换了域控：退回 whenChanged（带重叠）。
	e.dir.server = "dc2.corp.example"
	mustSync(t, e, false)
	if f := e.dir.filters[len(e.dir.filters)-1]; !strings.Contains(f, "whenChanged>=") {
		t.Fatalf("换域控应按 whenChanged: %q", f)
	}
	st, err := e.svc.SyncStatus(ctx(), local, e.dom.ID)
	if err != nil || !st.Synced || st.Result == nil {
		t.Fatalf("SyncStatus: %+v %v", st, err)
	}
}

func mustList(t *testing.T, e *env, f Filter) []Asset {
	t.Helper()
	res, err := e.svc.List(ctx(), local, ListRequest{Filter: f, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return res.Items
}

func TestSyncAdoptsManualAndKeepsLDAPOwnership(t *testing.T) {
	e := newEnv(t)
	m, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "ws01", IP: "10.1.1.1", Note: "手工先登记", Tags: []string{"实验"}})
	if err != nil {
		t.Fatal(err)
	}
	e.dir.put(e.computer("WS01", "bbbbbbbb-0000-0000-0000-000000000001", "OU=A,DC=corp,DC=example"))
	r := mustSync(t, e, false)
	if r.Adopted != 1 || r.Added != 0 {
		t.Fatalf("同名手工设备应被认领而不是重复新建: %+v", r)
	}
	a := byHost(t, e, "WS01")
	if a.ID != m.ID || a.Source != "ldap" || a.IP != "10.1.1.1" || a.Note != "手工先登记" || len(a.Tags) != 1 {
		t.Fatalf("认领保留台账字段: %+v", a)
	}
	// 目录对象不能被手工改字段、不能删除。
	if _, err := e.svc.Update(ctx(), local, a.ID, ManualInput{Hostname: "ws01", OS: "其他", IP: "10.1.1.1"}); errs.Code(err) != CodeLDAPOwnedField {
		t.Fatalf("目录拥有的字段不可手改: %v", err)
	}
	if err := e.svc.Delete(ctx(), local, a.ID); errs.Code(err) != CodeNotManual {
		t.Fatalf("目录对象不可删除: %v", err)
	}
}

func TestSyncTruncatedDoesNotMarkDeleted(t *testing.T) {
	e := newEnv(t)
	e.dir.put(e.computer("WS01", "cccccccc-0000-0000-0000-000000000001", "OU=A,DC=corp,DC=example"))
	e.dir.put(e.computer("WS02", "cccccccc-0000-0000-0000-000000000002", "OU=A,DC=corp,DC=example"))
	mustSync(t, e, false)
	e.dir.del("cccccccc-0000-0000-0000-000000000002")
	e.dir.truncate = true
	r := mustSync(t, e, false)
	if !r.Partial || r.MarkedDeleted != 0 || len(r.Warnings) == 0 {
		t.Fatalf("截断时不得标记消失: %+v", r)
	}
	if byHost(t, e, "WS02").Directory.State != "present" {
		t.Fatal("截断不应改状态")
	}
	e.dir.truncate = false
	if r = mustSync(t, e, false); r.MarkedDeleted != 1 {
		t.Fatalf("恢复正常后应标记: %+v", r)
	}
}

func TestSyncErrorsAndGuard(t *testing.T) {
	e := newEnv(t)
	e.dir.put(e.computer("WS01", "dddddddd-0000-0000-0000-000000000001", "OU=A,DC=corp,DC=example"))
	if _, err := e.svc.Sync(ctx(), local, "nope", SyncOptions{}, nil); errs.Code(err) != errs.CodeNotFound {
		t.Fatalf("未知域: %v", err)
	}
	e.dir.failAfter = 1
	if _, err := e.svc.Sync(ctx(), local, e.dom.ID, SyncOptions{}, nil); err == nil {
		t.Fatal("目录出错应传出")
	}
	if got := mustList(t, e, Filter{}); len(got) != 0 {
		t.Fatalf("失败的同步不应落库: %+v", got)
	}
	e.dir.failAfter = 0
	// 并发同步被拒绝。
	if !e.svc.acquire(e.dom.ID) {
		t.Fatal("acquire")
	}
	if _, err := e.svc.Sync(ctx(), local, e.dom.ID, SyncOptions{}, nil); errs.Code(err) != CodeSyncRunning {
		t.Fatalf("同一域同时只允许一个同步: %v", err)
	}
	e.svc.release(e.dom.ID)
	// 审计：判定 + 结果两段。
	mustSync(t, e, false)
	rs, _, err := e.rec.List(ctx(), store.AuditFilter{}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var n int
	for _, r := range rs {
		if r.Action == access.ActAssetSync {
			n++
		}
	}
	if n < 2 {
		t.Fatalf("同步应有判定与结果两段审计，得到 %d 条", n)
	}
}

func TestManualCRUDValidation(t *testing.T) {
	e := newEnv(t)
	a, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "Laptop-01", IP: "192.168.1.9", OS: "Ubuntu 24.04", Tags: []string{"外部", "外部", "笔记本"}})
	if err != nil {
		t.Fatal(err)
	}
	if a.Source != "manual" || a.Directory != nil || a.Probe != nil || len(a.Tags) != 2 || a.FieldSources["os"].Source != "manual" || a.Authorization != "unauthorized" {
		t.Fatalf("手工设备: %+v", a)
	}
	for name, c := range map[string]struct {
		in   ManualInput
		code string
	}{
		"空主机名": {ManualInput{Hostname: ""}, CodeBadHostname},
		"含空格":  {ManualInput{Hostname: "a b"}, CodeBadHostname},
		"含分号":  {ManualInput{Hostname: "a;b"}, CodeBadHostname},
		"坏IP":  {ManualInput{Hostname: "x", IP: "300.1.1.1"}, CodeBadIP},
		"长备注":  {ManualInput{Hostname: "x", Note: strings.Repeat("长", maxNoteRunes+1)}, CodeNoteTooLong},
		"长标签":  {ManualInput{Hostname: "x", Tags: []string{strings.Repeat("a", maxTagRunes+1)}}, CodeBadTag},
		"逗号标签": {ManualInput{Hostname: "x", Tags: []string{"a,b"}}, CodeBadTag},
		"同名":   {ManualInput{Hostname: "laptop-01"}, CodeHostnameTaken},
		"过长OS": {ManualInput{Hostname: "x", OS: strings.Repeat("a", maxFieldLen+1)}, CodeFieldTooLong},
		"标签过多": {ManualInput{Hostname: "x", Tags: manyTags(maxTags + 1)}, CodeTooManyTags},
		"控制字符": {ManualInput{Hostname: "x", OS: "a\x00b"}, CodeFieldTooLong},
	} {
		if _, err := e.svc.Create(ctx(), local, c.in); errs.Code(err) != c.code {
			t.Errorf("%s: 期望 %s，得到 %v", name, c.code, err)
		}
	}
	u, err := e.svc.Update(ctx(), local, a.ID, ManualInput{Hostname: "Laptop-01", IP: "192.168.1.10", OS: "Ubuntu 24.04", Note: "忽略", Tags: []string{"忽略"}})
	if err != nil || u.IP != "192.168.1.10" || len(u.Tags) != 2 || u.Note != "" { // Update 不动标签与备注（走 SetTags / SetNote）
		t.Fatalf("Update: %+v %v", u, err)
	}
	if _, err := e.svc.Get(ctx(), local, "missing"); errs.Code(err) != errs.CodeNotFound {
		t.Fatalf("Get 不存在: %v", err)
	}
	if err := e.svc.Delete(ctx(), local, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Get(ctx(), local, a.ID); errs.Code(err) != errs.CodeNotFound {
		t.Fatalf("删除后: %v", err)
	}
}

func manyTags(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("t%d", i)
	}
	return out
}

func TestListFilterSortGroupFavorite(t *testing.T) {
	e := newEnv(t)
	ouW, ouS := "OU=Workstations,DC=corp,DC=example", "OU=Servers,DC=corp,DC=example"
	e.dir.put(e.computer("WS01", "eeeeeeee-0000-0000-0000-000000000001", ouW))
	s := e.computer("SRV01", "eeeeeeee-0000-0000-0000-000000000002", ouS)
	s.os = "Windows Server 2022"
	e.dir.put(s)
	mustSync(t, e, false)
	m, _ := e.svc.Create(ctx(), local, ManualInput{Hostname: "nas", IP: "10.0.0.50", OS: "Linux", Tags: []string{"存储"}, Note: "机房 B"})
	ws := byHost(t, e, "WS01")
	if _, err := e.svc.SetTags(ctx(), local, ws.ID, []string{"财务"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetFavorite(ctx(), local, m.ID, true); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		f    Filter
		want []string
	}{
		"全部":     {Filter{}, []string{"nas", "SRV01", "WS01"}},
		"关键字":    {Filter{Query: "srv"}, []string{"SRV01"}},
		"备注搜索":   {Filter{Query: "机房"}, []string{"nas"}},
		"IP搜索":   {Filter{Query: "10.0.0.5"}, []string{"nas"}},
		"标签搜索":   {Filter{Query: "财务"}, []string{"WS01"}},
		"仅收藏":    {Filter{FavoriteOnly: true}, []string{"nas"}},
		"来源":     {Filter{Source: "manual"}, []string{"nas"}},
		"无域":     {Filter{NoDomain: true}, []string{"nas"}},
		"域":      {Filter{DomainID: e.dom.ID}, []string{"SRV01", "WS01"}},
		"OU":     {Filter{OU: ouS}, []string{"SRV01"}},
		"系统":     {Filter{OS: "server"}, []string{"SRV01"}},
		"标签":     {Filter{Tag: "存储"}, []string{"nas"}},
		"从未探测":   {Filter{Online: "unknown"}, []string{"nas", "SRV01", "WS01"}},
		"在线":     {Filter{Online: "online"}, nil},
		"LIKE通配": {Filter{Query: "%"}, nil},
	}
	for name, c := range cases {
		var got []string
		for _, a := range mustList(t, e, c.f) {
			got = append(got, a.Hostname)
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: 期望 %v，得到 %v", name, c.want, got)
		}
	}
	if _, err := e.svc.List(ctx(), local, ListRequest{Filter: Filter{Source: "bogus"}}); errs.Code(err) != CodeBadFilter {
		t.Fatalf("非法筛选值: %v", err)
	}
	res, _ := e.svc.List(ctx(), local, ListRequest{Sort: "hostname", Desc: true, Limit: 2})
	if res.Total != 3 || len(res.Items) != 2 || res.Items[0].Hostname != "WS01" {
		t.Fatalf("排序与分页: %+v", res)
	}
	// 分组视图。
	for by, want := range map[string]string{
		"domain": "corp.example:2,:1",
		"ou":     ":1,OU=Servers,DC=corp,DC=example:1,OU=Workstations,DC=corp,DC=example:1",
		"os":     "Linux:1,Windows 11 Pro:1,Windows Server 2022:1",
		"tag":    "存储:1,财务:1,:1",
	} {
		gs, err := e.svc.Groups(ctx(), local, by, Filter{})
		if err != nil {
			t.Fatalf("%s: %v", by, err)
		}
		var parts []string
		for _, g := range gs {
			parts = append(parts, fmt.Sprintf("%s:%d", g.Key, g.Count))
		}
		got := strings.Join(parts, ",")
		if by == "ou" || by == "domain" || by == "tag" {
			// 空键排最后；这里只核对计数集合。
			if !sameSet(got, want) {
				t.Errorf("分组 %s: 期望 %s，得到 %s", by, want, got)
			}
			continue
		}
		if got != want {
			t.Errorf("分组 %s: 期望 %s，得到 %s", by, want, got)
		}
	}
	if _, err := e.svc.Groups(ctx(), local, "weird", Filter{}); errs.Code(err) != CodeBadGroup {
		t.Fatalf("未知分组: %v", err)
	}
}

func sameSet(a, b string) bool {
	x, y := map[string]bool{}, map[string]bool{}
	for _, s := range strings.Split(a, ",") {
		x[s] = true
	}
	for _, s := range strings.Split(b, ",") {
		y[s] = true
	}
	if len(x) != len(y) {
		return false
	}
	for k := range x {
		if !y[k] {
			return false
		}
	}
	return true
}

func TestProbeDimensionStaysSeparate(t *testing.T) {
	e := newEnv(t)
	a, _ := e.svc.Create(ctx(), local, ManualInput{Hostname: "box"})
	on := true
	if err := e.db.Assets().AppendProbe(ctx(), store.AssetProbe{ID: store.NewID(), ProjectID: store.DefaultProjectID, AssetID: a.ID, ProbedAt: store.Now(), Online: &on, Detail: []byte(`{"ports":[445]}`)}); err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.Get(ctx(), local, a.ID)
	if got.Probe == nil || got.Probe.Online == nil || !*got.Probe.Online || got.Directory != nil {
		t.Fatalf("在线探测是独立维度: %+v", got)
	}
	if l := mustList(t, e, Filter{Online: "online"}); len(l) != 1 {
		t.Fatalf("按在线筛选: %+v", l)
	}
}

func TestWritesAreAuditedWithoutNoteText(t *testing.T) {
	e := newEnv(t)
	a, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "box"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetNote(ctx(), local, a.ID, "借给小王"); err != nil {
		t.Fatal(err)
	}
	rs, _, _ := e.rec.List(ctx(), store.AuditFilter{}, store.Page{Limit: 100})
	if len(rs) == 0 {
		t.Fatal("应有审计")
	}
	for _, r := range rs {
		if strings.Contains(string(r.Detail), "借给") {
			t.Fatalf("审计里不应出现备注原文: %s", r.Detail)
		}
	}
}

// 台账只改本地数据库、不碰目录，因此与「保存的查询」一样不受全局只读模式限制（默认就是只读）；
// 但每次写入、同步、导入仍然落审计。
func TestLedgerWritesWorkInGlobalReadOnlyMode(t *testing.T) {
	e := newEnv(t) // 未开写模式：Guard 默认只读
	if _, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "ro01"}); err != nil {
		t.Fatalf("只读模式下台账写入应允许: %v", err)
	}
	e.dir.put(e.computer("WS01", "aaaaaaaa-0000-0000-0000-000000000009", "OU=A,DC=corp,DC=example"))
	if _, err := e.svc.Sync(ctx(), local, e.dom.ID, SyncOptions{}, nil); err != nil {
		t.Fatalf("同步: %v", err)
	}
	recs, _, err := e.db.Audit().List(ctx(), store.AuditFilter{}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) < 4 {
		t.Fatalf("写入与同步都应有判定+结果两段审计，实际 %d 条", len(recs))
	}
}
