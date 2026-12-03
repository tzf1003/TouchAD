package storetest

import (
	"errors"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/store"
)

func newAsset(projectID, domainID, host string) store.Asset {
	now := store.Now()
	return store.Asset{
		ID: store.NewID(), ProjectID: projectID, Source: store.AssetSourceManual, DomainID: domainID, Hostname: host,
		Authorization: store.AuthUnauthorized, FieldMeta: map[string]store.FieldMeta{"hostname": {Source: store.FieldSourceManual, At: now}},
		CreatedAt: now, UpdatedAt: now,
	}
}

func newLDAPAsset(projectID, domainID, host, guid, ou string) store.Asset {
	a := newAsset(projectID, domainID, host)
	a.Source = store.AssetSourceLDAP
	a.ObjectGUID = guid
	a.OU = ou
	a.DN = "CN=" + host + "," + ou
	a.DirState = store.DirStatePresent
	return a
}

func mustDomain(t *testing.T, s store.Store, name string) store.Domain {
	t.Helper()
	d := newDomain(name, "")
	if err := s.Domains().Create(ctx(), d); err != nil {
		t.Fatal(err)
	}
	return d
}

func testAssetsCRUD(t *testing.T, s store.Store) {
	d := mustDomain(t, s, "lab")
	now := store.Now()
	a := newLDAPAsset(store.DefaultProjectID, d.ID, "WS01", "11111111-1111-1111-1111-111111111111", "OU=Corp,DC=lab")
	a.DomainName = "lab.test"
	a.LastLogon = &now
	a.DirEnabled = true
	a.DirUSN = "1234"
	if err := s.Assets().Create(ctx(), a); err != nil {
		t.Fatal(err)
	}
	g, err := s.Assets().Get(ctx(), store.DefaultProjectID, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if g.Hostname != "WS01" || g.DomainID != d.ID || g.Authorization != store.AuthUnauthorized || g.DirState != store.DirStatePresent ||
		!g.DirEnabled || g.LastLogon == nil || g.DirUSN != "1234" || g.FieldMeta["hostname"].Source != store.FieldSourceManual ||
		g.Tags == nil || g.Favorite || g.Probe != nil {
		t.Fatalf("读回不一致: %+v", g)
	}
	// 同域同 GUID 重复 → 冲突；换一个 GUID 没问题。
	dup := newLDAPAsset(store.DefaultProjectID, d.ID, "WS01B", a.ObjectGUID, "OU=Corp,DC=lab")
	if err := s.Assets().Create(ctx(), dup); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("同 GUID 应 ErrConflict: %v", err)
	}
	// 手工设备主机名在项目内不区分大小写唯一。
	m := newAsset(store.DefaultProjectID, "", "printer-01")
	if err := s.Assets().Create(ctx(), m); err != nil {
		t.Fatal(err)
	}
	if err := s.Assets().Create(ctx(), newAsset(store.DefaultProjectID, "", "PRINTER-01")); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("手工主机名重复应 ErrConflict: %v", err)
	}
	// 目录对象与手工设备可以同名；FindByHostname 优先返回手工的。
	same := newAsset(store.DefaultProjectID, "", "ws01")
	if err := s.Assets().Create(ctx(), same); err != nil {
		t.Fatal(err)
	}
	if f, err := s.Assets().FindByHostname(ctx(), store.DefaultProjectID, "WS01"); err != nil || f.ID != same.ID {
		t.Fatalf("FindByHostname 应优先手工: %+v %v", f, err)
	}
	if _, err := s.Assets().FindByHostname(ctx(), store.DefaultProjectID, "nobody"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if f, err := s.Assets().FindByGUID(ctx(), store.DefaultProjectID, d.ID, a.ObjectGUID); err != nil || f.ID != a.ID {
		t.Fatalf("FindByGUID: %+v %v", f, err)
	}
	if _, err := s.Assets().FindByGUID(ctx(), store.DefaultProjectID, d.ID, ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("空 GUID 应 ErrNotFound: %v", err)
	}
	// 更新：标记目录中已删除，不删资产；created_at 不变。
	del := time.Now().UTC()
	g.DirState = store.DirStateDeleted
	g.DirDeletedAt = &del
	g.OS = "Windows 11"
	g.UpdatedAt = store.Now().Add(time.Second)
	if err := s.Assets().UpdateDirectory(ctx(), g); err != nil {
		t.Fatal(err)
	}
	u, _ := s.Assets().Get(ctx(), store.DefaultProjectID, a.ID)
	if u.DirState != store.DirStateDeleted || u.DirDeletedAt == nil || u.OS != "Windows 11" || !u.CreatedAt.Equal(a.CreatedAt) {
		t.Fatalf("更新未生效: %+v", u)
	}
	byDom, err := s.Assets().ListByDomain(ctx(), store.DefaultProjectID, d.ID, "")
	if err != nil || len(byDom) != 1 || byDom[0].ID != a.ID {
		t.Fatalf("ListByDomain 只含目录同步建出的资产: %+v %v", byDom, err)
	}
	// 域被删除：资产保留，域引用置空，域名留在 domain_name。
	if err := s.Domains().Delete(ctx(), d.ID); err != nil {
		t.Fatal(err)
	}
	k, err := s.Assets().Get(ctx(), store.DefaultProjectID, a.ID)
	if err != nil || k.DomainID != "" || k.DomainName != "lab.test" {
		t.Fatalf("域删除后资产应保留: %+v %v", k, err)
	}
	// 孤儿（domain_id 为空）可按域名找回；不给域名则不返回。
	if o, err := s.Assets().ListByDomain(ctx(), store.DefaultProjectID, "new-domain-id", "LAB.test"); err != nil || len(o) != 1 || o[0].ID != a.ID {
		t.Fatalf("按域名找回孤儿资产: %+v %v", o, err)
	}
	if o, _ := s.Assets().ListByDomain(ctx(), store.DefaultProjectID, "new-domain-id", ""); len(o) != 0 {
		t.Fatalf("没有域名不应返回孤儿: %+v", o)
	}
	if err := s.Assets().Delete(ctx(), store.DefaultProjectID, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Assets().Delete(ctx(), store.DefaultProjectID, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.Assets().UpdateDirectory(ctx(), g); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("更新不存在的资产应 ErrNotFound: %v", err)
	}
}

func testAssetsTagsFavNote(t *testing.T, s store.Store) {
	a := newAsset(store.DefaultProjectID, "", "host1")
	if err := s.Assets().Create(ctx(), a); err != nil {
		t.Fatal(err)
	}
	if err := s.Assets().SetTags(ctx(), store.DefaultProjectID, a.ID, []string{"prod", "Web", "web"}); err != nil {
		t.Fatal(err)
	}
	g, _ := s.Assets().Get(ctx(), store.DefaultProjectID, a.ID)
	if len(g.Tags) != 2 || g.Tags[0] != "prod" || g.Tags[1] != "Web" {
		t.Fatalf("标签应去重（不区分大小写）并按字典序: %v", g.Tags)
	}
	if err := s.Assets().SetTags(ctx(), store.DefaultProjectID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	if g, _ = s.Assets().Get(ctx(), store.DefaultProjectID, a.ID); len(g.Tags) != 0 || g.Tags == nil {
		t.Fatalf("清空标签应得到空切片: %#v", g.Tags)
	}
	if err := s.Assets().SetTags(ctx(), store.DefaultProjectID, "nope", []string{"x"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}

	at := store.Now()
	if err := s.Assets().SetFavorite(ctx(), store.DefaultProjectID, a.ID, true, at); err != nil {
		t.Fatal(err)
	}
	if err := s.Assets().SetFavorite(ctx(), store.DefaultProjectID, a.ID, true, at); err != nil {
		t.Fatalf("重复收藏应幂等: %v", err)
	}
	if g, _ = s.Assets().Get(ctx(), store.DefaultProjectID, a.ID); !g.Favorite {
		t.Fatal("应已收藏")
	}
	if err := s.Assets().SetFavorite(ctx(), store.DefaultProjectID, a.ID, false, at); err != nil {
		t.Fatal(err)
	}
	if g, _ = s.Assets().Get(ctx(), store.DefaultProjectID, a.ID); g.Favorite {
		t.Fatal("应已取消收藏")
	}
	if err := s.Assets().SetFavorite(ctx(), store.DefaultProjectID, "nope", true, at); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}

	if err := s.Assets().SetNote(ctx(), store.DefaultProjectID, a.ID, "机房 B 列 3 号机", at); err != nil {
		t.Fatal(err)
	}
	g, _ = s.Assets().Get(ctx(), store.DefaultProjectID, a.ID)
	if g.Note != "机房 B 列 3 号机" || g.FieldMeta["note"].Source != store.FieldSourceManual || g.FieldMeta["hostname"].Source != store.FieldSourceManual {
		t.Fatalf("备注应写入并标注来源，且不破坏其他字段来源: %+v", g)
	}
	if err := s.Assets().SetNote(ctx(), store.DefaultProjectID, "nope", "x", at); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	// 删除资产连带标签与收藏。
	_ = s.Assets().SetTags(ctx(), store.DefaultProjectID, a.ID, []string{"x"})
	_ = s.Assets().SetFavorite(ctx(), store.DefaultProjectID, a.ID, true, at)
	if err := s.Assets().Delete(ctx(), store.DefaultProjectID, a.ID); err != nil {
		t.Fatal(err)
	}
	if l, n, _ := s.Assets().List(ctx(), store.DefaultProjectID, store.AssetFilter{Tag: "x"}, store.AssetSort{}, store.Page{}); n != 0 || len(l) != 0 {
		t.Fatalf("删除后不应再按标签找到: %v", l)
	}
}

func testAssetsListFilters(t *testing.T, s store.Store) {
	d := mustDomain(t, s, "lab")
	pid := store.DefaultProjectID
	mk := func(a store.Asset) store.Asset {
		if err := s.Assets().Create(ctx(), a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	ws := newLDAPAsset(pid, d.ID, "WS01", "00000000-0000-0000-0000-000000000001", "OU=Workstations,OU=Corp,DC=lab,DC=test")
	ws.OS, ws.FQDN, ws.IP = "Windows 11 Pro", "ws01.lab.test", "10.0.0.11"
	ws.DomainName = "lab.test"
	srv := newLDAPAsset(pid, d.ID, "SRV01", "00000000-0000-0000-0000-000000000002", "OU=Servers,OU=Corp,DC=lab,DC=test")
	srv.OS, srv.FQDN, srv.IP = "Windows Server 2022", "srv01.lab.test", "10.0.0.20"
	srv.DomainName = "lab.test"
	gone := newLDAPAsset(pid, d.ID, "OLD01", "00000000-0000-0000-0000-000000000003", "OU=Servers,OU=Corp,DC=lab,DC=test")
	gone.DirState = store.DirStateDeleted
	gone.DomainName = "lab.test"
	nas := newAsset(pid, "", "nas_01")
	nas.OS, nas.IP, nas.Note = "Linux", "10.0.0.50", "100% 备份机"
	ws, srv, gone, nas = mk(ws), mk(srv), mk(gone), mk(nas)
	_ = s.Assets().SetTags(ctx(), pid, ws.ID, []string{"办公"})
	_ = s.Assets().SetTags(ctx(), pid, srv.ID, []string{"生产", "办公"})
	_ = s.Assets().SetFavorite(ctx(), pid, srv.ID, true, store.Now())

	list := func(f store.AssetFilter, sort store.AssetSort, p store.Page) ([]string, int) {
		t.Helper()
		as, n, err := s.Assets().List(ctx(), pid, f, sort, p)
		if err != nil {
			t.Fatalf("List(%+v): %v", f, err)
		}
		var names []string
		for _, a := range as {
			names = append(names, a.Hostname)
		}
		return names, n
	}
	eq := func(got []string, want ...string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("got %v want %v", got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("got %v want %v", got, want)
			}
		}
	}
	all, n := list(store.AssetFilter{}, store.AssetSort{}, store.Page{})
	eq(all, "nas_01", "OLD01", "SRV01", "WS01")
	if n != 4 {
		t.Fatal(n)
	}
	// 搜索：主机名/FQDN/IP/备注/标签；LIKE 通配符按字面匹配。
	for q, want := range map[string][]string{
		"ws01": {"WS01"}, "SRV01.LAB": {"SRV01"}, "10.0.0.5": {"nas_01"}, "备份": {"nas_01"}, "生产": {"SRV01"}, "办公": {"SRV01", "WS01"},
		"100%": {"nas_01"}, "_": {"nas_01"}, "%": {"nas_01"}, "no-such": nil,
	} {
		got, _ := list(store.AssetFilter{Query: q}, store.AssetSort{}, store.Page{})
		eq(got, want...)
	}
	got, _ := list(store.AssetFilter{DomainID: d.ID}, store.AssetSort{}, store.Page{})
	eq(got, "OLD01", "SRV01", "WS01")
	got, _ = list(store.AssetFilter{NoDomain: true}, store.AssetSort{}, store.Page{})
	eq(got, "nas_01")
	got, _ = list(store.AssetFilter{OU: "ou=servers,ou=corp,dc=lab,dc=test"}, store.AssetSort{}, store.Page{})
	eq(got, "OLD01", "SRV01")
	got, _ = list(store.AssetFilter{OU: "OU=Corp,DC=lab,DC=test"}, store.AssetSort{}, store.Page{})
	eq(got, "OLD01", "SRV01", "WS01")
	got, _ = list(store.AssetFilter{OU: "OU=Servers"}, store.AssetSort{}, store.Page{})
	eq(got) // 不是后缀 DN，不应匹配
	got, _ = list(store.AssetFilter{OS: "server"}, store.AssetSort{}, store.Page{})
	eq(got, "SRV01")
	got, _ = list(store.AssetFilter{Tag: "办公"}, store.AssetSort{}, store.Page{})
	eq(got, "SRV01", "WS01")
	got, _ = list(store.AssetFilter{FavoriteOnly: true}, store.AssetSort{}, store.Page{})
	eq(got, "SRV01")
	got, _ = list(store.AssetFilter{Source: store.AssetSourceManual}, store.AssetSort{}, store.Page{})
	eq(got, "nas_01")
	got, _ = list(store.AssetFilter{DirState: store.DirStateDeleted}, store.AssetSort{}, store.Page{})
	eq(got, "OLD01")
	got, _ = list(store.AssetFilter{Authorization: store.AuthAuthorized}, store.AssetSort{}, store.Page{})
	eq(got)
	// 排序 + 分页：total 是过滤后的总数。
	got, n = list(store.AssetFilter{}, store.AssetSort{Field: "hostname", Desc: true}, store.Page{Limit: 2, Offset: 1})
	eq(got, "SRV01", "OLD01")
	if n != 4 {
		t.Fatalf("total=%d", n)
	}
	got, _ = list(store.AssetFilter{}, store.AssetSort{Field: "favorite", Desc: true}, store.Page{Limit: 1})
	eq(got, "SRV01")
	// 未知排序字段回落到主机名，不拼接进 SQL。
	got, _ = list(store.AssetFilter{}, store.AssetSort{Field: "hostname; DROP TABLE assets"}, store.Page{})
	eq(got, "nas_01", "OLD01", "SRV01", "WS01")
	// 列表项带标签与收藏。
	as, _, _ := s.Assets().List(ctx(), pid, store.AssetFilter{Query: "srv01"}, store.AssetSort{}, store.Page{})
	if len(as) != 1 || !as[0].Favorite || len(as[0].Tags) != 2 {
		t.Fatalf("列表项应带标签与收藏: %+v", as)
	}
}

func testAssetsGroups(t *testing.T, s store.Store) {
	d := mustDomain(t, s, "lab")
	pid := store.DefaultProjectID
	a := newLDAPAsset(pid, d.ID, "A", "00000000-0000-0000-0000-00000000000a", "OU=X,DC=lab")
	a.OS, a.DomainName = "Windows 11", "lab.test"
	b := newLDAPAsset(pid, d.ID, "B", "00000000-0000-0000-0000-00000000000b", "OU=X,DC=lab")
	b.OS, b.DomainName = "windows 11", "lab.test"
	c := newAsset(pid, "", "C")
	for _, x := range []store.Asset{a, b, c} {
		if err := s.Assets().Create(ctx(), x); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Assets().SetTags(ctx(), pid, a.ID, []string{"t1", "t2"})
	_ = s.Assets().SetTags(ctx(), pid, b.ID, []string{"t1"})
	counts := func(by string, f store.AssetFilter) map[string]int {
		t.Helper()
		gs, err := s.Assets().Groups(ctx(), pid, f, by)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]int{}
		for _, g := range gs {
			m[g.Key] += g.Count
		}
		return m
	}
	eqm := func(got map[string]int, want map[string]int) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("got %v want %v", got, want)
		}
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("got %v want %v", got, want)
			}
		}
	}
	eqm(counts("domain", store.AssetFilter{}), map[string]int{"lab.test": 2, "": 1})
	eqm(counts("ou", store.AssetFilter{}), map[string]int{"OU=X,DC=lab": 2, "": 1})
	eqm(counts("os", store.AssetFilter{}), map[string]int{"Windows 11": 2, "": 1}) // 不区分大小写合并
	eqm(counts("tag", store.AssetFilter{}), map[string]int{"t1": 2, "t2": 1, "": 1})
	eqm(counts("domain", store.AssetFilter{Tag: "t2"}), map[string]int{"lab.test": 1})
	gs, _ := s.Assets().Groups(ctx(), pid, store.AssetFilter{}, "domain")
	if len(gs) != 2 || gs[len(gs)-1].Key != "" {
		t.Fatalf("「未设置」应排在最后: %+v", gs)
	}
	if _, err := s.Assets().Groups(ctx(), pid, store.AssetFilter{}, "x; drop"); err == nil {
		t.Fatal("未知分组方式应报错")
	}
}

func testAssetsProbes(t *testing.T, s store.Store) {
	pid := store.DefaultProjectID
	a := newAsset(pid, "", "h")
	b := newAsset(pid, "", "i")
	for _, x := range []store.Asset{a, b} {
		if err := s.Assets().Create(ctx(), x); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Assets().LatestProbe(ctx(), pid, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("从未探测应 ErrNotFound: %v", err)
	}
	yes, no := true, false
	t0 := time.Now().UTC().Truncate(time.Millisecond)
	p1 := store.AssetProbe{ID: store.NewID(), ProjectID: pid, AssetID: a.ID, ProbedAt: t0, Online: &yes, Detail: []byte(`{"ports":[445]}`)}
	p2 := store.AssetProbe{ID: store.NewID(), ProjectID: pid, AssetID: a.ID, ProbedAt: t0.Add(time.Minute), Online: &no}
	for _, p := range []store.AssetProbe{p1, p2} {
		if err := s.Assets().AppendProbe(ctx(), p); err != nil {
			t.Fatal(err)
		}
	}
	l, err := s.Assets().LatestProbe(ctx(), pid, a.ID)
	if err != nil || l.ID != p2.ID || l.Online == nil || *l.Online {
		t.Fatalf("最近一条应是离线: %+v %v", l, err)
	}
	g, _ := s.Assets().Get(ctx(), pid, a.ID)
	if g.Probe == nil || g.Probe.ID != p2.ID {
		t.Fatalf("Get 应带最近探测: %+v", g.Probe)
	}
	// 在线维度筛选：从未探测的是「未知」，不是「离线」。
	names := func(f store.AssetFilter) []string {
		as, _, err := s.Assets().List(ctx(), pid, f, store.AssetSort{}, store.Page{})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, x := range as {
			out = append(out, x.Hostname)
		}
		return out
	}
	if got := names(store.AssetFilter{Online: "offline"}); len(got) != 1 || got[0] != "h" {
		t.Fatalf("offline: %v", got)
	}
	if got := names(store.AssetFilter{Online: "online"}); len(got) != 0 {
		t.Fatalf("online: %v", got)
	}
	if got := names(store.AssetFilter{Online: "unknown"}); len(got) != 1 || got[0] != "i" {
		t.Fatalf("unknown: %v", got)
	}
	// 判断不出来（Online=nil）也算未知，并且保留 detail。
	if err := s.Assets().AppendProbe(ctx(), store.AssetProbe{ID: store.NewID(), ProjectID: pid, AssetID: b.ID, ProbedAt: t0, Online: nil}); err != nil {
		t.Fatal(err)
	}
	if got := names(store.AssetFilter{Online: "unknown"}); len(got) != 1 || got[0] != "i" {
		t.Fatalf("unknown(nil probe): %v", got)
	}
	if lp, _ := s.Assets().LatestProbe(ctx(), pid, b.ID); lp.Online != nil || string(lp.Detail) != "{}" {
		t.Fatalf("%+v", lp)
	}
	// 资产不存在 / 不属于该项目：不能追加。
	if err := s.Assets().AppendProbe(ctx(), store.AssetProbe{ID: store.NewID(), ProjectID: pid, AssetID: "nope", ProbedAt: t0}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

func testAssetsProjectIsolation(t *testing.T, s store.Store) {
	other := store.Project{ID: "p-other", Name: "另一个项目", CreatedAt: store.Now()}
	if err := s.Projects().Create(ctx(), other); err != nil {
		t.Fatal(err)
	}
	if err := s.Projects().Create(ctx(), other); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("重复项目应 ErrConflict: %v", err)
	}
	mine := newAsset(store.DefaultProjectID, "", "same-name")
	theirs := newAsset(other.ID, "", "same-name") // 不同项目允许同名手工设备
	for _, a := range []store.Asset{mine, theirs} {
		if err := s.Assets().Create(ctx(), a); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Assets().SetTags(ctx(), other.ID, theirs.ID, []string{"secret-tag"})
	_ = s.Assets().SetFavorite(ctx(), other.ID, theirs.ID, true, store.Now())

	// 列表/计数/分组/搜索都看不到对方。
	as, n, err := s.Assets().List(ctx(), store.DefaultProjectID, store.AssetFilter{}, store.AssetSort{}, store.Page{})
	if err != nil || n != 1 || len(as) != 1 || as[0].ID != mine.ID {
		t.Fatalf("默认项目只能看到自己的: %+v n=%d %v", as, n, err)
	}
	if as, n, _ := s.Assets().List(ctx(), store.DefaultProjectID, store.AssetFilter{Tag: "secret-tag"}, store.AssetSort{}, store.Page{}); n != 0 || len(as) != 0 {
		t.Fatalf("不应按对方的标签找到: %+v", as)
	}
	if as, _, _ := s.Assets().List(ctx(), store.DefaultProjectID, store.AssetFilter{FavoriteOnly: true}, store.AssetSort{}, store.Page{}); len(as) != 0 {
		t.Fatalf("不应看到对方的收藏: %+v", as)
	}
	if gs, _ := s.Assets().Groups(ctx(), store.DefaultProjectID, store.AssetFilter{}, "tag"); len(gs) != 1 || gs[0].Key != "" {
		t.Fatalf("分组不应出现对方的标签: %+v", gs)
	}
	// 逐个方法：用对方项目的 ID 一律表现为不存在，且不改动对方数据。
	r := s.Assets()
	pid := store.DefaultProjectID
	if _, err := r.Get(ctx(), pid, theirs.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 Get: %v", err)
	}
	up := theirs
	up.ProjectID = pid
	up.OS = "hijacked"
	if err := r.UpdateManual(ctx(), up); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 Update: %v", err)
	}
	if err := r.SetTags(ctx(), pid, theirs.ID, []string{"x"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 SetTags: %v", err)
	}
	if err := r.SetNote(ctx(), pid, theirs.ID, "x", store.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 SetNote: %v", err)
	}
	if err := r.SetFavorite(ctx(), pid, theirs.ID, false, store.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 SetFavorite: %v", err)
	}
	if err := r.Delete(ctx(), pid, theirs.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 Delete: %v", err)
	}
	if _, err := r.LatestProbe(ctx(), pid, theirs.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 LatestProbe: %v", err)
	}
	if err := r.AppendProbe(ctx(), store.AssetProbe{ID: store.NewID(), ProjectID: pid, AssetID: theirs.ID, ProbedAt: store.Now()}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 AppendProbe: %v", err)
	}
	if f, err := r.FindByHostname(ctx(), other.ID, "same-name"); err != nil || f.ID != theirs.ID {
		t.Fatalf("FindByHostname 按项目取: %+v %v", f, err)
	}
	g, err := r.Get(ctx(), other.ID, theirs.ID)
	if err != nil || g.OS != "" || g.Note != "" || len(g.Tags) != 1 || !g.Favorite {
		t.Fatalf("对方的数据不应被改动: %+v %v", g, err)
	}
	// 同步水位也按项目隔离。
	d := mustDomain(t, s, "lab")
	if err := r.PutSyncState(ctx(), store.AssetSyncState{ProjectID: other.ID, DomainID: d.ID, MaxUSN: 9}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetSyncState(ctx(), pid, d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 GetSyncState: %v", err)
	}
}

func testAssetsSyncState(t *testing.T, s store.Store) {
	d := mustDomain(t, s, "lab")
	pid := store.DefaultProjectID
	if _, err := s.Assets().GetSyncState(ctx(), pid, d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	w := time.Now().UTC().Truncate(time.Millisecond)
	st := store.AssetSyncState{ProjectID: pid, DomainID: d.ID, Server: "dc1", InvocationID: "invocation:abc", MaxUSN: 4096, LastSyncAt: &w, LastResult: []byte(`{"added":2}`)}
	if err := s.Assets().PutSyncState(ctx(), st); err != nil {
		t.Fatal(err)
	}
	st.MaxUSN = 8192
	st.LastFullAt = &w
	if err := s.Assets().PutSyncState(ctx(), st); err != nil {
		t.Fatalf("Put 应是 upsert: %v", err)
	}
	g, err := s.Assets().GetSyncState(ctx(), pid, d.ID)
	if err != nil || g.MaxUSN != 8192 || g.Server != "dc1" || g.InvocationID != "invocation:abc" || g.LastFullAt == nil || string(g.LastResult) != `{"added":2}` {
		t.Fatalf("%+v %v", g, err)
	}
	// 删除域，水位随之清除。
	if err := s.Domains().Delete(ctx(), d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Assets().GetSyncState(ctx(), pid, d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("域删除后水位应清除: %v", err)
	}
}

// 目录同步的列级更新：读到写回之间用户改的备注、授权、IP 不被旧快照覆盖；目录拥有的列与 field_meta 键照常更新。
func testAssetsDirectoryUpdate(t *testing.T, s store.Store) {
	d := mustDomain(t, s, "lab")
	r := s.Assets()
	a := newLDAPAsset(store.DefaultProjectID, d.ID, "WS01", "22222222-2222-2222-2222-222222222222", "OU=Corp,DC=lab")
	if err := r.Create(ctx(), a); err != nil {
		t.Fatal(err)
	}
	stale, err := r.Get(ctx(), store.DefaultProjectID, a.ID) // 同步读到的快照
	if err != nil {
		t.Fatal(err)
	}
	// 快照之后：用户改了备注（带 field_meta）、授权与 IP。
	later := stale.UpdatedAt.Add(time.Hour)
	if err := r.SetNote(ctx(), store.DefaultProjectID, a.ID, "用户备注", later); err != nil {
		t.Fatal(err)
	}
	if err := r.SetIP(ctx(), store.DefaultProjectID, a.ID, "10.0.0.5", store.FieldMeta{Source: store.FieldSourceManual, At: later}); err != nil {
		t.Fatal(err)
	}
	if err := r.SetAuthorization(ctx(), store.DefaultProjectID, a.ID, store.AuthAuthorized); err != nil {
		t.Fatal(err)
	}
	// 同步用旧快照写回目录字段。
	stale.OS, stale.OU, stale.DirUSN = "Windows 11", "OU=New,DC=lab", "99"
	stale.FieldMeta["os"] = store.FieldMeta{Source: store.FieldSourceLDAP, At: later}
	if err := r.UpdateDirectory(ctx(), stale); err != nil {
		t.Fatal(err)
	}
	got, _ := r.Get(ctx(), store.DefaultProjectID, a.ID)
	if got.OS != "Windows 11" || got.OU != "OU=New,DC=lab" || got.DirUSN != "99" || got.FieldMeta["os"].Source != store.FieldSourceLDAP {
		t.Fatalf("目录列应更新: %+v", got)
	}
	if got.Note != "用户备注" || got.Authorization != store.AuthAuthorized || got.IP != "10.0.0.5" {
		t.Fatalf("备注/授权/IP 不得被旧快照覆盖: %+v", got)
	}
	if got.FieldMeta["note"].Source != store.FieldSourceManual || got.FieldMeta["hostname"].Source != store.FieldSourceManual {
		t.Fatalf("field_meta 只合并目录键，其余保留: %+v", got.FieldMeta)
	}
	if !got.UpdatedAt.Equal(later) {
		t.Fatalf("updated_at 只能向前，不能被旧快照回退: %v != %v", got.UpdatedAt, later)
	}
	missing := stale
	missing.ID = store.NewID()
	if err := r.UpdateDirectory(ctx(), missing); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("不存在应 ErrNotFound: %v", err)
	}
	other := stale
	other.ProjectID = "other-project"
	if err := r.UpdateDirectory(ctx(), other); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("别的项目应表现为不存在: %v", err)
	}

	// 认领孤儿：只改域，授权状态由服务层在同一事务里清显式授权并重算；已有域的资产不是孤儿。
	if err := s.Domains().Delete(ctx(), d.ID); err != nil {
		t.Fatal(err)
	}
	nd := mustDomain(t, s, "lab2")
	if err := r.ClaimOrphan(ctx(), store.DefaultProjectID, a.ID, nd.ID, later.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	c, _ := r.Get(ctx(), store.DefaultProjectID, a.ID)
	if c.DomainID != nd.ID || c.Authorization != store.AuthAuthorized || c.Note != "用户备注" || c.IP != "10.0.0.5" || c.OS != "Windows 11" {
		t.Fatalf("认领应只改域，授权与其余列不动: %+v", c)
	}
	if err := r.ClaimOrphan(ctx(), store.DefaultProjectID, a.ID, nd.ID, later); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("已有域的资产不能被认领: %v", err)
	}
}
