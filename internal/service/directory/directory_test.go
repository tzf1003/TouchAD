package directory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/domain"
	"github.com/tzf1003/touchad/internal/session"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const (
	baseDN   = "DC=lab,DC=test"
	schemaNC = "CN=Schema,CN=Configuration,DC=lab,DC=test"
	configNC = "CN=Configuration," + baseDN
	laps     = "ms-Mcs-AdmPwd"
	lapsVal  = "S3cr3t-LAPS-value!"
)

// fakeConn 只用于单测：内存里的条目集合，按页返回。
type fakeConn struct {
	mu       sync.Mutex
	users    []ldapx.Entry          // 基底下的用户（SearchPage 返回）
	byDN     map[string]ldapx.Entry // Search(Base) 返回
	schema   []ldapx.Entry
	dead     atomic.Bool
	failConf atomic.Bool // 机密属性集查询（searchFlags 位匹配）返回错误
	breakAt  int         // >0：第 n 次 SearchPage 起返回连接错误
	pages    int
	reqs     []ldapx.PageRequest
	// 写操作：按调用顺序记录（"add|dn"、"modify|dn"、"delete|dn"、"deletetree|dn"、"moddn|dn|rdn|sup"）。
	writes   []string
	writeErr error       // 非空：所有写操作返回它
	insecure atomic.Bool // true：Secure() 返回 false（明文连接）
	changes  [][]ldapx.Change
	// afterWrite 非空：每次写成功后（锁外）调用，参数是该次写的记录；用来模拟「第 n 条写完时写模式到期」等时序。
	afterWrite func(op string)
	// sent 记录每次写请求「发出那一刻」的属性值深拷贝（"属性名" → 值），因为 LDIF 导入会在写完后清零口令值，事后看 changes 只会是零。
	sent []map[string][]string
	// addRejectsExisting：Add 遇到 DN 上已有对象时返回 entry_exists（真实目录的行为）。
	addRejectsExisting bool
	// configNC 非空：RootDSE 报告的 Configuration 命名上下文（只有需要它的用例设置）。
	configNC string
	// rangeHook 非空：Search 先交给它，handled=true 时直接用它的结果（模拟 AD 的范围检索分段，只有导出续取的用例设置）。
	rangeHook func(r ldapx.SearchRequest) (ents []ldapx.Entry, handled bool)
	// chainErr 非空：嵌套成员链查询（LDAP_MATCHING_RULE_IN_CHAIN）返回它，用于模拟查询失败或超时。
	chainErr error
	// chainQueries 统计嵌套成员链查询次数（断言「同一预览里同一个组只查一次」）。
	chainQueries int
	// chainPad 非零：链查询结果额外追加这么多域内占位行（用于构造结果过长的截断场景）。
	chainPad int
	// chainSizeLimit 非零：链查询模拟服务器大小上限，只返回前这么多行，并带 SizeLimited 标记（与 ldapx 对 sizeLimitExceeded 的处理一致）。
	chainSizeLimit int
}

func (c *fakeConn) recordWrite(op string) error {
	c.mu.Lock()
	if c.writeErr != nil {
		c.mu.Unlock()
		return c.writeErr
	}
	c.writes = append(c.writes, op)
	hook := c.afterWrite
	c.mu.Unlock()
	if hook != nil {
		hook(op)
	}
	return nil
}

func (c *fakeConn) Add(_ context.Context, dn string, at []ldapx.NewAttr) error {
	m := map[string][]string{}
	for _, a := range at {
		m[strings.ToLower(a.Name)] = append([]string(nil), cloneStrs(a.Vals)...)
	}
	c.mu.Lock()
	c.sent = append(c.sent, m)
	exists := false
	for k := range c.byDN {
		if ldapx.SameDN(k, dn) { // 目录按 DN 语义比较（大小写不敏感）；写入路径会把 DN 规范化成小写
			exists = true
			break
		}
	}
	c.mu.Unlock()
	if c.addRejectsExisting && exists {
		return &goldap.Error{ResultCode: goldap.LDAPResultEntryAlreadyExists}
	}
	if err := c.recordWrite("add|" + dn); err != nil {
		return err
	}
	// 新建成功后对象留在目录里（与真实目录一致）：写后读回才能拿到 uSNChanged，LDIF 批内后面的记录才能确认这个对象。
	if !exists {
		attrs := map[string][]string{"uSNChanged": {"1"}}
		for _, a := range at {
			attrs[a.Name] = cloneStrs(a.Vals)
		}
		c.mu.Lock()
		c.byDN[dn] = ldapx.Entry{DN: dn, Attributes: attrs}
		c.mu.Unlock()
	}
	return nil
}

func cloneStrs(in []string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = string(append([]byte(nil), v...))
	}
	return out
}
func (c *fakeConn) Modify(_ context.Context, dn string, ch []ldapx.Change) error {
	m := map[string][]string{}
	for _, x := range ch {
		m[strings.ToLower(x.Attr)] = append(m[strings.ToLower(x.Attr)], cloneStrs(x.Vals)...)
	}
	c.mu.Lock()
	c.changes = append(c.changes, ch)
	c.sent = append(c.sent, m)
	c.mu.Unlock()
	return c.recordWrite("modify|" + dn)
}
func (c *fakeConn) Delete(_ context.Context, dn string) error { return c.recordWrite("delete|" + dn) }
func (c *fakeConn) DeleteTree(_ context.Context, dn string) error {
	return c.recordWrite("deletetree|" + dn)
}
func (c *fakeConn) ModifyDN(_ context.Context, dn, rdn, sup string, _ bool) error {
	if err := c.recordWrite("moddn|" + dn + "|" + rdn + "|" + sup); err != nil {
		return err
	}
	newParent := sup
	if newParent == "" { // 改名：留在原来的容器里
		newParent = dnParent(dn)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.moveLocked(dn, rdn+","+newParent)
	return nil
}

// moveLocked 模拟改名/移动：条目按新 DN 存放，指向它的 member/memberOf 链接跟着改写（与 AD 的反向链接一致），
// 之后的嵌套链查询才能从新位置找到它的父组。调用方持有 c.mu。条目可能已被 advanceOnWrite 等钩子先挪走，
// 所以链接改写不以是否还能找到旧条目为前提。
func (c *fakeConn) moveLocked(oldDN, newDN string) {
	for k, e := range c.byDN {
		if ldapx.SameDN(k, oldDN) {
			delete(c.byDN, k)
			e.DN = newDN
			c.byDN[newDN] = e
			break
		}
	}
	for _, e := range c.byDN {
		for _, attr := range []string{"member", "memberOf"} {
			vals := e.Attributes[attr]
			for i, v := range vals {
				if ldapx.SameDN(v, oldDN) {
					vals[i] = newDN
				}
			}
		}
	}
}

// dnParent 返回去掉第一个 RDN 之后的父 DN；测试里的 DN 不含转义逗号。
func dnParent(dn string) string {
	if i := strings.Index(dn, ","); i >= 0 {
		return dn[i+1:]
	}
	return ""
}

func (c *fakeConn) RootDSE(context.Context) (ldapx.RootDSE, error) {
	return ldapx.RootDSE{DefaultNamingContext: baseDN, SchemaNamingContext: schemaNC, ConfigurationNamingContext: c.configNC}, nil
}

func (c *fakeConn) Search(ctx context.Context, r ldapx.SearchRequest) ([]ldapx.Entry, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.dead.Load() {
		return nil, io.EOF
	}
	if c.rangeHook != nil {
		if ents, handled := c.rangeHook(r); handled {
			return ents, nil
		}
	}
	if e, ok := c.byDN[r.BaseDN]; ok {
		return []ldapx.Entry{e}, nil
	}
	for dn, e := range c.byDN { // DN 比较忽略大小写（与真实服务器一致）
		if ldapx.SameDN(dn, r.BaseDN) {
			return []ldapx.Entry{e}, nil
		}
	}
	return nil, nil
}

func (c *fakeConn) SearchPage(ctx context.Context, r ldapx.PageRequest) (ldapx.PageResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return ldapx.PageResult{}, err
	}
	if c.dead.Load() {
		return ldapx.PageResult{}, io.EOF
	}
	if strings.Contains(r.Filter, inChainRule) && r.BaseDN == baseDN {
		return c.chainSearch(r)
	}
	c.reqs = append(c.reqs, r)
	c.pages++
	if c.breakAt > 0 && c.pages >= c.breakAt {
		c.dead.Store(true)
		return ldapx.PageResult{}, io.EOF
	}
	src := c.users
	if r.BaseDN == schemaNC {
		src = c.schema
		if strings.Contains(r.Filter, "1.2.840.113556.1.4.803:=128") { // 只要机密位的属性
			if c.failConf.Load() {
				return ldapx.PageResult{}, errors.New("schema 查询失败")
			}
			var f []ldapx.Entry
			for _, e := range c.schema {
				if n, _ := strconv.Atoi(e.Attributes["searchFlags"][0]); n&0x80 != 0 {
					f = append(f, e)
				}
			}
			src = f
		}
		if i := strings.Index(r.Filter, "(attributeID="); i >= 0 { // 按 OID 解析属性名
			oid := strings.TrimSuffix(r.Filter[i+len("(attributeID="):], ")")
			oid = oid[:strings.IndexByte(oid, ')')]
			var f []ldapx.Entry
			for _, e := range c.schema {
				if v := e.Attributes["attributeID"]; len(v) > 0 && v[0] == oid {
					f = append(f, e)
				}
			}
			src = f
		}
	}
	if r.PageSize <= 0 {
		return ldapx.PageResult{Done: true}, nil
	}
	from := 0
	if len(r.Cookie) > 0 {
		from, _ = strconv.Atoi(string(r.Cookie))
	}
	to := from + r.PageSize
	if to >= len(src) {
		return ldapx.PageResult{Entries: src[from:], Done: true}, nil
	}
	return ldapx.PageResult{Entries: src[from:to], Cookie: []byte(strconv.Itoa(to))}, nil
}

func (c *fakeConn) Alive() bool  { return !c.dead.Load() }
func (c *fakeConn) Secure() bool { return !c.insecure.Load() }
func (c *fakeConn) Close() error { c.dead.Store(true); return nil }

type fakeOpener struct {
	mu    sync.Mutex
	opens int
	next  func() *fakeConn
	fp    string
}

func (o *fakeOpener) Open(_ context.Context, _ access.Actor, _ string) (domain.Opened, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.opens++
	c := o.next()
	r, _ := c.RootDSE(context.Background())
	return domain.Opened{Conn: c, Server: "dc1", Secure: true, Root: r}, nil
}

func (o *fakeOpener) Fingerprint(context.Context, string) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.fp, nil
}

type confirm struct {
	answer bool
	n      int
	during func()                  // 非空时在回答前执行：模拟确认框挂着期间状态变化
	last   access.ConfirmRequest   // 最近一次收到的确认请求（供断言确认框里写了什么）
	all    []access.ConfirmRequest // 按顺序收到的全部确认请求（两级确认时有两条）
}

func (c *confirm) Confirm(_ context.Context, req access.ConfirmRequest) (bool, error) {
	c.n++
	c.last = req
	c.all = append(c.all, req)
	if c.during != nil {
		c.during()
	}
	return c.answer, nil
}

type env struct {
	g    *access.Guard
	svc  *Service
	op   *fakeOpener
	rec  *audit.Recorder
	aud  *flakyAudit
	conf *confirm
	conn *fakeConn
	stat []Status
	adv  func(time.Duration)
}

var local = access.Local("tester")

func mkUsers(n int) []ldapx.Entry {
	out := make([]ldapx.Entry, n)
	for i := range out {
		out[i] = ldapx.Entry{DN: fmt.Sprintf("CN=u%05d,OU=Corp,%s", i, baseDN), Attributes: map[string][]string{
			"cn": {fmt.Sprintf("u%05d", i)}, "objectClass": {"top", "user"}}}
	}
	return out
}

func setup(t *testing.T, users int) *env {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	flaky := &flakyAudit{AuditRepo: db.Audit()}
	rec := audit.New(flaky)
	g := access.NewGuard(db, rec, nil, nil)
	conf := &confirm{answer: true}
	g.SetConfirmer(conf)
	sid := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xf4, 1, 0, 0}
	conn := &fakeConn{users: mkUsers(users), byDN: map[string]ldapx.Entry{
		"CN=pc1,OU=Corp," + baseDN: {DN: "CN=pc1,OU=Corp," + baseDN, Attributes: map[string][]string{
			"cn": {"pc1"}, laps: {lapsVal}, "objectSid": {string(sid)}, "userAccountControl": {"514"}, "msDS-ManagedPassword": {"\x01\x02"}, "secretish": {"conf-value"},
		}},
	}, schema: []ldapx.Entry{
		{DN: "CN=secretish," + schemaNC, Attributes: map[string][]string{"lDAPDisplayName": {"secretish"}, "attributeID": {"1.2.3.4.5"}, "searchFlags": {"128"}, "attributeSyntax": {"2.5.5.12"}, "isSingleValued": {"TRUE"}}},
		{DN: "CN=msSFU30Password," + schemaNC, Attributes: map[string][]string{"lDAPDisplayName": {"msSFU30Password"}, "attributeID": {"1.2.840.113556.1.6.18.1.337"}, "searchFlags": {"0"}, "attributeSyntax": {"2.5.5.12"}, "isSingleValued": {"TRUE"}}},
		{DN: "CN=cn," + schemaNC, Attributes: map[string][]string{"lDAPDisplayName": {"cn"}, "attributeID": {"2.5.4.3"}, "searchFlags": {"1"}, "attributeSyntax": {"2.5.5.12"}, "isSingleValued": {"TRUE"}}},
		{DN: "CN=cn-old," + schemaNC, Attributes: map[string][]string{"lDAPDisplayName": {"cn"}, "searchFlags": {"1"}, "attributeSyntax": {"2.5.5.12"}, "isSingleValued": {"TRUE"}}},
	}}
	op := &fakeOpener{fp: "v1"}
	op.next = func() *fakeConn { // 每次 Open 给一个新连接（共享数据），旧连接被回收后不能复用
		if op.opens == 1 {
			return conn
		}
		return &fakeConn{users: conn.users, byDN: conn.byDN, schema: conn.schema}
	}
	clock := time.Now()
	g.SetClock(func() time.Time { return clock })
	e := &env{g: g, svc: New(g, op, time.Minute), op: op, rec: rec, aud: flaky, conf: conf, conn: conn, adv: func(d time.Duration) { clock = clock.Add(d) }}
	e.svc.SetNotify(func(s Status) { e.stat = append(e.stat, s) })
	t.Cleanup(e.svc.Close)
	return e
}

func (e *env) audits(t *testing.T) []store.AuditRecord {
	t.Helper()
	rs, _, err := e.rec.List(context.Background(), store.AuditFilter{}, store.Page{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestSearchPagesAndTruncates(t *testing.T) {
	e := setup(t, 1200)
	ctx := context.Background()
	pg, err := e.svc.Search(ctx, local, SearchRequest{DomainID: "d1", BaseDN: "OU=Corp," + baseDN, Scope: ScopeOne, PageSize: 500, Filter: "(objectClass=user)"})
	if err != nil {
		t.Fatal(err)
	}
	if len(pg.Entries) != 500 || pg.Done || pg.Cursor == "" || pg.Returned != 500 {
		t.Fatalf("第一页异常: %d done=%v cursor=%q returned=%d", len(pg.Entries), pg.Done, pg.Cursor, pg.Returned)
	}
	seen := map[string]bool{}
	for _, en := range pg.Entries {
		seen[en.DN] = true
	}
	total := len(pg.Entries)
	for !pg.Done {
		pg, err = e.svc.Search(ctx, local, SearchRequest{DomainID: "d1", Cursor: pg.Cursor, PageSize: 500})
		if err != nil {
			t.Fatal(err)
		}
		for _, en := range pg.Entries {
			if seen[en.DN] {
				t.Fatalf("重复条目 %s", en.DN)
			}
			seen[en.DN] = true
		}
		total += len(pg.Entries)
	}
	if total != 1200 || pg.Truncated {
		t.Fatalf("总数 %d truncated=%v", total, pg.Truncated)
	}
	if e.op.opens != 1 {
		t.Fatalf("连接应复用，实际 Open %d 次", e.op.opens)
	}

	// 总量上限：截断并带标志，游标被释放。
	pg, err = e.svc.Search(ctx, local, SearchRequest{DomainID: "d1", BaseDN: baseDN, PageSize: 500, MaxResults: 700})
	if err != nil {
		t.Fatal(err)
	}
	pg, err = e.svc.Search(ctx, local, SearchRequest{DomainID: "d1", Cursor: pg.Cursor})
	if err != nil {
		t.Fatal(err)
	}
	if !pg.Done || !pg.Truncated || pg.Returned != 700 || len(pg.Entries) != 200 {
		t.Fatalf("上限截断异常: %+v", pg)
	}
	if _, err = e.svc.Search(ctx, local, SearchRequest{DomainID: "d1", Cursor: "gone"}); err == nil {
		t.Fatal("过期游标应报错")
	}
}

func TestSearchRejectsBadFilterWithoutRequest(t *testing.T) {
	e := setup(t, 10)
	before := len(e.conn.reqs)
	_, err := e.svc.Search(context.Background(), local, SearchRequest{DomainID: "d1", Filter: "(cn=a"})
	if err == nil || !strings.Contains(err.Error(), "") {
		t.Fatal("非法过滤器应报错")
	}
	if len(e.conn.reqs) != before || e.op.opens != 0 {
		t.Fatal("非法过滤器不应发出任何请求或建立连接")
	}
	chk := e.svc.ValidateFilter("d1", "(&(cn=a)(ms-Mcs-AdmPwd=*))")
	if !chk.OK || len(chk.Sensitive) != 1 || chk.Reads == "" {
		t.Fatalf("ValidateFilter: %+v", chk)
	}
	if chk = e.svc.ValidateFilter("d1", "(cn=a"); chk.OK || chk.Issue == nil || chk.Issue.Pos != 5 {
		t.Fatalf("语法错误应带位置: %+v", chk)
	}
}

func TestSensitiveMaskedEverywhere(t *testing.T) {
	e := setup(t, 1)
	ctx := context.Background()
	dn := "CN=pc1,OU=Corp," + baseDN
	r, err := e.svc.ReadEntry(ctx, local, "d1", dn, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sawLaps, sawGMSA, sawConf bool
	for _, a := range r.Entry.Attributes {
		for _, v := range a.Values {
			if strings.Contains(v.Raw+v.Display, lapsVal) || strings.Contains(v.Raw+v.Display, "conf-value") {
				t.Fatalf("敏感值泄露: %s", a.Name)
			}
		}
		switch a.Name {
		case laps:
			sawLaps = a.Masked && a.Values[0].Display == MaskText
		case "msDS-ManagedPassword":
			sawGMSA = a.Masked
		case "secretish":
			sawConf = a.Masked // 来自架构 searchFlags 0x80
		}
	}
	if !sawLaps || !sawGMSA {
		t.Fatalf("LAPS/gMSA 应被屏蔽: %+v", r.Entry.Attributes)
	}
	if !sawConf {
		// 架构需先加载；Schema 调用后 CONFIDENTIAL 属性才进入清单。
		if _, err = e.svc.Schema(ctx, local, "d1"); err != nil {
			t.Fatal(err)
		}
		r, _ = e.svc.ReadEntry(ctx, local, "d1", dn, nil)
		for _, a := range r.Entry.Attributes {
			if a.Name == "secretish" && !a.Masked {
				t.Fatal("架构 CONFIDENTIAL 属性应被屏蔽")
			}
		}
	}
	// 解码：objectSid 与 UAC。
	for _, a := range r.Entry.Attributes {
		if a.Name == "objectSid" && a.Values[0].Display != "S-1-5-21-1-2-3-500" {
			t.Fatalf("SID 解码 = %q", a.Values[0].Display)
		}
	}
	// 审计里不得出现值。
	for _, rec := range e.audits(t) {
		b := fmt.Sprintf("%+v", rec)
		if strings.Contains(b, lapsVal) || strings.Contains(b, "conf-value") {
			t.Fatalf("审计含敏感值: %s", b)
		}
	}
}

func TestSensitiveFilterRejectedForMCP(t *testing.T) {
	e := setup(t, 5)
	mcp := access.MCP("claude")
	_, err := e.svc.Search(context.Background(), mcp, SearchRequest{DomainID: "d1", Filter: "(ms-Mcs-AdmPwd=a*)"})
	var de *access.DeniedError
	if !errors.As(err, &de) || de.Code != CodeSensitiveQuery {
		t.Fatalf("应被拒绝: %v", err)
	}
	for _, r := range e.conn.reqs {
		if r.BaseDN != schemaNC {
			t.Fatalf("被拒绝的搜索不应对目录发出查询: %+v", r)
		}
	}
	var logged bool
	for _, r := range e.audits(t) {
		if r.Action == access.ActDirectoryRead && r.Actor == string(mcp) && r.Result != "allowed" && r.Result != "ok" {
			logged = true
		}
	}
	if !logged {
		t.Fatal("拒绝应写审计")
	}
	// 本地操作者可以搜索，但走敏感读取动作并留痕（只记属性名）。
	if _, err = e.svc.Search(context.Background(), local, SearchRequest{DomainID: "d1", Filter: "(ms-Mcs-AdmPwd=*)"}); err != nil {
		t.Fatal(err)
	}
	var sens bool
	for _, r := range e.audits(t) {
		if r.Action == access.ActDirectoryReadSensitive {
			sens = true
		}
	}
	if !sens {
		t.Fatal("敏感属性搜索应写 directory.read_sensitive 审计")
	}
}

func TestReadSecretNeedsConfirmAndAudits(t *testing.T) {
	e := setup(t, 1)
	ctx := context.Background()
	dn := "CN=pc1,OU=Corp," + baseDN
	e.conf.answer = false
	if _, err := e.svc.ReadSecret(ctx, local, "d1", dn, laps); err == nil {
		t.Fatal("取消确认应拒绝")
	}
	e.conf.answer = true
	e.adv(time.Hour) // 越过取消后的冷却
	s, err := e.svc.ReadSecret(ctx, local, "d1", dn, laps)
	if err != nil || len(s.Values) != 1 || s.Values[0].Raw != lapsVal {
		t.Fatalf("ReadSecret = %+v, %v", s, err)
	}
	if e.conf.n != 2 {
		t.Fatalf("两次都应弹确认框: %d", e.conf.n)
	}
	if _, err = e.svc.ReadSecret(ctx, access.MCP("c"), "d1", dn, laps); err == nil {
		t.Fatal("MCP 不得读取明文")
	}
	if _, err = e.svc.ReadSecret(ctx, local, "d1", dn, "cn"); err == nil {
		t.Fatal("非敏感属性不走 ReadSecret")
	}
	for _, rec := range e.audits(t) {
		if strings.Contains(fmt.Sprintf("%+v", rec), lapsVal) {
			t.Fatal("审计不得含明文")
		}
	}
}

func TestReconnectAfterServerDrop(t *testing.T) {
	e := setup(t, 100)
	ctx := context.Background()
	first := e.conn
	pg, err := e.svc.Search(ctx, local, SearchRequest{DomainID: "d1", Scope: ScopeOne, PageSize: 10})
	if err != nil || len(pg.Entries) != 10 {
		t.Fatal(err)
	}
	// 服务器掉线：第二个连接可用。
	first.dead.Store(true)
	// 已有游标因连接重建而失效，带明确错误。
	if _, err = e.svc.Search(ctx, local, SearchRequest{DomainID: "d1", Cursor: pg.Cursor}); err == nil {
		t.Fatal("连接断开后旧游标应失效")
	}
	// 新的读取自动重连。
	if _, err = e.svc.ReadEntry(ctx, local, "d1", "CN=pc1,OU=Corp,"+baseDN, nil); err != nil {
		t.Fatalf("应自动重连: %v", err)
	}
	if e.op.opens != 2 {
		t.Fatalf("Open 次数 = %d", e.op.opens)
	}
	var sawDegraded, sawConnected bool
	for _, s := range e.stat {
		sawDegraded = sawDegraded || s.State == session.StateDegraded
		sawConnected = sawConnected || s.State == session.StateConnected
	}
	if !sawDegraded || !sawConnected {
		t.Fatalf("应发出 degraded/connected 状态事件: %+v", e.stat)
	}
}

func TestFingerprintChangeRecycles(t *testing.T) {
	e := setup(t, 3)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, local, "d1"); err != nil {
		t.Fatal(err)
	}
	e.op.fp = "v2"
	if _, err := e.svc.Connect(ctx, local, "d1"); err != nil {
		t.Fatal(err)
	}
	if e.op.opens != 2 {
		t.Fatalf("凭据/配置变更后应重建连接: %d", e.op.opens)
	}
}

func TestSearchCancelKeepsConnection(t *testing.T) {
	e := setup(t, 10)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.svc.Search(ctx, local, SearchRequest{DomainID: "d1"}); err == nil {
		t.Fatal("已取消的 ctx 应报错")
	}
	if _, err := e.svc.Search(context.Background(), local, SearchRequest{DomainID: "d1"}); err != nil {
		t.Fatal(err)
	}
}

// flakyAudit 让指定阶段（decision/outcome）的审计写入失败，用来测「审计写不进去」时的行为。
type flakyAudit struct {
	store.AuditRepo
	failPhase string
}

func (f *flakyAudit) AppendChained(ctx context.Context, build func(prev *store.AuditRecord) (store.AuditRecord, error)) (store.AuditRecord, error) {
	return f.AuditRepo.AppendChained(ctx, func(prev *store.AuditRecord) (store.AuditRecord, error) {
		r, err := build(prev)
		if err == nil && f.failPhase != "" && r.Phase == f.failPhase {
			return r, errors.New("audit disk full")
		}
		return r, err
	})
}
