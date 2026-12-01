//go:build integration

package directory

// 目录读取服务对 deploy/samba-ad 靶场的端到端测试：真实 LDAPS、真实分页、真实属性解码。
//
//	docker compose -f deploy/samba-ad/compose.yaml up -d --build --wait
//	go test -tags integration ./internal/service/directory/...
//
// 靶场没起来时跳过；TOUCHAD_REQUIRE_LAB=1（CI）则失败，防止静默没测。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/domain"
	"github.com/tzf1003/touchad/internal/session"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const (
	labBase   = "DC=lab,DC=touchad,DC=test"
	labAdmin  = "Administrator@lab.touchad.test"
	adminPass = "TouchAD-Lab-Admin1!" // 公开的靶场测试口令，仅用于隔离环境
	bulkOU    = "OU=P2Bulk," + labBase
	bulkCount = 5000
)

type labKS struct {
	mu sync.Mutex
	k  map[int][]byte
}

func (l *labKS) Get(v int) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if k, ok := l.k[v]; ok {
		return append([]byte(nil), k...), nil
	}
	return nil, secret.ErrKeyNotFound
}

func (l *labKS) Put(v int, k []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.k == nil {
		l.k = map[int][]byte{}
	}
	l.k[v] = append([]byte(nil), k...)
	return nil
}

// labConfirm 是可切换的确认器：默认同意，并记录每次确认请求（写操作测试据此核对确认框内容与「拒绝则不写」）。
type labConfirm struct {
	mu     sync.Mutex
	answer bool
	reqs   []access.ConfirmRequest
	during func() // 非空时在本次确认返回前调用一次（模拟「确认期间目录发生变化」），调用后自动清空
}

func (c *labConfirm) Confirm(_ context.Context, r access.ConfirmRequest) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reqs = append(c.reqs, r)
	d := c.during
	c.during = nil
	if d != nil {
		c.mu.Unlock()
		d()
		c.mu.Lock()
	}
	return c.answer, nil
}

func (c *labConfirm) set(v bool) { c.mu.Lock(); c.answer = v; c.mu.Unlock() }
func (c *labConfirm) count() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.reqs) }

func requireLab(t *testing.T) {
	t.Helper()
	c, err := net.DialTimeout("tcp", "127.0.0.1:10636", 2*time.Second)
	if err != nil {
		if os.Getenv("TOUCHAD_REQUIRE_LAB") == "1" {
			t.Fatalf("靶场不可达：%v", err)
		}
		t.Skipf("靶场未启动（%v）；见 deploy/samba-ad/README.md", err)
	}
	c.Close()
}

func labCA(t *testing.T) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "ca.pem")
	out, err := exec.Command("docker", "compose", "-f", "../../../deploy/samba-ad/compose.yaml", "cp", "dc-strict:/etc/touchad-lab/tls/ca.pem", dst).CombinedOutput()
	if err != nil {
		t.Fatalf("取靶场 CA 失败：%v\n%s", err, out)
	}
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sambaTool(t *testing.T, args ...string) string {
	t.Helper()
	full := append([]string{"compose", "-f", "../../../deploy/samba-ad/compose.yaml", "exec", "-T", "dc-strict", "samba-tool"}, args...)
	out, err := exec.Command("docker", full...).CombinedOutput()
	if err != nil {
		t.Fatalf("samba-tool %v: %v\n%s", args, err, out)
	}
	return string(out)
}

type lab struct {
	svc    *Service
	dom    *domain.Service
	domID  string
	ca     string
	admin  string // 管理员凭据 ID
	db     *sqlite.DB
	rec    *audit.Recorder
	opener *countingOpener
	g      *access.Guard
	conf   *labConfirm
}

// countingOpener 包一层域服务，记录 Open 次数。
type countingOpener struct {
	Opener
	mu    sync.Mutex
	opens int
}

func (c *countingOpener) Open(ctx context.Context, a access.Actor, id string) (domain.Opened, error) {
	c.mu.Lock()
	c.opens++
	c.mu.Unlock()
	return c.Opener.Open(ctx, a, id)
}

func (c *countingOpener) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opens
}

func newLab(t *testing.T, user, pass string, port int, host string) *lab {
	t.Helper()
	requireLab(t)
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "lab.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	accesstest.EnableWrites(t, db)
	conf := &labConfirm{answer: true}
	g.SetConfirmer(conf)
	creds := credential.New(db, g, secret.NewVault(&labKS{}))
	dom := domain.New(db, g, creds, ldapx.NetDialer{})
	op := access.Local("lab")
	ctx := context.Background()
	cred, err := creds.Create(ctx, op, credential.CreateInput{Name: user, Username: user, Secret: secret.FromString(pass)})
	if err != nil {
		t.Fatal(err)
	}
	ca := labCA(t)
	info, err := dom.Create(ctx, op, domain.Input{Name: "lab", Servers: []domain.Server{{Host: "dc1.lab.touchad.test", Addr: "127.0.0.1"}}, Port: port,
		Transport: domain.TransportLDAPS, AuthType: domain.AuthSimple, CredentialID: cred.ID, TLSCAPEM: ca, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	co := &countingOpener{Opener: dom}
	svc := New(g, co, time.Minute)
	t.Cleanup(svc.Close)
	dom.OnChange(svc.Forget)
	return &lab{svc: svc, dom: dom, domID: info.ID, ca: ca, admin: cred.ID, db: db, rec: rec, opener: co, g: g, conf: conf}
}

// ensureBulk 幂等地在 OU=P2Bulk 下创建 bulkCount 个 contact 对象（经管理员 LDAPS 连接）。
func ensureBulk(t *testing.T, ca string) int {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca))
	l, err := goldap.DialURL("ldaps://127.0.0.1:10636", goldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: "dc1.lab.touchad.test", MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.SetTimeout(60 * time.Second)
	if err := l.Bind(labAdmin, adminPass); err != nil {
		t.Fatal(err)
	}
	add := goldap.NewAddRequest(bulkOU, nil)
	add.Attribute("objectClass", []string{"top", "organizationalUnit"})
	if err := l.Add(add); err != nil && !goldap.IsErrorWithCode(err, goldap.LDAPResultEntryAlreadyExists) {
		t.Fatal(err)
	}
	have := map[string]bool{}
	res, err := l.SearchWithPaging(goldap.NewSearchRequest(bulkOU, goldap.ScopeSingleLevel, goldap.NeverDerefAliases, 0, 0, false, "(objectClass=contact)", []string{"cn"}, nil), 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range res.Entries {
		have[e.GetAttributeValue("cn")] = true
	}
	for i := 0; i < bulkCount; i++ {
		cn := fmt.Sprintf("bulk%05d", i)
		if have[cn] {
			continue
		}
		r := goldap.NewAddRequest("CN="+cn+","+bulkOU, nil)
		r.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "contact"})
		r.Attribute("sn", []string{cn})
		if err := l.Add(r); err != nil && !goldap.IsErrorWithCode(err, goldap.LDAPResultEntryAlreadyExists) {
			t.Fatalf("创建 %s：%v", cn, err)
		}
	}
	// 独立计数：用另一条原生 go-ldap 分页查询得到服务端实际条数，供与服务的结果核对。
	all, err := l.SearchWithPaging(goldap.NewSearchRequest(bulkOU, goldap.ScopeSingleLevel, goldap.NeverDerefAliases, 0, 0, false, "(objectClass=contact)", []string{"cn"}, nil), 1000)
	if err != nil {
		t.Fatal(err)
	}
	return len(all.Entries)
}

func TestLabPagingFiveThousand(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	serverCount := ensureBulk(t, lb.ca)
	if serverCount < bulkCount {
		t.Fatalf("服务端只有 %d 个对象", serverCount)
	}
	ctx := context.Background()
	op := access.Local("lab")

	start := time.Now()
	pg, err := lb.svc.Search(ctx, op, SearchRequest{DomainID: lb.domID, BaseDN: bulkOU, Scope: ScopeOne, Filter: "(objectClass=contact)", Attributes: []string{"cn"}, PageSize: 500, MaxResults: 20000})
	first := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(pg.Entries) != 500 || pg.Done {
		t.Fatalf("第一页应为 500 条且未结束: %d done=%v", len(pg.Entries), pg.Done)
	}
	// 「第一页不等全量」由上面的断言保证（只返回 500 条且 Done=false）；耗时只用来发现数量级的退化（拉完 5000 条再返回），
	// 不做严格的墙钟断言：靶场与测试机负载（多个工作树共用靶场、CI 抢占）会让个位数秒的波动变成误报。
	if first > 10*time.Second {
		t.Fatalf("第一页耗时 %v，超过 10s：疑似退化为先读完全部结果再返回", first)
	}
	t.Logf("第一页 %d 条，耗时 %v（服务端报告 %dms）", len(pg.Entries), first, pg.ElapsedMs)

	seen := map[string]bool{}
	add := func(p Page) {
		for _, e := range p.Entries {
			if seen[e.DN] {
				t.Fatalf("重复条目 %s", e.DN)
			}
			seen[e.DN] = true
		}
	}
	add(pg)
	pages := 1
	for !pg.Done {
		pg, err = lb.svc.Search(ctx, op, SearchRequest{DomainID: lb.domID, Cursor: pg.Cursor})
		if err != nil {
			t.Fatal(err)
		}
		add(pg)
		pages++
	}
	if len(seen) != serverCount || pg.Returned != serverCount || pg.Truncated {
		t.Fatalf("总数 %d（Returned %d，Truncated %v），服务端有 %d", len(seen), pg.Returned, pg.Truncated, serverCount)
	}
	// 恰为整页数时服务端会多给一个空的收尾页（cookie 为空才算结束），所以是 want 或 want+1。
	if want := (serverCount + 499) / 500; pages != want && pages != want+1 {
		t.Fatalf("按 500 一页应为 %d 页（或多一个空收尾页），得到 %d", want, pages)
	}

	// 总量上限：截断标志。
	small, err := lb.svc.Search(ctx, op, SearchRequest{DomainID: lb.domID, BaseDN: bulkOU, Scope: ScopeOne, Filter: "(objectClass=contact)", PageSize: 500, MaxResults: 1200})
	if err != nil {
		t.Fatal(err)
	}
	total := len(small.Entries)
	for !small.Done {
		if small, err = lb.svc.Search(ctx, op, SearchRequest{DomainID: lb.domID, Cursor: small.Cursor}); err != nil {
			t.Fatal(err)
		}
		total += len(small.Entries)
	}
	if total != 1200 || !small.Truncated {
		t.Fatalf("上限 1200：得到 %d 条 truncated=%v", total, small.Truncated)
	}
	if lb.opener.count() != 1 {
		t.Fatalf("连接应复用：Open %d 次", lb.opener.count())
	}
}

func TestLabCancelKeepsConnectionUsable(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	_ = ensureBulk(t, lb.ca)
	op := access.Local("lab")
	ctx, cancel := context.WithCancel(context.Background())
	pg, err := lb.svc.Search(ctx, op, SearchRequest{DomainID: lb.domID, BaseDN: bulkOU, Scope: ScopeOne, Filter: "(objectClass=contact)", PageSize: 200})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := lb.svc.Search(ctx, op, SearchRequest{DomainID: lb.domID, Cursor: pg.Cursor}); err == nil {
		t.Fatal("取消后的 ctx 应返回错误")
	}
	lb.svc.CloseCursor(context.Background(), op, pg.Cursor)
	// 取消不应拖垮连接：随后的读取仍可用，且没有重新建连。
	if _, err := lb.svc.ReadEntry(context.Background(), op, lb.domID, "CN=Administrator,CN=Users,"+labBase, []string{"sAMAccountName"}); err != nil {
		t.Fatal(err)
	}
	if n := lb.opener.count(); n != 1 {
		t.Fatalf("取消后不应重连：Open %d 次", n)
	}
}

var (
	reSID  = regexp.MustCompile(`(?m)^objectSid: (\S+)`)
	reGUID = regexp.MustCompile(`(?m)^objectGUID: (\S+)`)
	rePwd  = regexp.MustCompile(`(?m)^pwdLastSet: (\d+)`)
	reUAC  = regexp.MustCompile(`(?m)^userAccountControl: (\d+)`)
	reWC   = regexp.MustCompile(`(?m)^whenCreated: (\S+)`)
)

func TestLabDecodeMatchesSambaTool(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	op := access.Local("lab")
	ctx := context.Background()
	want := sambaTool(t, "user", "show", "alice", "--attributes=objectSid,objectGUID,pwdLastSet,whenCreated,userAccountControl")
	dn := regexp.MustCompile(`(?m)^dn: (.+)$`).FindStringSubmatch(want)[1]

	r, err := lb.svc.ReadEntry(ctx, op, lb.domID, dn, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Attr{}
	for _, a := range r.Entry.Attributes {
		got[strings.ToLower(a.Name)] = a
	}
	eq := func(attr, wantVal string, f func(a Attr) string) {
		a, ok := got[strings.ToLower(attr)]
		if !ok || len(a.Values) == 0 {
			t.Errorf("缺少 %s", attr)
			return
		}
		if g := f(a); !strings.EqualFold(g, wantVal) {
			t.Errorf("%s: 解码 %q，samba-tool %q", attr, g, wantVal)
		}
	}
	disp := func(a Attr) string { return a.Values[0].Display }
	raw := func(a Attr) string { return a.Values[0].Raw }
	eq("objectSid", reSID.FindStringSubmatch(want)[1], disp)
	eq("objectGUID", reGUID.FindStringSubmatch(want)[1], disp)
	eq("pwdLastSet", rePwd.FindStringSubmatch(want)[1], raw)
	eq("userAccountControl", reUAC.FindStringSubmatch(want)[1], raw)

	// pwdLastSet 的可读时间应与 FILETIME 对得上（解码为 UTC 时间）。
	if a := got["pwdlastset"]; len(a.Values) > 0 && a.Values[0].Kind != "time" {
		t.Errorf("pwdLastSet 应解码为时间：%+v", a.Values[0])
	}
	// whenCreated：GeneralizedTime，与 samba-tool 同一时刻。
	if a := got["whencreated"]; len(a.Values) == 0 || a.Values[0].Kind != "time" || a.Values[0].Raw != reWC.FindStringSubmatch(want)[1] {
		t.Errorf("whenCreated 解码异常：%+v 期望 raw=%s", a.Values, reWC.FindStringSubmatch(want)[1])
	}
	// UAC 位：512 = NORMAL_ACCOUNT。
	if a := got["useraccountcontrol"]; len(a.Values) == 0 || len(a.Values[0].Flags) == 0 {
		t.Errorf("userAccountControl 应拆出标志位：%+v", a.Values)
	}
}

func TestLabSchemaAndSensitive(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	op := access.Local("lab")
	ctx := context.Background()
	sc, err := lb.svc.Schema(ctx, op, lb.domID)
	if err != nil {
		t.Fatal(err)
	}
	var sawSid, sawPwd bool
	for _, a := range sc {
		switch strings.ToLower(a.Name) {
		case "objectsid":
			sawSid = a.Syntax != "" && a.SingleValued
		case "unicodepwd":
			sawPwd = true
		}
	}
	if !sawSid || !sawPwd {
		t.Fatalf("架构应包含 objectSid(单值/有语法) 与 unicodePwd: sid=%v pwd=%v (共 %d)", sawSid, sawPwd, len(sc))
	}
	// 读 alice 的全部属性：敏感属性（如 unicodePwd、supplementalCredentials）要么不返回，要么只有屏蔽标记。
	r, err := lb.svc.ReadEntry(ctx, op, lb.domID, "CN=Alice Anderson,OU=Users,OU=Corp,"+labBase, []string{"*", "unicodePwd", "supplementalCredentials", "ntPwdHistory"})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range r.Entry.Attributes {
		if IsSensitiveStatic(a.Name) {
			if !a.Masked {
				t.Errorf("%s 应被屏蔽", a.Name)
			}
			for _, v := range a.Values {
				if v.Display != MaskText || v.Raw != "" {
					t.Errorf("%s 含未屏蔽的值: %+v", a.Name, v)
				}
			}
		}
	}
	// 搜索路径同样屏蔽。
	pg, err := lb.svc.Search(ctx, op, SearchRequest{DomainID: lb.domID, BaseDN: "OU=Users,OU=Corp," + labBase, Scope: ScopeOne, Filter: "(sAMAccountName=alice)", Attributes: []string{"cn", "unicodePwd"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range pg.Entries {
		for _, a := range e.Attributes {
			if IsSensitiveStatic(a.Name) {
				for _, v := range a.Values {
					if v.Raw != "" {
						t.Errorf("搜索结果泄露 %s", a.Name)
					}
				}
			}
		}
	}
	// MCP 来源不能按敏感属性过滤。
	_, err = lb.svc.Search(ctx, access.MCP("claude"), SearchRequest{DomainID: lb.domID, Filter: "(unicodePwd=*)"})
	var de *access.DeniedError
	if err == nil || !asDenied(err, &de) || de.Code != CodeSensitiveQuery {
		t.Fatalf("MCP 敏感过滤应被拒绝: %v", err)
	}
}

func asDenied(err error, out **access.DeniedError) bool {
	for err != nil {
		if d, ok := err.(*access.DeniedError); ok {
			*out = d
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func TestLabAutoReconnectAfterServerDrop(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	op := access.Local("lab")
	ctx := context.Background()
	var mu sync.Mutex
	var states []session.State
	lb.svc.SetNotify(func(s Status) { mu.Lock(); states = append(states, s.State); mu.Unlock() })
	if _, err := lb.svc.Connect(ctx, op, lb.domID); err != nil {
		t.Fatal(err)
	}
	// 模拟连接被对端掐断：直接关掉池里的底层连接，下一次读取应发现并透明重连。
	l, err := lb.svc.lease(ctx, op, lb.domID)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Conn.Close()
	r, err := lb.svc.ReadEntry(ctx, op, lb.domID, "CN=Administrator,CN=Users,"+labBase, []string{"sAMAccountName"})
	if err != nil {
		t.Fatalf("断线后应自动重连并成功: %v", err)
	}
	if len(r.Entry.Attributes) == 0 {
		t.Fatal("没有读到属性")
	}
	if n := lb.opener.count(); n != 2 {
		t.Fatalf("应重连一次：Open %d 次", n)
	}
	mu.Lock()
	defer mu.Unlock()
	var degraded, connected int
	for _, s := range states {
		switch s {
		case session.StateDegraded:
			degraded++
		case session.StateConnected:
			connected++
		}
	}
	if degraded == 0 || connected < 2 {
		t.Fatalf("应有 degraded 与再次 connected 状态事件: %v", states)
	}
}

// 评审 #65：目录连接池接入证书固定。pin 优先于 CA 链；取消固定后旧连接被回收；服务器换证书（这里用 lenient 的另一把证书）时拒绝连接。
func TestLabPinnedDirectoryConnection(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	op := access.Local("lab")
	ctx := context.Background()
	host := "dc1.lab.touchad.test"
	search := func() error {
		_, err := lb.svc.Search(ctx, op, SearchRequest{DomainID: lb.domID, BaseDN: "OU=Users,OU=Corp," + labBase, Scope: ScopeOne, Filter: "(sAMAccountName=alice)"})
		return err
	}
	if err := search(); err != nil {
		t.Fatal(err)
	}
	if _, err := lb.dom.PinCertificate(ctx, op, lb.domID, host, domain.PinReplace); err != nil {
		t.Fatal(err)
	}
	// 固定后连接被回收，下一次读取重新拨号（带 pin），仍然成功。
	before := lb.opener.count()
	if err := search(); err != nil {
		t.Fatalf("固定后应能读取: %v", err)
	}
	if lb.opener.count() != before+1 {
		t.Fatalf("pin 变更后应重建连接：Open %d → %d", before, lb.opener.count())
	}
	if err := search(); err != nil || lb.opener.count() != before+1 {
		t.Fatalf("同一连接应继续复用: %v opens=%d", err, lb.opener.count())
	}
	// 取消固定同样回收连接。
	if _, err := lb.dom.UnpinCertificate(ctx, op, lb.domID, host, ""); err != nil {
		t.Fatal(err)
	}
	if err := search(); err != nil || lb.opener.count() != before+2 {
		t.Fatalf("取消固定后应重建连接: %v opens=%d", err, lb.opener.count())
	}

	// 服务器换证书：重新固定靶场证书，再把域指到另一个用不同密钥自签名的 TLS 端点（同主机名），Open 必须以 pin 不匹配失败。
	// 握手在 pin 校验处就会中止，所以端点不需要说 LDAP。
	port := otherKeyTLSListener(t, host)
	if _, err := lb.dom.PinCertificate(ctx, op, lb.domID, host, domain.PinReplace); err != nil {
		t.Fatal(err)
	}
	cur, err := lb.dom.Get(ctx, op, lb.domID)
	if err != nil {
		t.Fatal(err)
	}
	in := domain.Input{Name: cur.Name, DNSName: cur.DNSName, BaseDN: cur.BaseDN, NetBIOSName: cur.NetBIOSName, Servers: cur.Servers, Port: port, Transport: cur.Transport,
		AuthType: cur.AuthType, CredentialID: cur.CredentialID, TLSCAPEM: cur.TLSCAPEM, ReadOnly: cur.ReadOnly, TimeoutSec: cur.TimeoutSec}
	if _, err := lb.dom.Update(ctx, op, lb.domID, in); err != nil {
		t.Fatal(err)
	}
	err = search()
	if err == nil {
		t.Fatal("服务器证书与 pin 不一致时必须拒绝连接")
	}
	if de, ok := diag.As(err); !ok || de.Code != ldapx.CodePinMismatch {
		t.Fatalf("错误应为 %s: %v", ldapx.CodePinMismatch, err)
	}
	// 不回退：开启「跳过证书校验」也不放行（pin 优先于一切，ARCHITECTURE.md §6.1）。
	in.TLSSkipVerify = true
	if _, err := lb.dom.Update(ctx, op, lb.domID, in); err != nil {
		t.Fatal(err)
	}
	if err := search(); err == nil {
		t.Fatal("跳过证书校验不得绕过 pin")
	}
}

// 评审 #65：敏感属性的各种写法（选项、大小写、数字 OID）在请求与返回两侧都被屏蔽，MCP 不能用它们过滤。
func TestLabSensitiveAttributeVariantsAndOIDs(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	op := access.Local("lab")
	ctx := context.Background()
	alice := "CN=Alice Anderson,OU=Users,OU=Corp," + labBase
	for _, filter := range []string{"(1.2.840.113556.1.4.90=*)", "(UNICODEPWD=*)", "(unicodePwd;binary=*)", "(&(cn=x)(oid.1.2.840.113556.1.4.90=*))", "(|(cn=x)(2.5.4.35=*))"} {
		_, err := lb.svc.Search(ctx, access.MCP("claude"), SearchRequest{DomainID: lb.domID, Filter: filter})
		var de *access.DeniedError
		if err == nil || !asDenied(err, &de) || de.Code != CodeSensitiveQuery {
			t.Errorf("MCP 过滤器 %s 应被拒绝: %v", filter, err)
		}
	}
	r, err := lb.svc.ReadEntry(ctx, op, lb.domID, alice, []string{"cn", "1.2.840.113556.1.4.90", "UNICODEPWD;binary", "supplementalCredentials;binary", "1.2.840.113556.1.4.94"})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range r.Entry.Attributes {
		if !IsSensitiveStatic(a.Name) && !strings.EqualFold(a.Name, "cn") {
			continue
		}
		if IsSensitiveStatic(a.Name) {
			if !a.Masked {
				t.Errorf("%s 应被屏蔽", a.Name)
			}
			for _, v := range a.Values {
				if v.Raw != "" || v.Display != MaskText {
					t.Errorf("%s 泄露: %+v", a.Name, v)
				}
			}
		}
	}
	// 请求里点名敏感属性（任何写法）= 敏感读取，审计 detail 不得含值。
	pg, err := lb.svc.Search(ctx, op, SearchRequest{DomainID: lb.domID, BaseDN: alice, Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: []string{"1.2.840.113556.1.4.90", "cn"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range pg.Entries {
		for _, a := range e.Attributes {
			for _, v := range a.Values {
				if IsSensitiveStatic(a.Name) && v.Raw != "" {
					t.Errorf("搜索泄露 %s", a.Name)
				}
			}
		}
	}
}

// 静态清单没有登记 OID 的敏感属性（msSFU30Password，由真实架构解析）、带前导零与 OID. 前缀的写法、不指定属性的扩展匹配：
// MCP 过滤器被拒绝；本地读取走 directory.read_sensitive 审计；未解析的数字 OID 按敏感处理。
func TestLabSensitiveOIDResolvedFromSchema(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	op := access.Local("lab")
	ctx := context.Background()
	const sfu = "1.2.840.113556.1.6.18.1.337" // msSFU30Password 的 attributeID
	if IsSensitiveStatic(sfu) {
		t.Fatal("本测试要覆盖静态清单没有登记的 OID")
	}
	for _, filter := range []string{"(" + sfu + "=*)", "(1.2.840.113556.1.6.18.1.0337=*)", "(OID." + sfu + ";binary=x)", "(msSFU30Password=*)",
		"(1.2.840.113556.1.4.090=*)", "(OID.1.2.840.113556.1.4.90=*)", "(9.8.7.6=*)", "(:caseIgnoreMatch:=x)", "(&(objectClass=user)(:1.2.840.113556.1.4.803:=2))"} {
		_, err := lb.svc.Search(ctx, access.MCP("claude"), SearchRequest{DomainID: lb.domID, Filter: filter})
		var de *access.DeniedError
		if err == nil || !asDenied(err, &de) || de.Code != CodeSensitiveQuery {
			t.Errorf("MCP 过滤器 %s 应被拒绝: %v", filter, err)
		}
	}
	// 解析到非敏感属性的 OID（cn = 2.5.4.3，含前导零写法）不被误拒。
	for _, filter := range []string{"(2.5.4.3=Administrator)", "(2.5.04.3=Administrator)", "(OID.2.5.4.3=Administrator)"} {
		// Samba 自己不按 OID 写法求值属性（命中数为 0），这里只断言没被我们误拒。
		if _, err := lb.svc.Search(ctx, access.MCP("claude"), SearchRequest{DomainID: lb.domID, Filter: filter, MaxResults: 5}); err != nil {
			t.Errorf("MCP 过滤器 %s 不应被拒绝: %v", filter, err)
		}
	}
	// 本地操作员按 OID 点名读取 → read_sensitive 审计，且不返回值。
	admin := "CN=Administrator,CN=Users," + labBase
	pg, err := lb.svc.Search(ctx, op, SearchRequest{DomainID: lb.domID, BaseDN: admin, Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: []string{"1.2.840.113556.1.6.18.1.0337", "cn"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range pg.Entries {
		for _, a := range e.Attributes {
			if strings.EqualFold(a.Name, "msSFU30Password") || strings.HasPrefix(a.Name, "1.2.840.113556.1.6.18.1.") {
				for _, v := range a.Values {
					if v.Raw != "" {
						t.Errorf("%s 泄露", a.Name)
					}
				}
			}
		}
	}
	_, total, err := lb.db.Audit().List(ctx, store.AuditFilter{Action: string(access.ActDirectoryReadSensitive)}, store.Page{Limit: 50})
	if err != nil || total == 0 {
		t.Fatalf("按 OID 点名读取应写 directory.read_sensitive 审计: %v / %d", err, total)
	}
}

// otherKeyTLSListener 在回环上起一个 TLS 端点：证书用新生成的密钥自签名，SAN 含 host。返回端口。
func otherKeyTLSListener(t *testing.T, host string) int {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}
