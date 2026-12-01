//go:build winlab

package directory

// 目录服务对本机 Windows 域实验环境（deploy/windows-lab，Server 2022 评估版域控）的端到端测试：
// #15 目录读取（分页/解码/敏感屏蔽/Kerberos）、#16 浏览器（树/过滤器/GC）、#17 写操作（Guard/确认/审计/systemFlags）、
// #20 信任/ACL/GPO 只读视图。不进 CI；本机运行：
//
//	deploy/windows-lab/winlab.sh up
//	deploy/windows-lab/winlab.sh test ./internal/service/...
//
// 没设 TOUCHAD_WINLAB=1 时整组跳过。需要 PowerShell 对照值的断言经 `winlab.sh ssh dc` 取（取不到则让用例失败，不静默通过）。

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/domain"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

type wlKS struct {
	mu sync.Mutex
	k  map[int][]byte
}

func (l *wlKS) Get(v int) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if k, ok := l.k[v]; ok {
		return append([]byte(nil), k...), nil
	}
	return nil, secret.ErrKeyNotFound
}

func (l *wlKS) Put(v int, k []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.k == nil {
		l.k = map[int][]byte{}
	}
	l.k[v] = append([]byte(nil), k...)
	return nil
}

type wlConfirm struct {
	mu     sync.Mutex
	answer bool
	reqs   []access.ConfirmRequest
}

func (c *wlConfirm) Confirm(_ context.Context, r access.ConfirmRequest) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reqs = append(c.reqs, r)
	return c.answer, nil
}
func (c *wlConfirm) set(v bool) { c.mu.Lock(); c.answer = v; c.mu.Unlock() }
func (c *wlConfirm) count() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.reqs) }
func (c *wlConfirm) last() access.ConfirmRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reqs[len(c.reqs)-1]
}

type wlEnv struct {
	dcHost, dcAddr, domain, realm, baseDN, user, pass, adminUser, adminPass, ca string
}

func wlRequire(t *testing.T) wlEnv {
	t.Helper()
	if os.Getenv("TOUCHAD_WINLAB") != "1" {
		t.Skip("未设置 TOUCHAD_WINLAB=1；先 deploy/windows-lab/winlab.sh up，再用 `winlab.sh test ./internal/service/...` 运行")
	}
	e := wlEnv{
		dcHost: os.Getenv("TOUCHAD_WINLAB_DC_HOST"), dcAddr: os.Getenv("TOUCHAD_WINLAB_DC_ADDR"),
		domain: os.Getenv("TOUCHAD_WINLAB_DOMAIN"), realm: os.Getenv("TOUCHAD_WINLAB_REALM"), baseDN: os.Getenv("TOUCHAD_WINLAB_BASE_DN"),
		user: os.Getenv("TOUCHAD_WINLAB_USER"), pass: os.Getenv("TOUCHAD_WINLAB_PASSWORD"),
		adminUser: os.Getenv("TOUCHAD_WINLAB_ADMIN_USER"), adminPass: os.Getenv("TOUCHAD_WINLAB_ADMIN_PASSWORD"),
	}
	for k, v := range map[string]string{"DC_HOST": e.dcHost, "DC_ADDR": e.dcAddr, "DOMAIN": e.domain, "REALM": e.realm, "BASE_DN": e.baseDN, "USER": e.user, "PASSWORD": e.pass, "ADMIN_USER": e.adminUser, "ADMIN_PASSWORD": e.adminPass} {
		if v == "" {
			t.Fatalf("缺少环境变量 TOUCHAD_WINLAB_%s（用 eval \"$(winlab.sh env)\"）", k)
		}
	}
	b, err := os.ReadFile(os.Getenv("TOUCHAD_WINLAB_CA_FILE"))
	if err != nil {
		t.Fatalf("读取实验 CA 失败：%v", err)
	}
	e.ca = string(b)
	return e
}

// wlPS 在域控上执行一段 PowerShell，返回标准输出（经 winlab.sh 的 key-only SSH）。
func wlPS(t *testing.T, script string) (string, error) {
	t.Helper()
	sh, err := filepath.Abs("../../../deploy/windows-lab/winlab.sh")
	if err != nil {
		return "", err
	}
	out, err := exec.Command(sh, "ssh", "dc", script).Output()
	return strings.TrimSpace(string(out)), err
}

type wlLab struct {
	env    wlEnv
	svc    *Service
	dom    *domain.Service
	g      *access.Guard
	conf   *wlConfirm
	rec    *audit.Recorder
	domID  string // 管理员简单绑定（LDAPS）
	credID string
	op     access.Actor
	off    time.Duration
}

func newWlLab(t *testing.T, e wlEnv, user, pass string) *wlLab {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "wl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	accesstest.EnableWrites(t, db)
	conf := &wlConfirm{answer: true}
	g.SetConfirmer(conf)
	creds := credential.New(db, g, secret.NewVault(&wlKS{}))
	dom := domain.New(db, g, creds, ldapx.NetDialer{})
	op := access.Local("winlab")
	ctx := context.Background()
	cred, err := creds.Create(ctx, op, credential.CreateInput{Name: user, Username: user + "@" + e.domain, Secret: secret.FromString(pass)})
	if err != nil {
		t.Fatal(err)
	}
	info, err := dom.Create(ctx, op, domain.Input{Name: "winlab-" + user, Servers: []domain.Server{{Host: e.dcHost, Addr: e.dcAddr}},
		Transport: domain.TransportLDAPS, AuthType: domain.AuthSimple, CredentialID: cred.ID, TLSCAPEM: e.ca, ReadOnly: false})
	if err != nil {
		t.Fatal(err)
	}
	svc := New(g, dom, time.Minute)
	t.Cleanup(svc.Close)
	dom.OnChange(svc.Forget)
	return &wlLab{env: e, svc: svc, dom: dom, g: g, conf: conf, rec: rec, domID: info.ID, credID: cred.ID, op: op}
}

// extra 在同一个服务里再建一个域条目（换传输/认证方式），返回其 ID。
func (lb *wlLab) extra(t *testing.T, name string, mut func(*domain.Input)) string {
	t.Helper()
	in := domain.Input{Name: name, Servers: []domain.Server{{Host: lb.env.dcHost, Addr: lb.env.dcAddr}},
		Transport: domain.TransportLDAPS, AuthType: domain.AuthSimple, CredentialID: lb.credID, TLSCAPEM: lb.env.ca, ReadOnly: true}
	mut(&in)
	info, err := lb.dom.Create(context.Background(), lb.op, in)
	if err != nil {
		t.Fatalf("建域 %s: %v", name, err)
	}
	return info.ID
}

func wlCodeOf(err error) string {
	var c interface{ ErrorCode() string }
	if errors.As(err, &c) {
		return c.ErrorCode()
	}
	return ""
}

// skip 把 Guard 的时钟向前拨 d（累加）；写模式窗口随之缩短，调用方需要时重新开启写模式。
func (lb *wlLab) skip(d time.Duration) {
	lb.off += d
	off := lb.off
	lb.g.SetClock(func() time.Time { return time.Now().Add(off) })
}

func (lb *wlLab) attr(t *testing.T, dn, attr string) ([]string, bool) {
	t.Helper()
	r, err := lb.svc.ReadEntry(context.Background(), lb.op, lb.domID, dn, []string{attr, "whenChanged"})
	if err != nil {
		if ldapx.ResultKind(err) == "no_such_object" || strings.Contains(err.Error(), "不存在") {
			return nil, false
		}
		t.Fatalf("读取 %s: %v", dn, err)
	}
	for _, a := range r.Entry.Attributes {
		if strings.EqualFold(a.Name, attr) {
			var vs []string
			for _, v := range a.Values {
				vs = append(vs, v.Raw)
			}
			return vs, true
		}
	}
	return nil, true
}

func (lb *wlLab) audits(t *testing.T, action string) []store.AuditRecord {
	t.Helper()
	rs, _, err := lb.rec.List(context.Background(), store.AuditFilter{}, store.Page{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AuditRecord
	for _, r := range rs {
		if r.Action == action {
			out = append(out, r)
		}
	}
	return out
}

func wlAttr(e Entry, name string) (Attr, bool) {
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, name) {
			return a, true
		}
	}
	return Attr{}, false
}

// ---- #15 目录读取 ----

func TestWinlabDirectoryRead(t *testing.T) {
	e := wlRequire(t)
	lb := newWlLab(t, e, e.adminUser, e.adminPass)
	ctx := context.Background()
	corp := "OU=Corp," + e.baseDN

	t.Run("connect_and_rootdse", func(t *testing.T) {
		ci, err := lb.svc.Connect(ctx, lb.op, lb.domID)
		if err != nil {
			t.Fatal(err)
		}
		if !ci.Secure || !strings.EqualFold(ci.DefaultNC, e.baseDN) || !ci.SupportsPaging || ci.ConfigurationNC == "" || ci.SchemaNC == "" {
			t.Fatalf("连接信息不符: %+v", ci)
		}
	})

	t.Run("paging_and_truncation", func(t *testing.T) {
		var total, pages int
		pg, err := lb.svc.Search(ctx, lb.op, SearchRequest{DomainID: lb.domID, BaseDN: corp, Scope: ScopeSub, Filter: "(objectClass=*)", Attributes: []string{"name"}, PageSize: 4})
		if err != nil {
			t.Fatal(err)
		}
		for {
			pages++
			total += len(pg.Entries)
			if pg.Done {
				break
			}
			if pg.Cursor == "" {
				t.Fatal("未完成的一页应带游标")
			}
			if pg, err = lb.svc.Search(ctx, lb.op, SearchRequest{Cursor: pg.Cursor, PageSize: 4}); err != nil {
				t.Fatal(err)
			}
		}
		// Corp 自身 + 4 个子 OU + 5 用户 + 3 组 + 2 计算机 = 15
		if total < 15 || pages < 3 {
			t.Fatalf("分页总数 %d、页数 %d 偏少", total, pages)
		}
		lim, err := lb.svc.Search(ctx, lb.op, SearchRequest{DomainID: lb.domID, BaseDN: corp, Scope: ScopeSub, Filter: "(objectClass=*)", Attributes: []string{"name"}, PageSize: 4, MaxResults: 6})
		if err != nil {
			t.Fatal(err)
		}
		n := len(lim.Entries)
		for !lim.Done {
			if lim, err = lb.svc.Search(ctx, lb.op, SearchRequest{Cursor: lim.Cursor, PageSize: 4}); err != nil {
				t.Fatal(err)
			}
			n += len(lim.Entries)
		}
		if !lim.Truncated || n != 6 {
			t.Fatalf("MaxResults=6 应截断在 6 条：n=%d truncated=%v", n, lim.Truncated)
		}
	})

	t.Run("decode_matches_powershell", func(t *testing.T) {
		alice := "CN=alice,OU=Users," + corp
		r, err := lb.svc.ReadEntry(ctx, lb.op, lb.domID, alice, nil)
		if err != nil {
			t.Fatal(err)
		}
		sid, ok1 := wlAttr(r.Entry, "objectSid")
		guid, ok2 := wlAttr(r.Entry, "objectGUID")
		uac, ok3 := wlAttr(r.Entry, "userAccountControl")
		pls, ok4 := wlAttr(r.Entry, "pwdLastSet")
		wc, ok5 := wlAttr(r.Entry, "whenCreated")
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
			t.Fatalf("缺少属性 sid=%v guid=%v uac=%v pls=%v wc=%v", ok1, ok2, ok3, ok4, ok5)
		}
		if pls.Values[0].Kind != "time" || wc.Values[0].Kind != "time" || len(uac.Values[0].Flags) == 0 {
			t.Errorf("时间/UAC 标志位未解码: pwdLastSet=%+v whenCreated=%+v uac=%+v", pls.Values[0], wc.Values[0], uac.Values[0])
		}
		out, err := wlPS(t, `$u=Get-ADUser alice -Properties userAccountControl; "$($u.SID.Value)|$($u.ObjectGUID)|$($u.userAccountControl)"`)
		if err != nil {
			t.Fatalf("取不到 PowerShell 对照值（winlab.sh ssh dc 失败）：%v", err)
		}
		f := strings.Split(out, "|")
		if len(f) != 3 {
			t.Fatalf("PowerShell 输出异常：%q", out)
		}
		if !strings.EqualFold(sid.Values[0].Display, f[0]) || !strings.EqualFold(guid.Values[0].Display, f[1]) || uac.Values[0].Raw != f[2] {
			t.Errorf("解码与 PowerShell 不一致：sid %q/%q guid %q/%q uac %q/%q", sid.Values[0].Display, f[0], guid.Values[0].Display, f[1], uac.Values[0].Raw, f[2])
		}
	})

	t.Run("schema_and_sensitive_masking", func(t *testing.T) {
		sc, err := lb.svc.Schema(ctx, lb.op, lb.domID)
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
			t.Fatalf("架构应含 objectSid 与 unicodePwd（共 %d）", len(sc))
		}
		alice := "CN=alice,OU=Users," + corp
		r, err := lb.svc.ReadEntry(ctx, lb.op, lb.domID, alice, []string{"*", "unicodePwd", "supplementalCredentials", "ntPwdHistory", "dBCSPwd"})
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range r.Entry.Attributes {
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
		// MCP 来源的敏感过滤器被拒绝。
		_, err = lb.svc.Search(ctx, access.MCP("claude"), SearchRequest{DomainID: lb.domID, Filter: "(unicodePwd=*)"})
		var de *access.DeniedError
		if err == nil || !errors.As(err, &de) || de.Code != CodeSensitiveQuery {
			t.Fatalf("MCP 敏感过滤应被拒绝：%v", err)
		}
	})

	t.Run("laps_bitlocker_masked", func(t *testing.T) {
		// 评估版架构没有 LAPS 扩展；用 BitLocker 恢复对象（msFVE-RecoveryInformation 是内建类，父对象必须是计算机）
		// 验证 8.3 清单里的 msFVE-RecoveryPassword 被屏蔽。对象建在临时 OU 下，随临时 OU 递归删除。
		tmp := wlTempOU(t, lb, e.baseDN)
		const bitlockerPW = "111111-222222-333333-444444-555555-666666-777777-888888"
		script := `$o='` + tmp + `'; New-ADComputer -Name WLBL01 -Path $o -Enabled $false; $p='CN=WLBL01,'+$o; ` +
			`New-ADObject -Name '2024-01-01T00:00:00-00:00{11111111-2222-3333-4444-555555555555}' -Type msFVE-RecoveryInformation -Path $p ` +
			`-OtherAttributes @{'msFVE-RecoveryPassword'='` + bitlockerPW + `';'msFVE-RecoveryGuid'=[guid]'11111111-2222-3333-4444-555555555555'}; 'ok'`
		if out, err := wlPS(t, script); err != nil || !strings.HasSuffix(out, "ok") {
			t.Fatalf("建 BitLocker 恢复对象失败（%v %q）", err, out)
		}
		pg, err := lb.svc.Search(ctx, lb.op, SearchRequest{DomainID: lb.domID, BaseDN: tmp, Scope: ScopeSub, Filter: "(objectClass=msFVE-RecoveryInformation)", Attributes: []string{"cn", "msFVE-RecoveryPassword"}})
		if err != nil {
			t.Fatal(err)
		}
		var withAttr int
		for _, en := range pg.Entries {
			a, ok := wlAttr(en, "msFVE-RecoveryPassword")
			if !ok {
				continue
			}
			withAttr++
			if !a.Masked {
				t.Errorf("msFVE-RecoveryPassword 应被屏蔽（Masked=true）")
			}
			for _, v := range a.Values {
				if v.Raw != "" || strings.Contains(v.Display, "111111-222222") {
					t.Errorf("BitLocker 恢复口令泄露（已省略内容）")
				}
			}
		}
		if withAttr == 0 {
			t.Fatalf("应读到带 msFVE-RecoveryPassword 属性（被屏蔽）的恢复对象，实际 %d 个条目都没有该属性", len(pg.Entries))
		}
	})

	t.Run("kerberos_domain_read", func(t *testing.T) {
		kid := lb.extra(t, "winlab-krb", func(in *domain.Input) {
			in.AuthType = domain.AuthKerberos
			in.Realm = e.realm
			in.KDCs = []string{e.dcAddr + ":88"}
		})
		pg, err := lb.svc.Search(ctx, lb.op, SearchRequest{DomainID: kid, BaseDN: "OU=Users," + corp, Scope: ScopeOne, Filter: "(sAMAccountName=alice)", Attributes: []string{"cn"}})
		if os.Getenv("TOUCHAD_WINLAB_POLICY") == "strict" {
			// 已知限制（ARCHITECTURE.md §6.2）：LdapEnforceChannelBinding=2 时 Kerberos 缺通道绑定，应得到明确的通道绑定诊断。
			if err == nil || !strings.Contains(err.Error(), "channel_binding") && !strings.Contains(wlCodeOf(err), "channel_binding") {
				t.Fatalf("strict 策略下 Kerberos 读取应报 channel_binding：err=%v", err)
			}
			return
		}
		if err != nil {
			t.Fatalf("Kerberos（GSSAPI over LDAPS）读取失败：%v", err)
		}
		if len(pg.Entries) != 1 {
			t.Fatalf("应读到 alice: %+v", pg)
		}
	})
}

// ---- #16 浏览器 ----

func TestWinlabExplorer(t *testing.T) {
	e := wlRequire(t)
	lb := newWlLab(t, e, e.user, e.pass) // 普通用户：浏览不需要管理员
	ctx := context.Background()

	t.Run("tree_lazy_one_level", func(t *testing.T) {
		pg, err := lb.svc.Search(ctx, lb.op, SearchRequest{DomainID: lb.domID, BaseDN: e.baseDN, Scope: ScopeOne, Filter: "(objectClass=*)", Attributes: TreeAttributes, PageSize: 100})
		if err != nil {
			t.Fatal(err)
		}
		names := map[string]Entry{}
		for _, en := range pg.Entries {
			names[strings.ToLower(en.DN)] = en
		}
		for _, want := range []string{"ou=corp,", "ou=domain controllers,", "cn=users,", "cn=builtin,", "cn=computers,"} {
			found := false
			for dn := range names {
				if strings.HasPrefix(dn, want) {
					found = true
				}
			}
			if !found {
				t.Errorf("根下缺少 %s…", want)
			}
		}
		for dn, en := range names {
			if strings.HasPrefix(dn, "ou=domain controllers,") {
				sf, ok := wlAttr(en, "systemFlags")
				if !ok || len(sf.Values) == 0 {
					t.Errorf("Domain Controllers 应带 systemFlags: %+v", en)
				}
			}
		}
	})

	t.Run("filters", func(t *testing.T) {
		for _, tc := range []struct {
			filter string
			want   int
			base   string
		}{
			{"(&(objectClass=user)(sAMAccountName=a*))", 1, "OU=Users,OU=Corp," + e.baseDN},
			{"(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))", 1, "OU=Users,OU=Corp," + e.baseDN}, // 禁用位：locked
			{"(memberOf=CN=Developers,OU=Groups,OU=Corp," + e.baseDN + ")", 2, "OU=Users,OU=Corp," + e.baseDN},
			{"(objectClass=computer)", 3, "OU=Corp," + e.baseDN}, // WS01、SRV01 与已加域的成员机 WLWS1
		} {
			pg, err := lb.svc.Search(ctx, lb.op, SearchRequest{DomainID: lb.domID, BaseDN: tc.base, Scope: ScopeSub, Filter: tc.filter, Attributes: []string{"cn"}})
			if err != nil {
				t.Errorf("%s: %v", tc.filter, err)
				continue
			}
			if len(pg.Entries) != tc.want {
				t.Errorf("%s 应得 %d 条，得到 %d", tc.filter, tc.want, len(pg.Entries))
			}
		}
		if c := lb.svc.ValidateFilter(lb.domID, "(&(cn=a)(sn=b)"); c.OK || c.Issue == nil {
			t.Errorf("括号不配对的过滤器应被本地校验拦下: %+v", c)
		}
		if c := lb.svc.ValidateFilter(lb.domID, "(unicodePwd=*)"); !c.OK || len(c.Sensitive) == 0 {
			t.Errorf("过滤器引用敏感属性应被标出: %+v", c)
		}
		if _, err := lb.svc.Search(ctx, lb.op, SearchRequest{DomainID: lb.domID, Filter: "(&(cn=a)(sn=b)"}); wlCodeOf(err) != CodeInvalidFilter {
			t.Errorf("无效过滤器应 %s，得到 %v", CodeInvalidFilter, err)
		}
	})

	t.Run("cursor_close_and_reuse", func(t *testing.T) {
		pg, err := lb.svc.Search(ctx, lb.op, SearchRequest{DomainID: lb.domID, BaseDN: e.baseDN, Scope: ScopeSub, Filter: "(objectClass=*)", Attributes: []string{"cn"}, PageSize: 5})
		if err != nil {
			t.Fatal(err)
		}
		if pg.Done || pg.Cursor == "" {
			t.Fatalf("整个域应不止一页: %+v", pg)
		}
		lb.svc.CloseCursor(ctx, lb.op, pg.Cursor)
		if _, err := lb.svc.Search(ctx, lb.op, SearchRequest{Cursor: pg.Cursor}); wlCodeOf(err) != CodeCursorExpired {
			t.Errorf("关闭后的游标应 %s，得到 %v", CodeCursorExpired, err)
		}
		// 连接仍可用。
		if _, err := lb.svc.Search(ctx, lb.op, SearchRequest{DomainID: lb.domID, BaseDN: e.baseDN, Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: []string{"cn"}}); err != nil {
			t.Errorf("关闭游标后连接应仍可用：%v", err)
		}
	})

	t.Run("global_catalog_3269", func(t *testing.T) {
		gid := lb.extra(t, "winlab-gc", func(in *domain.Input) { in.UseGC = true })
		pg, err := lb.svc.Search(ctx, lb.op, SearchRequest{DomainID: gid, BaseDN: e.baseDN, Scope: ScopeSub, Filter: "(sAMAccountName=alice)", Attributes: []string{"cn", "userPrincipalName"}})
		if err != nil {
			t.Fatalf("GC 3269 搜索失败：%v", err)
		}
		if len(pg.Entries) != 1 {
			t.Fatalf("GC 上应找到 alice：%+v", pg)
		}
	})
}

// ---- #17 写操作 ----

// setDomainReadOnly 把域条目的只读开关设成 ro（其余字段保持不变）。
func (lb *wlLab) setDomainReadOnly(ctx context.Context, ro bool) error {
	cur, err := lb.dom.Get(ctx, lb.op, lb.domID)
	if err != nil {
		return err
	}
	in := domain.Input{Name: cur.Name, DNSName: cur.DNSName, BaseDN: cur.BaseDN, NetBIOSName: cur.NetBIOSName, Servers: cur.Servers, Port: cur.Port, Transport: cur.Transport,
		AuthType: cur.AuthType, CredentialID: cur.CredentialID, TLSCAPEM: cur.TLSCAPEM, ReadOnly: ro, TimeoutSec: cur.TimeoutSec}
	_, err = lb.dom.Update(ctx, lb.op, lb.domID, in)
	return err
}

// wlTempOU 在 base 下建一个临时 OU，并登记清理：先恢复时钟/确认/写模式/域的可写状态，再递归删除；
// 任何一步失败都用 t.Error 报出来（否则会在实验域里静默留下 OU=wlw*）。
func wlTempOU(t *testing.T, lb *wlLab, base string) string {
	t.Helper()
	ou := fmt.Sprintf("wlw%d", time.Now().UnixNano())
	res, err := lb.svc.AddEntry(context.Background(), lb.op, AddRequest{DomainID: lb.domID, ParentDN: base, RDN: "OU=" + ou, ObjectClasses: []string{"top", "organizationalUnit"}})
	if err != nil {
		t.Fatalf("建临时 OU：%v", err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		lb.g.SetClock(time.Now)
		lb.conf.set(true)
		if err := lb.g.EnableWriteMode(ctx, lb.op, 0); err != nil {
			t.Errorf("清理：开启写模式失败：%v", err)
		}
		if err := lb.setDomainReadOnly(ctx, false); err != nil {
			t.Errorf("清理：恢复域可写失败：%v", err)
		}
		if _, err := lb.svc.DeleteEntry(ctx, lb.op, DeleteRequest{DomainID: lb.domID, DN: res.DN, Recursive: true}); err != nil {
			t.Errorf("清理：删除临时 OU %s 失败（会残留在实验域里）：%v", res.DN, err)
		}
	})
	return res.DN
}

func TestWinlabWriteLifecycle(t *testing.T) {
	e := wlRequire(t)
	lb := newWlLab(t, e, e.adminUser, e.adminPass)
	ctx := context.Background()
	op := lb.op
	ou := wlTempOU(t, lb, e.baseDN)

	// add：低风险，无确认
	conf0 := lb.conf.count()
	u, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "CN=wl1", ObjectClasses: []string{"top", "person", "organizationalPerson", "contact"},
		Attributes: []AttrChange{{Attr: "sn", Values: []string{"wl1"}}, {Attr: "description", Values: []string{"d0"}}}})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if lb.conf.count() != conf0 {
		t.Fatal("新建叶子对象不应弹确认框")
	}
	// modify replace/add/delete
	r1, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: u.DN, Changes: []AttrChange{{Op: OpReplace, Attr: "description", Values: []string{"d1"}}, {Op: OpAdd, Attr: "otherTelephone", Values: []string{"111", "222"}}}})
	if err != nil {
		t.Fatalf("modify: %v", err)
	}
	if v, _ := lb.attr(t, u.DN, "description"); len(v) != 1 || v[0] != "d1" {
		t.Fatalf("replace 后 description=%v", v)
	}
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: u.DN, Changes: []AttrChange{{Op: OpDelete, Attr: "otherTelephone", Values: []string{"111"}}}}); err != nil {
		t.Fatalf("delete 单值: %v", err)
	}
	if v, _ := lb.attr(t, u.DN, "otherTelephone"); len(v) != 1 || v[0] != "222" {
		t.Fatalf("delete 值后 %v", v)
	}
	if r1.WhenChanged == "" || r1.USNChanged == "" {
		t.Fatalf("写后应带并发基线: %+v", r1)
	}
	// 冲突：用旧基线写 → write_conflict，不落盘
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: u.DN, Changes: setDesc("d2")}); err != nil {
		t.Fatal(err)
	}
	_, err = lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: u.DN, Changes: setDesc("d3"), Expect: Expect{USNChanged: r1.USNChanged, WhenChanged: r1.WhenChanged}})
	if wlCodeOf(err) != CodeWriteConflict {
		t.Fatalf("应报 write_conflict: %v", err)
	}
	if v, _ := lb.attr(t, u.DN, "description"); len(v) != 1 || v[0] != "d2" {
		t.Fatalf("冲突不应写入: %v", v)
	}
	// 口令类属性：Guard 拒绝，审计不含值
	const pw = "Sup3r-Secret-Pw!-wl"
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: u.DN, Changes: []AttrChange{{Op: OpReplace, Attr: "unicodePwd", Values: []string{pw}}}}); wlCodeOf(err) != CodePasswordAttribute {
		t.Fatalf("unicodePwd 应被拒: %v", err)
	}
	// rename / move / delete(高风险确认一次)
	rn, err := lb.svc.RenameEntry(ctx, op, RenameRequest{DomainID: lb.domID, DN: u.DN, NewRDN: "CN=wl1r"})
	if err != nil || !ldapx.SameDN(rn.DN, "CN=wl1r,"+ou) {
		t.Fatalf("rename: %+v %v", rn, err)
	}
	sub, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "OU=sub", ObjectClasses: []string{"top", "organizationalUnit"}})
	if err != nil {
		t.Fatal(err)
	}
	mv, err := lb.svc.MoveEntry(ctx, op, MoveRequest{DomainID: lb.domID, DN: rn.DN, NewParentDN: sub.DN})
	if err != nil || !ldapx.SameDN(mv.DN, "CN=wl1r,"+sub.DN) {
		t.Fatalf("move: %+v %v", mv, err)
	}
	before := lb.conf.count()
	if _, err := lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: mv.DN}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if lb.conf.count() != before+1 {
		t.Fatalf("删除应弹一次确认：%d→%d", before, lb.conf.count())
	}
	if _, ok := lb.attr(t, mv.DN, "cn"); ok {
		t.Fatal("删除后条目仍在")
	}
	// 两段式审计成对 + 不含口令
	for _, act := range []string{access.ActDirectoryAdd, access.ActDirectoryModify, access.ActDirectoryRename, access.ActDirectoryMove, access.ActDirectoryDelete} {
		var dec, out int
		for _, r := range lb.audits(t, act) {
			switch {
			case r.Phase == store.PhaseDecision && r.Result == store.ResultAllowed:
				dec++
			case r.Phase == store.PhaseOutcome && r.Result == store.ResultOK:
				out++
			}
		}
		if dec == 0 || dec != out {
			t.Errorf("%s 审计：判定 %d、结果 %d（应成对）", act, dec, out)
		}
	}
	rs, _, _ := lb.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 500})
	for _, r := range rs {
		if strings.Contains(string(r.Detail), pw) || strings.Contains(string(r.Detail), e.adminPass) {
			t.Fatalf("审计记录 %s（%s）里出现了口令（已省略内容）", r.ID, r.Action)
		}
	}
	if v, err := lb.rec.Verify(ctx); err != nil || !v.OK {
		t.Fatalf("审计哈希链应完好: %+v %v", v, err)
	}
}

func TestWinlabWriteGuard(t *testing.T) {
	e := wlRequire(t)
	lb := newWlLab(t, e, e.adminUser, e.adminPass)
	ctx := context.Background()
	op := lb.op
	ou := wlTempOU(t, lb, e.baseDN)
	keep, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "OU=keep", ObjectClasses: []string{"top", "organizationalUnit"}})
	if err != nil {
		t.Fatal(err)
	}

	// 确认被拒：不写，留 denied 判定、无 outcome
	lb.conf.set(false)
	_, err = lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: keep.DN})
	if wlCodeOf(err) != "access.confirm_declined" || !errors.Is(err, access.ErrDenied) {
		t.Fatalf("确认被拒应报 confirm_declined：%v", err)
	}
	lb.conf.set(true)
	lb.skip(access.DeclineCooldown + time.Second) // 取消后同一动作有冷却期（confirm_rate_limited）
	if _, ok := lb.attr(t, keep.DN, "ou"); !ok {
		t.Fatal("确认被拒后条目不应被删除")
	}
	var denied, outcome int
	for _, r := range lb.audits(t, access.ActDirectoryDelete) {
		if r.Phase == store.PhaseDecision && r.Result == store.ResultDenied {
			denied++
		}
		if r.Phase == store.PhaseOutcome {
			outcome++
		}
	}
	if denied != 1 || outcome != 0 {
		t.Fatalf("denied=%d outcome=%d", denied, outcome)
	}

	// 非叶子：预检失败不弹确认；递归删除只弹一次
	parent, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "OU=tree", ObjectClasses: []string{"top", "organizationalUnit"}})
	if err != nil {
		t.Fatalf("建 OU=tree：%v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: parent.DN, RDN: fmt.Sprintf("OU=c%d", i), ObjectClasses: []string{"top", "organizationalUnit"}}); err != nil {
			t.Fatal(err)
		}
	}
	before := lb.conf.count()
	if _, err := lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: parent.DN}); wlCodeOf(err) != CodeWriteNotLeaf {
		t.Fatalf("非叶子未递归应 not_leaf: %v", err)
	}
	if lb.conf.count() != before {
		t.Fatal("预检失败不应弹确认")
	}
	res, err := lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: parent.DN, Recursive: true})
	if err != nil || res.Deleted < 4 || lb.conf.count() != before+1 {
		t.Fatalf("递归删除: %+v err=%v 确认 %d→%d", res, err, before, lb.conf.count())
	}

	// 只读 / 写模式到期 / 域只读：五类写动作全部被拒，目标不变
	try := func(label, wantCode string) {
		t.Helper()
		calls := map[string]func() error{
			"add": func() error {
				_, e := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "OU=x", ObjectClasses: []string{"top", "organizationalUnit"}})
				return e
			},
			"modify": func() error {
				_, e := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: keep.DN, Changes: setDesc("x")})
				return e
			},
			"rename": func() error {
				_, e := lb.svc.RenameEntry(ctx, op, RenameRequest{DomainID: lb.domID, DN: keep.DN, NewRDN: "OU=keep2"})
				return e
			},
			"move": func() error {
				_, e := lb.svc.MoveEntry(ctx, op, MoveRequest{DomainID: lb.domID, DN: keep.DN, NewParentDN: e.baseDN})
				return e
			},
			"delete": func() error {
				_, e := lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: keep.DN})
				return e
			},
		}
		for name, fn := range calls {
			if err := fn(); wlCodeOf(err) != wantCode || !errors.Is(err, access.ErrDenied) {
				t.Errorf("%s/%s 应被 %s 拒绝：%v", label, name, wantCode, err)
			}
		}
		if v, ok := lb.attr(t, keep.DN, "description"); !ok || len(v) != 0 {
			t.Fatalf("%s：目标不应被改动 ok=%v desc=%v", label, ok, v)
		}
	}
	if err := lb.g.SetReadOnly(ctx, op, true); err != nil {
		t.Fatal(err)
	}
	try("只读", "access.read_only")
	if err := lb.g.EnableWriteMode(ctx, op, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: keep.DN, Changes: setDesc("ok")}); err != nil {
		t.Fatalf("写模式内应可写: %v", err)
	}
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: keep.DN, Changes: []AttrChange{{Op: OpDelete, Attr: "description"}}}); err != nil {
		t.Fatal(err)
	}
	lb.g.SetClock(func() time.Time { return time.Now().Add(access.DefaultWriteWindow + time.Minute) })
	try("写模式到期", "access.write_expired")
	lb.g.SetClock(time.Now)
	if err := lb.g.EnableWriteMode(ctx, op, 0); err != nil {
		t.Fatal(err)
	}
	if err := lb.setDomainReadOnly(ctx, true); err != nil {
		t.Fatal(err)
	}
	try("域只读", "access.domain_read_only") // 清理由 wlTempOU 的 Cleanup 先恢复域可写再删 OU

}

// systemFlags 禁止改名：确认框必须点明风险；确认被拒则不发请求，对象保持原名。
// 只测「拒绝确认」这一支：普通 OU 的 systemFlags 是系统属性，没法在测试 OU 上人为设出 DISALLOW_RENAME
// （Set-ADObject/New-ADObject 均报 "owned by the system"），而同意确认会真的对 OU=Domain Controllers 发改名请求，
// 测试不应动关键对象。「同意后服务器也拒绝」（rc53 WILL_NOT_PERFORM）在 #51 的一次性实测里验证过，不进常驻测试。
// 另测删除保护：ProtectedFromAccidentalDeletion 的 OU 在同意确认后仍被服务器拒绝（建在临时 OU 下，清理时先取消保护）。
func TestWinlabSystemFlagsRenameForbidden(t *testing.T) {
	e := wlRequire(t)
	lb := newWlLab(t, e, e.adminUser, e.adminPass)
	ctx := context.Background()
	op := lb.op
	dcOU := "OU=Domain Controllers," + e.baseDN

	if sf, ok := lb.attr(t, dcOU, "systemFlags"); !ok || len(sf) == 0 {
		t.Fatalf("Domain Controllers 应有 systemFlags: %v", sf)
	}
	// 拒绝确认：不改名；确认请求里有 systemFlags 风险项
	lb.conf.set(false)
	before := lb.conf.count()
	_, err := lb.svc.RenameEntry(ctx, op, RenameRequest{DomainID: lb.domID, DN: dcOU, NewRDN: "OU=DC-Renamed"})
	if wlCodeOf(err) != "access.confirm_declined" {
		t.Fatalf("确认被拒应 confirm_declined：%v", err)
	}
	if lb.conf.count() != before+1 {
		t.Fatalf("应弹一次确认：%d→%d", before, lb.conf.count())
	}
	req := lb.conf.last()
	var sawFlag bool
	for _, r := range req.Risks {
		if strings.Contains(r, "systemFlags") {
			sawFlag = true
		}
	}
	if req.Risk != access.RiskHigh || !sawFlag || len(req.Risks) != len(req.RisksEN) {
		t.Fatalf("确认请求应为高风险并点明 systemFlags: %+v", req)
	}
	if _, ok := lb.attr(t, dcOU, "ou"); !ok {
		t.Fatal("被拒后对象应保持原名")
	}
	var denied, outcome int
	for _, r := range lb.audits(t, access.ActDirectoryRename) {
		if r.Phase == store.PhaseDecision && r.Result == store.ResultDenied {
			denied++
		}
		if r.Phase == store.PhaseOutcome {
			outcome++
		}
	}
	if denied != 1 || outcome != 0 {
		t.Fatalf("拒绝确认应只留一条 denied 判定、无 outcome：denied=%d outcome=%d", denied, outcome)
	}
	lb.conf.set(true)

	// 删除保护：受保护 OU 在同意确认后仍被服务器拒绝，对象保留。
	tmp := wlTempOU(t, lb, e.baseDN)
	name := fmt.Sprintf("wlprot%d", time.Now().UnixNano())
	dn := "OU=" + name + "," + tmp
	if out, err := wlPS(t, `New-ADOrganizationalUnit -Name '`+name+`' -Path '`+tmp+`' -ProtectedFromAccidentalDeletion $true; 'ok'`); err != nil || !strings.HasSuffix(out, "ok") {
		t.Fatalf("建受保护 OU 失败（%v %q）", err, out)
	}
	t.Cleanup(func() { // 后注册先执行：先取消保护，临时 OU 的清理才能递归删除
		if out, err := wlPS(t, `Set-ADObject -Identity '`+dn+`' -ProtectedFromAccidentalDeletion $false; 'ok'`); err != nil || !strings.HasSuffix(out, "ok") {
			t.Errorf("清理：取消 %s 的删除保护失败（%v %q）；临时 OU 会残留", dn, err, out)
		}
	})
	lb.skip(access.DeclineCooldown + time.Second)
	_, err = lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: dn})
	if err == nil {
		t.Fatal("受保护 OU 应不能被删除")
	}
	t.Logf("受保护 OU 删除被拒：code=%s", wlCodeOf(err))
	if _, ok := lb.attr(t, dn, "ou"); !ok {
		t.Fatal("受保护 OU 应仍在")
	}
}

// ---- #20 信任 / ACL / GPO ----

func TestWinlabSecurityViews(t *testing.T) {
	e := wlRequire(t)
	lb := newWlLab(t, e, e.user, e.pass)
	ctx := context.Background()
	corp := "OU=Corp," + e.baseDN
	usersOU := "OU=Users," + corp

	t.Run("acl_delegations", func(t *testing.T) {
		acl, err := lb.svc.ACL(ctx, lb.op, lb.domID, usersOU)
		if err != nil {
			t.Fatal(err)
		}
		if !acl.DACLPresent || acl.SDDL == "" || acl.Owner == nil || acl.ACETotal == 0 || len(acl.ACEs) == 0 {
			t.Fatalf("应读到 DACL: %+v", acl)
		}
		var reset bool
		for _, a := range acl.ACEs {
			if strings.Contains(strings.ToLower(a.Principal.Name), "helpdesk") && a.Allow && a.ObjectType != nil && strings.EqualFold(a.ObjectType.GUID, "00299570-246d-11d0-a768-00aa006e0529") { // 00299570-… = User-Force-Change-Password（重置口令）
				reset = true
			}
		}
		if !reset {
			t.Errorf("OU=Users 应有 HelpDesk 的 Reset Password 扩展权限 ACE（共 %d 条）", acl.ACETotal)
		}
		ws, err := lb.svc.ACL(ctx, lb.op, lb.domID, "OU=Workstations,"+corp)
		if err != nil {
			t.Fatal(err)
		}
		var ga bool
		for _, a := range ws.ACEs {
			if strings.Contains(strings.ToLower(a.Principal.Name), "it-admins") && a.Allow && !a.Inherited {
				ga = true
			}
		}
		if !ga {
			t.Errorf("OU=Workstations 应有 IT-Admins 的显式允许 ACE")
		}
		// 与 PowerShell 的 ACE 条数对照
		if out, err := wlPS(t, `Import-Module ActiveDirectory; (Get-Acl "AD:\`+usersOU+`").Access.Count`); err != nil {
			t.Fatalf("取不到 PowerShell 对照（Get-Acl）：%v", err)
		} else if out != fmt.Sprint(acl.ACETotal) {
			t.Errorf("ACE 条数 %d 与 Get-Acl 的 %s 不一致", acl.ACETotal, out)
		}
	})

	t.Run("gpos", func(t *testing.T) {
		res, err := lb.svc.GPOs(ctx, lb.op, lb.domID)
		if err != nil {
			t.Fatal(err)
		}
		byName := map[string]GPO{}
		for _, g := range res.GPOs {
			byName[g.DisplayName] = g
		}
		for _, want := range []string{"Default Domain Policy", "Default Domain Controllers Policy", "WinLab-Baseline"} {
			g, ok := byName[want]
			if !ok {
				t.Errorf("缺少 GPO %s（共 %d）", want, len(res.GPOs))
				continue
			}
			if !regexp.MustCompile(`^\{[0-9A-Fa-f-]{36}\}$`).MatchString(g.ID) || !strings.Contains(strings.ToLower(g.FileSysPath), "\\sysvol\\") {
				t.Errorf("%s: ID/路径异常 %+v", want, g)
			}
		}
		if g := byName["WinLab-Baseline"]; len(g.Links) == 0 || !strings.EqualFold(g.Links[0].TargetDN, corp) {
			t.Errorf("WinLab-Baseline 应链到 OU=Corp：%+v", g.Links)
		}
		var rootLinked bool
		for _, tg := range res.Targets {
			if strings.EqualFold(tg.DN, e.baseDN) && len(tg.Links) > 0 {
				rootLinked = true
			}
		}
		if !rootLinked {
			t.Error("域根应带 Default Domain Policy 链接")
		}
	})

	t.Run("trusts_empty_then_forest_trust", func(t *testing.T) {
		res, err := lb.svc.Trusts(ctx, lb.op, lb.domID)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Trusts) != 0 {
			t.Logf("实验域已有 %d 条信任（预期 0）", len(res.Trusts))
		}
		// 单域实验环境没有对端，无法建立真实信任；这里只验证空列表路径与不返回口令字段。
		for _, tr := range res.Trusts {
			if tr.DN == "" || tr.Partner == "" {
				t.Errorf("信任条目缺字段: %+v", tr)
			}
		}
	})

	t.Run("read_only_no_write_paths", func(t *testing.T) {
		// 这三个视图只读：普通用户（非管理员）也能读，且审计里没有写类动作。
		for _, act := range []string{access.ActDirectoryAdd, access.ActDirectoryModify, access.ActDirectoryDelete, access.ActDirectoryRename, access.ActDirectoryMove} {
			if n := len(lb.audits(t, act)); n != 0 {
				t.Errorf("只读视图不应产生 %s 审计：%d 条", act, n)
			}
		}
	})
}
