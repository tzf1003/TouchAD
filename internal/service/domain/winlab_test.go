//go:build winlab

package domain

// 域服务对本机 Windows 域实验环境（deploy/windows-lab）的端到端测试：LDAPS/StartTLS/GC 连接、明文绑定拒绝、
// 证书固定（#60/#68）与 Kerberos（GSSAPI over TLS，含 mutual 绑定），经 Guard 与审计。不进 CI。
//
//	deploy/windows-lab/winlab.sh test ./internal/service/domain/...

import (
	"context"
	"os"
	"path/filepath"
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

type wlSink struct{ stages []Stage }

func (s *wlSink) Send(st Stage) error { s.stages = append(s.stages, st); return nil }

type wlYes struct{}

func (wlYes) Confirm(context.Context, access.ConfirmRequest) (bool, error) { return true, nil }

type wlEnv struct {
	svc                                               *Service
	rec                                               *audit.Recorder
	db                                                store.Store
	credID                                            string
	host, addr, domain, realm, baseDN, user, pass, ca string
}

func newWlEnv(t *testing.T) wlEnv {
	t.Helper()
	if os.Getenv("TOUCHAD_WINLAB") != "1" {
		t.Skip("未设置 TOUCHAD_WINLAB=1；先 deploy/windows-lab/winlab.sh up，再用 `winlab.sh test` 运行")
	}
	g := func(k string) string {
		v := os.Getenv("TOUCHAD_WINLAB_" + k)
		if v == "" {
			t.Fatalf("缺少环境变量 TOUCHAD_WINLAB_%s", k)
		}
		return v
	}
	e := wlEnv{host: g("DC_HOST"), addr: g("DC_ADDR"), domain: g("DOMAIN"), realm: g("REALM"), baseDN: g("BASE_DN"), user: g("USER"), pass: g("PASSWORD")}
	b, err := os.ReadFile(g("CA_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	e.ca = string(b)
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "wl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	e.db = db
	e.rec = audit.New(db.Audit())
	gd := access.NewGuard(db, e.rec, nil, nil)
	accesstest.EnableWrites(t, db)
	gd.SetConfirmer(wlYes{})
	creds := credential.New(db, gd, secret.NewVault(&wlKS{}))
	e.svc = New(db, gd, creds, ldapx.NetDialer{})
	cred, err := creds.Create(context.Background(), access.Local("winlab"), credential.CreateInput{Name: "alice", Username: e.user + "@" + e.domain, Secret: secret.FromString(e.pass)})
	if err != nil {
		t.Fatal(err)
	}
	e.credID = cred.ID
	return e
}

func (e wlEnv) input(name string, mut func(*Input)) Input {
	in := Input{Name: name, Servers: []Server{{Host: e.host, Addr: e.addr}}, Transport: TransportLDAPS, AuthType: AuthSimple, CredentialID: e.credID, ReadOnly: true}
	if mut != nil {
		mut(&in)
	}
	return in
}

func stageNames(s *wlSink) string {
	var n []string
	for _, st := range s.stages {
		n = append(n, st.Stage)
	}
	return strings.Join(n, ",")
}

func TestWinlabDomainConnectionTest(t *testing.T) {
	e := newWlEnv(t)
	ctx := context.Background()
	op := access.Local("winlab")
	cases := []struct {
		name string
		mut  func(*Input)
		want []string
	}{
		{"ldaps", func(in *Input) { in.TLSCAPEM = e.ca }, []string{"tcp", "tls", "bind", "rootdse"}},
		{"starttls", func(in *Input) { in.Transport = TransportStartTLS; in.TLSCAPEM = e.ca }, []string{"tcp", "tls", "bind", "rootdse"}},
		{"gc-ldaps", func(in *Input) { in.UseGC = true; in.TLSCAPEM = e.ca }, []string{"tcp", "tls", "bind", "rootdse"}},
		{"kerberos", func(in *Input) {
			in.TLSCAPEM = e.ca
			in.AuthType = AuthKerberos
			in.Realm = e.realm
			in.KDCs = []string{e.addr + ":88"}
		}, []string{"tcp", "tls", "bind", "rootdse"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := e.input("wl-"+tc.name, tc.mut)
			info, err := e.svc.Create(ctx, op, in)
			if err != nil {
				t.Fatal(err)
			}
			sink := &wlSink{}
			res, err := e.svc.Test(ctx, op, info.ID, sink)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "kerberos" && os.Getenv("TOUCHAD_WINLAB_POLICY") == "strict" {
				// 已知限制（ARCHITECTURE.md §6.2）：LdapEnforceChannelBinding=2 时 Kerberos 缺通道绑定，应得到明确诊断而非泛化的认证失败。
				if res.OK || res.Error == nil || res.Error.Code != "ldap.bind.channel_binding" {
					t.Fatalf("strict 策略下 Kerberos 应报 ldap.bind.channel_binding: %+v", res)
				}
				return
			}
			if !res.OK || !res.Secure || res.Discovery == nil || !strings.EqualFold(res.Discovery.BaseDN, e.baseDN) {
				t.Fatalf("真实 Windows 域控测试应成功: %+v", res)
			}
			for _, w := range tc.want {
				if !strings.Contains(stageNames(sink), w) {
					t.Errorf("缺少阶段 %s: %s", w, stageNames(sink))
				}
			}
			got, _ := e.svc.Get(ctx, op, info.ID)
			if got.LastTestStatus != "ok" {
				t.Errorf("结果应落库: %+v", got)
			}
		})
	}
	// 审计里没有口令明文，哈希链完好。
	all, _, _ := e.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 500})
	for _, r := range all {
		if strings.Contains(string(r.Detail), e.pass) {
			t.Fatalf("审计记录 %s（%s）里出现了口令明文（已省略内容）", r.ID, r.Action)
		}
	}
	if v, err := e.rec.Verify(ctx); err != nil || !v.OK {
		t.Fatalf("哈希链应完好: %+v %v", v, err)
	}
}

func TestWinlabPlaintextBindRefusedByDefault(t *testing.T) {
	e := newWlEnv(t)
	ctx := context.Background()
	op := access.Local("winlab")
	res, err := e.svc.TestDraft(ctx, op, e.input("plain", func(in *Input) { in.Transport = TransportLDAP }), &wlSink{})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Error == nil || res.Error.Code != access.CodePlaintextRefused {
		t.Fatalf("明文绑定应被客户端拒绝（即使 Windows 域控默认接受）: %+v", res)
	}
	denied, _, _ := e.rec.List(ctx, store.AuditFilter{Result: store.ResultDenied}, store.Page{Limit: 10})
	if len(denied) == 0 {
		t.Fatal("拒绝应进审计")
	}
}

// 不导入 CA：取指纹 → 确认 → 固定 → 通过；取消固定后回到不受信任的颁发者。覆盖 LDAPS 与 StartTLS 两条路径。
func TestWinlabPinCertificateEndToEnd(t *testing.T) {
	e := newWlEnv(t)
	ctx := context.Background()
	op := access.Local("winlab")
	for _, tr := range []struct {
		name string
		t    string
	}{{"ldaps", TransportLDAPS}, {"starttls", TransportStartTLS}} {
		t.Run(tr.name, func(t *testing.T) {
			info, err := e.svc.Create(ctx, op, e.input("wl-pin-"+tr.name, func(in *Input) { in.Transport = tr.t }))
			if err != nil {
				t.Fatal(err)
			}
			if res, err := e.svc.Test(ctx, op, info.ID, nil); err != nil || res.OK {
				t.Fatalf("没有 CA 也没有 pin：应因颁发者不受信任而失败: %+v %v", res, err)
			}
			pinned, err := e.svc.PinCertificate(ctx, op, info.ID, e.host, PinReplace)
			if err != nil {
				t.Fatal(err)
			}
			if len(pinned.TLSPins) != 1 || len(pinned.TLSPins[0].SPKISHA256) != 64 {
				t.Fatalf("pin 未写入: %+v", pinned.TLSPins)
			}
			res, err := e.svc.Test(ctx, op, info.ID, nil)
			if err != nil || !res.OK {
				t.Fatalf("固定后应连接成功: %+v %v", res, err)
			}
			if _, err := e.svc.UnpinCertificate(ctx, op, info.ID, e.host, ""); err != nil {
				t.Fatal(err)
			}
			if res, _ := e.svc.Test(ctx, op, info.ID, nil); res.OK {
				t.Fatal("移除 pin 后应回到普通校验并失败")
			}
		})
	}
	recs, _, err := e.rec.List(ctx, store.AuditFilter{Action: string(access.ActDomainTLSPin)}, store.Page{Limit: 20})
	if err != nil || len(recs) != 8 { // 2 个传输 × (固定+取消) × (判定+结果)
		t.Fatalf("应有 8 条 domain.tls_pin 审计: %d %v", len(recs), err)
	}
}

// 指纹与服务器证书不一致（把已固定的 pin 改成另一把公钥）：不回退到 CA 链（即使导入了 CA），也不发送凭据。
func TestWinlabPinMismatchNoFallback(t *testing.T) {
	e := newWlEnv(t)
	ctx := context.Background()
	op := access.Local("winlab")
	info, err := e.svc.Create(ctx, op, e.input("wl-pin-bad", func(in *Input) { in.TLSCAPEM = e.ca })) // 有 CA：本可通过链校验
	if err != nil {
		t.Fatal(err)
	}
	if res, err := e.svc.Test(ctx, op, info.ID, nil); err != nil || !res.OK {
		t.Fatalf("导入 CA 后应连接成功: %+v %v", res, err)
	}
	if _, err := e.svc.PinCertificate(ctx, op, info.ID, e.host, PinReplace); err != nil {
		t.Fatal(err)
	}
	cur, err := e.db.Domains().Get(ctx, info.ID)
	if err != nil || len(cur.TLSPins) != 1 {
		t.Fatalf("应有 1 个 pin: %+v %v", cur.TLSPins, err)
	}
	bad := cur.TLSPins[0]
	bad.SPKISHA256 = strings.Repeat("ab", 32)
	if err := e.db.Domains().SetTLSPins(ctx, info.ID, cur.TLSPins, []store.TLSPin{bad}, time.Now()); err != nil {
		t.Fatal(err)
	}
	sink := &wlSink{}
	res, err := e.svc.Test(ctx, op, info.ID, sink)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Error == nil || res.Error.Code != ldapx.CodePinMismatch || res.PinMismatch == nil {
		t.Fatalf("错误 pin 应失败并给出并排对照，不得回退到 CA 链: %+v", res)
	}
	if strings.Contains(stageNames(sink), "bind") {
		for _, st := range sink.stages {
			if st.Stage == "bind" && st.Status == "ok" {
				t.Fatalf("pin 校验失败后不应完成 bind: %s", stageNames(sink))
			}
		}
	}
	got, _ := e.svc.Get(ctx, op, info.ID)
	if got.LastTestStatus != StatusTLSError {
		t.Errorf("状态应为 tls_error: %q", got.LastTestStatus)
	}
}
