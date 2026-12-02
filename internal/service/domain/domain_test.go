package domain

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

// fakeDialer 只用于单测：记录收到的 Endpoint/Auth，返回预设结果。
type fakeDialer struct {
	mu    sync.Mutex
	calls []ldapx.Endpoint
	auths []ldapx.Auth
	err   error
	peer  *x509.Certificate // 非空：模拟 TLS 握手里服务器出示的叶证书，按 ep.TLS.Pins 做与 ldapx 相同的 pin 校验
	fetch int
}

// FetchCert 返回 peer 的指纹（没有设置 peer 时返回错误）。
func (f *fakeDialer) FetchCert(_ context.Context, ep ldapx.Endpoint) (certpin.Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fetch++
	f.calls = append(f.calls, ep)
	if f.peer == nil {
		return certpin.Info{}, errors.New("no peer")
	}
	return certpin.Describe(f.peer), nil
}

func (f *fakeDialer) Dial(_ context.Context, ep ldapx.Endpoint, a ldapx.Auth, report diag.Reporter) (ldapx.Conn, error) {
	f.mu.Lock()
	f.calls = append(f.calls, ep)
	f.auths = append(f.auths, a)
	f.mu.Unlock()
	if report != nil {
		report(diag.StageResult{Stage: diag.StageTCP, Status: diag.StatusOK, Elapsed: time.Millisecond})
	}
	if f.peer != nil && ep.TLS.Observer != nil {
		cfg := &tls.Config{}
		certpin.Apply(cfg, ep.Host, ep.TLS.Pins, ep.TLS.Observer)
		if err := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{f.peer}}); err != nil {
			var me *certpin.MismatchError
			if errors.As(err, &me) {
				return nil, diag.New(diag.StageTLS, ldapx.CodePinMismatch, "服务器证书的公钥与已固定的指纹不一致", "", false, err)
			}
			return nil, err
		}
	}
	if f.err != nil {
		return nil, f.err
	}
	return fakeConn{}, nil
}

type fakeConn struct{}

func (fakeConn) RootDSE(context.Context) (ldapx.RootDSE, error) {
	return ldapx.RootDSE{DefaultNamingContext: "DC=lab,DC=test", NamingContexts: []string{"DC=lab,DC=test"}, DNSHostName: "dc1.lab.test"}, nil
}
func (fakeConn) Search(context.Context, ldapx.SearchRequest) ([]ldapx.Entry, error) { return nil, nil }
func (fakeConn) SearchPage(context.Context, ldapx.PageRequest) (ldapx.PageResult, error) {
	return ldapx.PageResult{Done: true}, nil
}
func (fakeConn) Alive() bool  { return true }
func (fakeConn) Secure() bool { return true }
func (fakeConn) Close() error { return nil }

// 连接测试不做任何写操作；被调用说明测试路径越界。
func (fakeConn) Add(context.Context, string, []ldapx.NewAttr) error   { return errNoWrite }
func (fakeConn) Modify(context.Context, string, []ldapx.Change) error { return errNoWrite }
func (fakeConn) Delete(context.Context, string) error                 { return errNoWrite }
func (fakeConn) DeleteTree(context.Context, string) error             { return errNoWrite }
func (fakeConn) ModifyDN(context.Context, string, string, string, bool) error {
	return errNoWrite
}

var errNoWrite = errors.New("fakeConn: 不应有写操作")

type fakeCreds struct{}

func (fakeCreds) Resolve(context.Context, string) (credential.Resolved, error) {
	return credential.Resolved{Info: credential.Info{ID: "c1", Username: "u"}, Secret: secret.FromString("pw")}, nil
}

type scriptedConfirm struct {
	answer    bool
	reqs      []access.ConfirmRequest
	onConfirm func(access.ConfirmRequest) // 模拟确认框等待期间别处发生的改动
}

func (c *scriptedConfirm) Confirm(_ context.Context, r access.ConfirmRequest) (bool, error) {
	c.reqs = append(c.reqs, r)
	if c.onConfirm != nil {
		c.onConfirm(r)
	}
	return c.answer, nil
}

type env struct {
	svc  *Service
	rec  *audit.Recorder
	g    *access.Guard
	conf *scriptedConfirm
	dial *fakeDialer
	st   store.Store
	adv  func(time.Duration) // 推进 Guard 时钟，越过取消冷却
}

var op = access.Local("tester")

func setup(t *testing.T) env {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	g.SetResolver(testResolver{})
	accesstest.EnableWrites(t, db)
	conf := &scriptedConfirm{answer: true}
	g.SetConfirmer(conf)
	d := &fakeDialer{}
	clock := time.Now()
	g.SetClock(func() time.Time { return clock })
	return env{New(db, g, fakeCreds{}, d), rec, g, conf, d, db, func(x time.Duration) { clock = clock.Add(x) }}
}

func base() Input {
	return Input{Name: "lab", Servers: []Server{{Host: "dc1.lab.test"}}, Transport: TransportLDAPS, AuthType: AuthSimple, ReadOnly: true}
}

func audits(t *testing.T, e env) []store.AuditRecord {
	t.Helper()
	rs, _, err := e.rec.List(context.Background(), store.AuditFilter{}, store.Page{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestCreateValidatesAndDefaults(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	bad := []Input{
		{},
		{Name: "x", Servers: []Server{{Host: "bad host!"}}, Transport: TransportLDAPS, AuthType: AuthSimple},
		{Name: "x", Servers: []Server{{Host: "a"}}, Transport: "tcp", AuthType: AuthSimple},
		{Name: "x", Servers: []Server{{Host: "a"}}, Transport: TransportLDAPS, AuthType: AuthKerberos},
	}
	for i, in := range bad {
		if _, err := e.svc.Create(ctx, op, in); err == nil {
			t.Errorf("bad[%d] 应被拒绝", i)
		}
	}
	info, err := e.svc.Create(ctx, op, base())
	if err != nil {
		t.Fatal(err)
	}
	if info.EffectivePort != 636 || info.TimeoutSec != 10 {
		t.Fatalf("默认值不对: %+v", info)
	}
	if _, err := e.svc.Create(ctx, op, base()); err == nil || !strings.Contains(err.Error(), CodeNameTaken) {
		t.Fatalf("重名应报 %s，得到 %v", CodeNameTaken, err)
	}
}

// 安全降级（关只读 / 跳过证书校验 / 允许明文绑定）必须经原生确认；被取消则不改库。
func TestSecurityDowngradeRequiresConfirm(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	info, err := e.svc.Create(ctx, op, base())
	if err != nil {
		t.Fatal(err)
	}
	n := len(e.conf.reqs)
	in := toInputInfo(info)
	in.ReadOnly = false
	in.TLSSkipVerify = true
	e.conf.answer = false
	if _, err := e.svc.Update(ctx, op, info.ID, in); err == nil {
		t.Fatal("取消确认应失败")
	}
	if len(e.conf.reqs) != n+1 {
		t.Fatal("降级必须弹确认")
	}
	cur, _ := e.svc.Get(ctx, op, info.ID)
	if !cur.ReadOnly || cur.TLSSkipVerify {
		t.Fatalf("被取消的降级不得生效: %+v", cur)
	}
	e.conf.answer = true
	e.adv(access.DeclineCooldown + time.Second)
	if _, err := e.svc.Update(ctx, op, info.ID, in); err != nil {
		t.Fatal(err)
	}
	// 非降级的修改不弹窗。
	n = len(e.conf.reqs)
	in.Name = "lab2"
	if _, err := e.svc.Update(ctx, op, info.ID, in); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != n {
		t.Fatal("非降级修改不应弹确认")
	}
}

func toInputInfo(i Info) Input {
	return Input{Name: i.Name, DNSName: i.DNSName, BaseDN: i.BaseDN, NetBIOSName: i.NetBIOSName, Servers: i.Servers, Port: i.Port, Transport: i.Transport,
		UseGC: i.UseGC, AuthType: i.AuthType, CredentialID: i.CredentialID, Realm: i.Realm, KDCs: i.KDCs, TLSCAPEM: i.TLSCAPEM, TimeoutSec: i.TimeoutSec,
		TLSSkipVerify: i.TLSSkipVerify, AllowPlaintextBind: i.AllowPlaintextBind, ReadOnly: i.ReadOnly}
}

// 明文 389 + 凭据且未开启 AllowPlaintextBind：Guard 拒绝，拨号器一次都不会被调用，审计里有 denied。
func TestPlaintextBindRefusedWithoutDial(t *testing.T) {
	e := setup(t)
	in := base()
	in.Transport = TransportLDAP
	in.CredentialID = "c1"
	res, err := e.svc.TestDraft(context.Background(), op, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Error == nil || res.Error.Code != access.CodePlaintextRefused {
		t.Fatalf("应返回 plaintext_refused: %+v", res)
	}
	if len(e.dial.calls) != 0 {
		t.Fatal("被拒绝时不得拨号")
	}
	var denied bool
	for _, r := range audits(t, e) {
		if r.Result == store.ResultDenied {
			denied = true
		}
	}
	if !denied {
		t.Fatal("拒绝必须留痕")
	}
}

// 开启 AllowPlaintextBind 后：高风险、要原生确认，通过后才拨号，且审计 risk=high。
func TestPlaintextBindAllowedIsHighRiskConfirmed(t *testing.T) {
	e := setup(t)
	in := base()
	in.Transport = TransportLDAP
	in.CredentialID = "c1"
	in.AllowPlaintextBind = true
	e.conf.answer = false
	res, _ := e.svc.TestDraft(context.Background(), op, in, nil)
	if res.OK || len(e.dial.calls) != 0 {
		t.Fatal("取消确认不得拨号")
	}
	e.conf.answer = true
	e.adv(access.DeclineCooldown + time.Second)
	res, err := e.svc.TestDraft(context.Background(), op, in, nil)
	if err != nil || !res.OK || len(e.dial.calls) != 1 {
		t.Fatalf("res=%+v err=%v calls=%d", res, err, len(e.dial.calls))
	}
	last := e.conf.reqs[len(e.conf.reqs)-1]
	if last.Risk != access.RiskHigh || !strings.Contains(strings.Join(last.Risks, "|"), "只保护口令") || !strings.Contains(strings.Join(last.RisksEN, "|"), "only the password is protected") {
		t.Fatalf("确认文案缺关键提示: %+v", last)
	}
	if res.Discovery == nil || res.Discovery.BaseDN != "DC=lab,DC=test" {
		t.Fatalf("discovery = %+v", res.Discovery)
	}
}

func TestTestPersistsResultAndNotifies(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	info, _ := e.svc.Create(ctx, op, base())
	var got []Info
	e.svc.SetNotify(func(i Info) { got = append(got, i) })
	var stages []Stage
	res, err := e.svc.Test(ctx, op, info.ID, sinkFn(func(s Stage) error { stages = append(stages, s); return nil }))
	if err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	cur, _ := e.svc.Get(ctx, op, info.ID)
	if cur.LastTestStatus != "ok" || cur.LastTestAt == nil || len(cur.NamingContexts) != 1 {
		t.Fatalf("最近一次测试未落库: %+v", cur)
	}
	if len(got) != 1 || len(stages) == 0 {
		t.Fatalf("通知=%d 阶段=%d", len(got), len(stages))
	}
	// 判定 + 结果两条记录用同一个 request_id。
	byReq := map[string]int{}
	for _, r := range audits(t, e) {
		if r.Action == access.ActDomainTest {
			byReq[r.RequestID]++
		}
	}
	for id, n := range byReq {
		if n != 2 {
			t.Fatalf("request %s 有 %d 条记录，应为 2（判定+结果）", id, n)
		}
	}
}

func TestDialFailureIsResultNotError(t *testing.T) {
	e := setup(t)
	e.dial.err = diag.New(diag.StageTCP, "net.tcp.refused", "连接被拒绝", "检查端口", true, errors.New("refused"))
	res, err := e.svc.TestDraft(context.Background(), op, base(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Error == nil || res.Error.Code != "net.tcp.refused" {
		t.Fatalf("%+v", res)
	}
	var outcomeErr bool
	for _, r := range audits(t, e) {
		if r.Phase == "outcome" && r.Result == store.ResultError {
			outcomeErr = true
		}
	}
	if !outcomeErr {
		t.Fatal("失败应记 outcome=error")
	}
}

type sinkFn func(Stage) error

func (f sinkFn) Send(s Stage) error { return f(s) }

// 评审 #57：草稿里「跳过证书校验 + 已保存凭据」不得以低风险把口令发往任意主机——必须原生确认，取消则不拨号。
func TestDraftSkipVerifyWithCredentialIsHighRiskConfirmed(t *testing.T) {
	e := setup(t)
	in := base()
	in.CredentialID = "c1"
	in.TLSSkipVerify = true
	in.Servers = []Server{{Host: "evil.example.test"}}

	e.conf.answer = false
	res, _ := e.svc.TestDraft(context.Background(), op, in, nil)
	if res.OK || len(e.dial.calls) != 0 {
		t.Fatalf("取消确认不得拨号: %+v calls=%d", res, len(e.dial.calls))
	}
	if len(e.conf.reqs) != 1 || e.conf.reqs[0].Risk != access.RiskHigh || !strings.Contains(strings.Join(e.conf.reqs[0].Risks, "|"), "跳过证书校验") || len(e.conf.reqs[0].RisksEN) != 1 {
		t.Fatalf("确认请求不对: %+v", e.conf.reqs)
	}
	if len(e.conf.reqs[0].Targets) != 1 || e.conf.reqs[0].Targets[0] != "evil.example.test" {
		t.Fatalf("确认框应列出目标主机: %+v", e.conf.reqs[0].Targets)
	}

	e.conf.answer = true
	e.adv(access.DeclineCooldown + time.Second)
	res, err := e.svc.TestDraft(context.Background(), op, in, nil)
	if err != nil || !res.OK || len(e.dial.calls) != 1 {
		t.Fatalf("确认后应拨号: res=%+v err=%v calls=%d", res, err, len(e.dial.calls))
	}
	var high bool
	for _, r := range audits(t, e) {
		if r.Action == access.ActDomainTest && r.Risk == string(access.RiskHigh) {
			high = true
		}
	}
	if !high {
		t.Fatal("审计里应有 risk=high 的域测试记录")
	}
}

// 不带凭据，或不跳过校验：测试不弹确认。
func TestDraftWithoutSkipVerifyOrCredentialNoConfirm(t *testing.T) {
	e := setup(t)
	for _, mod := range []func(*Input){
		func(in *Input) { in.TLSSkipVerify = true }, // 跳过校验但没有凭据
		func(in *Input) { in.CredentialID = "c1" },  // 有凭据但校验开启
	} {
		in := base()
		mod(&in)
		res, err := e.svc.TestDraft(context.Background(), op, in, nil)
		if err != nil || !res.OK {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	}
	if len(e.conf.reqs) != 0 {
		t.Fatalf("不应弹确认: %+v", e.conf.reqs)
	}
}

// 已开启跳过校验时，修改服务器地址/凭据/CA 算降级，要确认。
func TestSkipVerifyDomainTargetChangeRequiresConfirm(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	in := base()
	in.TLSSkipVerify = true
	info, err := e.svc.Create(ctx, op, in)
	if err != nil {
		t.Fatal(err)
	}
	n := len(e.conf.reqs)
	next := toInputInfo(info)
	next.Servers = []Server{{Host: "other.lab.test"}}
	if _, err := e.svc.Update(ctx, op, info.ID, next); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != n+1 || e.conf.reqs[n].Risk != access.RiskHigh {
		t.Fatalf("改服务器应弹高风险确认: %+v", e.conf.reqs[n:])
	}
	n = len(e.conf.reqs)
	next.Name = "lab-renamed"
	if _, err := e.svc.Update(ctx, op, info.ID, next); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != n {
		t.Fatal("只改名不应弹确认")
	}
}

// 回归（#63 评审）：同时出现全部四类降级时，中英文条数一致、逐条交给确认框（不再拼进会被截断的一行摘要）。
func TestWriteRequestCarriesEveryDowngradeInBothLanguages(t *testing.T) {
	cur := &store.Domain{TLSSkipVerify: true, ReadOnly: true, Servers: []store.Server{{Host: "a"}}}
	in := Input{Name: "lab", TLSSkipVerify: true, AllowPlaintextBind: true, ReadOnly: false, Servers: []Server{{Host: "b"}}}
	zh, en := downgradeTexts(cur, in)
	if len(zh) != 3 || len(en) != 3 {
		t.Fatalf("zh=%d en=%d: %v", len(zh), len(en), zh)
	}
	in2 := Input{Name: "lab", TLSSkipVerify: true, AllowPlaintextBind: true, Servers: []Server{{Host: "b"}}}
	zh, en = downgradeTexts(nil, in2)
	svc := &Service{}
	req := svc.writeRequest(access.Local("op"), access.ActDomainCreate, "id", in2, zh, en, "新建域 lab", "Create domain lab")
	if req.Risk != access.RiskHigh || len(req.Risks) != 2 || len(req.RisksEN) != 2 {
		t.Fatalf("risks zh=%v en=%v risk=%v", req.Risks, req.RisksEN, req.Risk)
	}
	if strings.Contains(req.SummaryEN, "plaintext") || strings.Contains(req.Summary, "明文") {
		t.Fatalf("摘要只应是一句短说明，风险项走 Risks: %q / %q", req.Summary, req.SummaryEN)
	}
}
