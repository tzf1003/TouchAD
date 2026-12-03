package sshconn

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/sshx"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/deviceconn"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const (
	testPassword = "s3cret-Pw-do-not-log"
	testIP       = "10.0.0.5" // 台账登记的 IP；fixedResolver 把任何主机名都解析到它
)

var op = access.Local("tester")

// fixedResolver 让任何主机名都解析到台账里登记的 IP：测试不触碰真实 DNS。
type fixedResolver struct{}

func (fixedResolver) LookupHost(context.Context, string) ([]string, error) {
	return []string{testIP}, nil
}

func (fixedResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, errors.New("测试中不解析 SRV")
}

type fakeCreds struct {
	kind     string
	resolved int
}

func (f *fakeCreds) Resolve(_ context.Context, id string) (credential.Resolved, error) {
	f.resolved++
	kind := f.kind
	if kind == "" {
		kind = credential.KindPassword
	}
	return credential.Resolved{Info: credential.Info{ID: id, Kind: kind, Username: "root"}, Secret: secret.FromString(testPassword)}, nil
}

// fakeSession 记录调用；仅存在于测试里（真实连接由 -tags integration 的容器测试覆盖）。
type fakeSession struct {
	mu     sync.Mutex
	execs  []string
	closed bool
}

func (f *fakeSession) Exec(_ context.Context, c remote.Command, o remote.Streams) (remote.ExecResult, error) {
	f.mu.Lock()
	f.execs = append(f.execs, c.Line)
	f.mu.Unlock()
	if o.Stdout != nil {
		_, _ = o.Stdout.Write([]byte("ok\n"))
	}
	return remote.ExecResult{ExitCode: 3}, nil
}
func (f *fakeSession) Shell(context.Context, remote.ShellOptions) (remote.Shell, error) {
	return &fakeShell{}, nil
}
func (f *fakeSession) Close() error { f.closed = true; return nil }

type fakeShell struct{ closed bool }

func (*fakeShell) Read([]byte) (int, error)    { return 0, errors.New("eof") }
func (*fakeShell) Write(b []byte) (int, error) { return len(b), nil }
func (s *fakeShell) Close() error              { s.closed = true; return nil }
func (*fakeShell) Resize(int, int) error       { return nil }
func (*fakeShell) Wait(context.Context) (int, error) {
	return 0, nil
}

type scriptedConfirm struct {
	answer bool
	reqs   []access.ConfirmRequest
	onAsk  func() // 弹框期间执行（模拟确认期间别处改动了记录）
}

func (c *scriptedConfirm) Confirm(_ context.Context, r access.ConfirmRequest) (bool, error) {
	c.reqs = append(c.reqs, r)
	if c.onAsk != nil {
		c.onAsk()
	}
	return c.answer, nil
}

func newHostKey(t *testing.T, host string, port int) sshx.HostKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sshx.HostKey{Host: host, Port: port, Type: k.Type(), Fingerprint: sshx.Fingerprint(k), Blob: k.Marshal(), Key: k}
}

type env struct {
	svc   *Service
	rec   *audit.Recorder
	conf  *scriptedConfirm
	creds *fakeCreds
	st    store.Store
	sess  *fakeSession
	key   *sshx.HostKey   // 服务器当前出示的主机密钥
	dials int             // 进入协议层拨号的次数
	eps   []sshx.Endpoint // 每次拨号收到的 Endpoint
	asset string          // setup 登记的默认资产（主机名 "h"，已放行）
	rule  string          // 默认资产的放行规则 ID
}

func setup(t *testing.T, writable bool) *env {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	g.SetResolver(fixedResolver{})
	if writable {
		accesstest.EnableWrites(t, db)
	}
	e := &env{rec: rec, conf: &scriptedConfirm{answer: true}, creds: &fakeCreds{}, st: db, sess: &fakeSession{}}
	g.SetConfirmer(e.conf)
	hk := newHostKey(t, "h", 22)
	e.key = &hk
	e.svc = New(db, g, e.creds, rsvc.New(g, rsvc.Deps{}, 0))
	e.svc.dial = func(ctx context.Context, ep sshx.Endpoint, auth sshx.Auth, verify sshx.HostKeyVerifier, _ diag.Reporter) (remote.Session, error) {
		e.dials++
		e.eps = append(e.eps, ep)
		if err := verify(ctx, *e.key); err != nil {
			return nil, err
		}
		if auth.Secret.IsEmpty() {
			t.Error("拨号时拿到空凭据")
		}
		return e.sess, nil
	}
	e.svc.fetch = func(context.Context, sshx.Endpoint) (sshx.HostKey, error) { return *e.key, nil }
	e.asset, e.rule = e.seed(t, "h", true)
	return e
}

// seed 在台账登记一台手工资产（主机名 host，IP testIP），并保存端口 22 的 SSH 连接配置；
// allow 为真时再放行它（资产级 allow 规则）。返回资产 ID 与规则 ID（未放行时规则 ID 为空）。
func (e *env) seed(t *testing.T, host string, allow bool) (string, string) {
	t.Helper()
	ctx := context.Background()
	asset := store.NewID()
	if err := e.st.Assets().Create(ctx, store.Asset{ID: asset, ProjectID: store.DefaultProjectID,
		Source: store.AssetSourceManual, Hostname: host, IP: testIP}); err != nil {
		t.Fatal(err)
	}
	setSSHPort(t, e.st, asset, 22)
	if !allow {
		return asset, ""
	}
	rule := store.NewID()
	if err := e.st.Scopes().CreateHostScope(ctx, store.HostScope{ID: rule, ProjectID: store.DefaultProjectID,
		Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, AssetID: asset, CreatedBy: string(op)}); err != nil {
		t.Fatal(err)
	}
	return asset, rule
}

// in 构造指向资产 asset 的连接请求；端口由该资产的远程连接配置决定（seed 写入 22）。
func in(asset string) ConnectInput {
	return ConnectInput{Target: Target{AssetID: asset}, CredentialID: "cred1"}
}

// setSSHPort 保存资产的 SSH 连接配置端口（整行 upsert，可重复调用改端口）。
func setSSHPort(t *testing.T, st store.Store, asset string, port int) {
	t.Helper()
	if err := st.DeviceConns().Put(context.Background(), store.DeviceConn{ProjectID: store.DefaultProjectID,
		AssetID: asset, Protocol: string(remote.ProtocolSSH), Port: port, UpdatedBy: "test", UpdatedAt: store.Now()}); err != nil {
		t.Fatal(err)
	}
}

func (e *env) audits(t *testing.T) []store.AuditRecord {
	t.Helper()
	rs, _, err := e.rec.List(context.Background(), store.AuditFilter{}, store.Page{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func codeOf(err error) string {
	var c interface{ ErrorCode() string }
	if errors.As(err, &c) {
		return c.ErrorCode()
	}
	return ""
}

// denyCode 取 Guard 拒绝的错误码（如 access.out_of_scope）；非拒绝返回空串。
func denyCode(err error) string {
	var de *access.DeniedError
	if errors.As(err, &de) {
		return de.Code
	}
	return ""
}

// 不在授权清单内的资产：拒绝发生在拨号与取凭据之前，并写入拒绝审计。
func TestOutOfScopeDeniedBeforeDial(t *testing.T) {
	e := setup(t, true)
	outside, _ := e.seed(t, "outside.lab.test", false)
	_, err := e.svc.Connect(context.Background(), op, in(outside))
	if !errors.Is(err, access.ErrDenied) || denyCode(err) != access.CodeOutOfScope {
		t.Fatalf("不在授权清单内必须拒绝：%v", err)
	}
	if e.dials != 0 || e.creds.resolved != 0 {
		t.Fatalf("拒绝前不得取凭据或拨号：dials=%d resolved=%d", e.dials, e.creds.resolved)
	}
	var denied bool
	for _, r := range e.audits(t) {
		if r.Action == access.ActRemoteSSHConnect && r.Result == store.ResultDenied {
			denied = true
		}
	}
	if !denied {
		t.Fatal("拒绝没有写审计")
	}
}

func TestTargetValidation(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, ConnectInput{}); codeOf(err) != CodeInvalidTarget {
		t.Errorf("未指定资产应被拒绝：%v", err)
	}
	if e.dials != 0 {
		t.Fatal("参数错误不得拨号")
	}
}

// 资产已放行但没有保存远程连接配置：以 remote.not_configured 拒绝，不取凭据、不拨号，并写审计。
func TestUnconfiguredDeviceRefusedAndAudited(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	asset, _ := e.seed(t, "nocfg.lab.test", true)
	if err := e.st.DeviceConns().Delete(ctx, store.DefaultProjectID, asset); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Connect(ctx, op, in(asset)); codeOf(err) != deviceconn.CodeNotConfigured {
		t.Fatalf("未配置远程连接必须以 %s 拒绝：%v", deviceconn.CodeNotConfigured, err)
	}
	if e.dials != 0 || e.creds.resolved != 0 {
		t.Fatalf("拒绝前不得取凭据或拨号：dials=%d resolved=%d", e.dials, e.creds.resolved)
	}
	var audited bool
	for _, r := range e.audits(t) {
		if r.Action == access.ActRemoteSSHConnect && r.TargetID == asset {
			audited = true
		}
	}
	if !audited {
		t.Fatal("未配置的拒绝没有写审计")
	}
}

// 拨号名与地址只来自台账与 Guard 的解析，调用方无法指定（T12）。
func TestDialTargetComesFromLedger(t *testing.T) {
	e := setup(t, true)
	sess, err := e.svc.Connect(context.Background(), op, in(e.asset))
	if err != nil {
		t.Fatal(err)
	}
	_ = sess.Close()
	if len(e.eps) != 1 || e.eps[0].Host != "h" || e.eps[0].Addr.String() != testIP || e.eps[0].Port != 22 {
		t.Fatalf("拨号目标应来自台账：%+v", e.eps)
	}
}

func TestTOFUConfirmsThenPins(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	asset, _ := e.seed(t, "Host.Lab.Test.", true)
	setSSHPort(t, e.st, asset, 2222)
	sess, err := e.svc.Connect(ctx, op, ConnectInput{Target: Target{AssetID: asset}, CredentialID: "c"})
	if err != nil {
		t.Fatal(err)
	}
	_ = sess.Close()
	if len(e.conf.reqs) != 1 {
		t.Fatalf("首次连接应弹一次确认：%d", len(e.conf.reqs))
	}
	c := e.conf.reqs[0]
	if c.Risk != access.RiskHigh || c.Digest != e.key.Fingerprint || !strings.HasPrefix(c.Digest, "SHA256:") {
		t.Fatalf("确认框必须是高风险并展示 SHA256 指纹：%+v", c)
	}
	if !strings.Contains(strings.Join(c.Targets, "\n"), e.key.Fingerprint) || !strings.Contains(strings.Join(c.Targets, "\n"), "host.lab.test:2222") {
		t.Fatalf("确认框须列出主机与指纹：%v", c.Targets)
	}
	if len(c.Risks) != len(c.RisksEN) {
		t.Fatal("风险项中英条数须一致")
	}
	hs, _ := e.svc.ListKnownHosts(ctx, "")
	if len(hs) != 1 || hs[0].Host != "host.lab.test" || hs[0].Port != 2222 || hs[0].Fingerprint != e.key.Fingerprint || hs[0].CreatedBy != string(op) {
		t.Fatalf("已知主机记录不对：%+v", hs)
	}
	// 第二次：已固定且一致 → 不再确认。
	if _, err := e.svc.Connect(ctx, op, ConnectInput{Target: Target{AssetID: asset}, CredentialID: "c"}); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != 1 {
		t.Fatal("已固定的主机不应再弹确认")
	}
	// 同主机不同端口是另一台服务：独立 TOFU（先把连接配置的端口改为 22）。
	setSSHPort(t, e.st, asset, 22)
	if _, err := e.svc.Connect(ctx, op, ConnectInput{Target: Target{AssetID: asset}, CredentialID: "c"}); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != 2 {
		t.Fatal("不同端口应各自首次确认")
	}
}

func TestTOFUDeclinedStoresNothing(t *testing.T) {
	e := setup(t, true)
	e.conf.answer = false
	_, err := e.svc.Connect(context.Background(), op, in(e.asset))
	if codeOf(err) != sshx.CodeHostKeyRejected {
		t.Fatalf("拒绝信任应返回 %s：%v", sshx.CodeHostKeyRejected, err)
	}
	if hs, _ := e.svc.ListKnownHosts(context.Background(), ""); len(hs) != 0 {
		t.Fatalf("拒绝后不得写入：%v", hs)
	}
	if e.sess.closed {
		t.Fatal("不应有会话")
	}
}

func TestTOFUBlockedInReadOnlyKeepsDenial(t *testing.T) {
	e := setup(t, false) // 默认只读
	_, err := e.svc.Connect(context.Background(), op, in(e.asset))
	if !errors.Is(err, access.ErrDenied) {
		t.Fatalf("只读模式下首次固定必须被拒绝，且保留 Guard 的拒绝原因：%v", err)
	}
	if len(e.conf.reqs) != 0 {
		t.Fatal("只读时不应弹确认框")
	}
	if hs, _ := e.svc.ListKnownHosts(context.Background(), ""); len(hs) != 0 {
		t.Fatal("不得写入")
	}
}

func TestChangedHostKeyBlockedWithoutPrompt(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	old := *e.key
	nk := newHostKey(t, "h", 22)
	e.key = &nk
	e.conf.reqs = nil
	e.svc.pool.RecycleAll("测试：强制重新拨号，主机密钥校验在新连接上进行")
	_, err := e.svc.Connect(ctx, op, in(e.asset))
	if codeOf(err) != sshx.CodeHostKeyChanged {
		t.Fatalf("主机密钥变更必须阻断：%v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, old.Fingerprint) || !strings.Contains(msg, nk.Fingerprint) {
		t.Fatalf("错误应同时给出旧、新指纹：%s", msg)
	}
	if len(e.conf.reqs) != 0 {
		t.Fatal("变更时不得提供「继续」的确认框")
	}
	hs, _ := e.svc.ListKnownHosts(ctx, "")
	if len(hs) != 1 || hs[0].Fingerprint != old.Fingerprint {
		t.Fatalf("变更不得改动已固定的记录：%+v", hs)
	}
	// 结果审计里写明失败码，但不含凭据。
	var failed bool
	for _, r := range e.audits(t) {
		if r.Action == access.ActRemoteSSHConnect && r.Result == store.ResultError && strings.Contains(string(r.Detail), sshx.CodeHostKeyChanged) {
			failed = true
		}
	}
	if !failed {
		t.Fatal("变更阻断应在审计里留下失败记录与错误码")
	}
}

func TestReplaceHostKeyFlow(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	// 未变：无需替换。
	if _, err := e.svc.ReplaceHostKey(ctx, op, in(e.asset)); codeOf(err) != CodeKnownHostUnchanged {
		t.Fatalf("指纹未变应提示无需替换：%v", err)
	}
	old := *e.key
	nk := newHostKey(t, "h", 22)
	e.key = &nk
	e.conf.reqs = nil

	// 拒绝 → 不变。
	e.conf.answer = false
	if _, err := e.svc.ReplaceHostKey(ctx, op, in(e.asset)); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("操作员拒绝应返回 Guard 拒绝：%v", err)
	}
	if hs, _ := e.svc.ListKnownHosts(ctx, ""); hs[0].Fingerprint != old.Fingerprint {
		t.Fatal("拒绝后不得替换")
	}
	// 确认 → 替换；确认框并排展示新旧指纹。
	e.conf.answer = true
	e.conf.reqs = nil
	e.svc.guard.SetClock(nowPlus(10)) // 越过取消冷却
	info, err := e.svc.ReplaceHostKey(ctx, op, in(e.asset))
	if err != nil {
		t.Fatal(err)
	}
	if info.Fingerprint != nk.Fingerprint {
		t.Fatal("应替换为新密钥")
	}
	tg := strings.Join(e.conf.reqs[len(e.conf.reqs)-1].Targets, "\n")
	if !strings.Contains(tg, old.Fingerprint) || !strings.Contains(tg, nk.Fingerprint) {
		t.Fatalf("确认框须同时展示新旧指纹：%s", tg)
	}
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatalf("替换后应能连接：%v", err)
	}
	other, _ := e.seed(t, "other.lab.test", true)
	if _, err := e.svc.ReplaceHostKey(ctx, op, in(other)); codeOf(err) != CodeNoSuchKnownHost {
		t.Fatalf("未固定的主机无从替换：%v", err)
	}
}

func TestForgetKnownHost(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	hs, _ := e.svc.ListKnownHosts(ctx, "")
	e.conf.reqs = nil
	if err := e.svc.ForgetKnownHost(ctx, op, "", hs[0].ID); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != 1 || e.conf.reqs[0].Risk != access.RiskHigh {
		t.Fatalf("忘记须经高风险确认：%+v", e.conf.reqs)
	}
	if hs, _ := e.svc.ListKnownHosts(ctx, ""); len(hs) != 0 {
		t.Fatal("应已删除")
	}
	if err := e.svc.ForgetKnownHost(ctx, op, "", "nope"); codeOf(err) != CodeNoSuchKnownHost {
		t.Fatalf("不存在：%v", err)
	}
}

// 撤销授权后仍可忘记已固定的主机密钥：忘记不是远程动作，不受范围约束（§9.1）。
func TestForgetKnownHostAfterRevoke(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Scopes().DeleteHostScope(ctx, store.DefaultProjectID, e.rule); err != nil {
		t.Fatal(err)
	}
	hs, _ := e.svc.ListKnownHosts(ctx, "")
	if len(hs) != 1 {
		t.Fatalf("应留有一条已固定的主机密钥：%d", len(hs))
	}
	if err := e.svc.ForgetKnownHost(ctx, op, "", hs[0].ID); err != nil {
		t.Fatalf("撤销授权后忘记主机密钥仍应可用：%v", err)
	}
	if hs, _ := e.svc.ListKnownHosts(ctx, ""); len(hs) != 0 {
		t.Fatal("应已删除")
	}
}

func TestKnownHostsAreProjectScoped(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	if hs, err := e.svc.ListKnownHosts(ctx, "other-project"); err != nil || len(hs) != 0 {
		t.Fatalf("别的项目不应看到：%v %v", hs, err)
	}
}

func TestUnsupportedCredentialKind(t *testing.T) {
	e := setup(t, true)
	e.creds.kind = "kerberos_keytab"
	if _, err := e.svc.Connect(context.Background(), op, in(e.asset)); codeOf(err) != CodeCredentialKind {
		t.Fatalf("非口令/私钥凭据不能用于 SSH：%v", err)
	}
	if e.dials != 0 {
		t.Fatal("不应拨号")
	}
}

func TestExecAndShellGuardedAndAudited(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	sess, err := e.svc.Connect(ctx, op, in(e.asset))
	if err != nil {
		t.Fatal(err)
	}
	const cmd = "echo hunter2-token | tee /tmp/x"
	var out bytes.Buffer
	res, err := sess.Exec(ctx, remote.Command{Line: cmd}, remote.Streams{Stdout: &out})
	if err != nil || res.ExitCode != 3 || out.String() != "ok\n" {
		t.Fatalf("Exec：%+v %v %q", res, err, out.String())
	}
	sh, err := sess.Shell(ctx, remote.ShellOptions{Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	if code, err := sh.Wait(ctx); err != nil || code != 0 {
		t.Fatal(code, err)
	}
	_ = sh.Close()

	var sawExec, sawShell, sawExecDone, sawShellDone bool
	for _, r := range e.audits(t) {
		d := string(r.Detail)
		if strings.Contains(d, testPassword) || strings.Contains(d, "hunter2-token") {
			t.Fatalf("审计里出现了口令或命令原文：%s", d)
		}
		switch {
		case r.Action == access.ActRemoteExec && r.Phase == store.PhaseDecision:
			sawExec = true
		case r.Action == access.ActRemoteExec && r.Phase == store.PhaseOutcome:
			sawExecDone = strings.Contains(d, "command_sha256") && strings.Contains(d, `"exit_code":3`)
		case r.Action == access.ActRemoteShell && r.Phase == store.PhaseDecision:
			sawShell = true
		case r.Action == access.ActRemoteShell && r.Phase == store.PhaseOutcome:
			sawShellDone = true
		}
	}
	if !sawExec || !sawExecDone || !sawShell || !sawShellDone {
		t.Fatalf("exec/shell 须有判定与结果两段审计：%v %v %v %v", sawExec, sawExecDone, sawShell, sawShellDone)
	}
}

func TestExecBlockedWhenReadOnlyAgain(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	sess, err := e.svc.Connect(ctx, op, in(e.asset))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.guard.SetReadOnly(ctx, op, true); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Exec(ctx, remote.Command{Line: "id"}, remote.Streams{}); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("回到只读后 Exec 必须被拒绝：%v", err)
	}
	if len(e.sess.execs) != 0 {
		t.Fatal("被拒绝的命令不得到达远端")
	}
	if _, err := sess.Shell(ctx, remote.ShellOptions{}); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("只读时不得开终端：%v", err)
	}
}

// 会话建立之后撤销授权：之后的 Exec 与 Shell 都必须被 Guard 拦下，命令不到达远端。
func TestExecBlockedWhenScopeRevoked(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	sess, err := e.svc.Connect(ctx, op, in(e.asset))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Scopes().DeleteHostScope(ctx, store.DefaultProjectID, e.rule); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Exec(ctx, remote.Command{Line: "id"}, remote.Streams{}); denyCode(err) != access.CodeOutOfScope {
		t.Fatalf("授权撤销后，已建立的会话也不得再执行：%v", err)
	}
	if _, err := sess.Shell(ctx, remote.ShellOptions{}); denyCode(err) != access.CodeOutOfScope {
		t.Fatalf("授权撤销后不得再开终端：%v", err)
	}
	if len(e.sess.execs) != 0 {
		t.Fatal("被拒绝的命令不得到达远端")
	}
}

// 只有 TCP 阶段失败才换下一个地址；握手或认证失败时凭据不得发给第二个地址。
func TestEachAddrStopsAfterNonTCPFailure(t *testing.T) {
	a1 := dialaddr.Authorized(netip.MustParseAddr("10.0.0.5"))
	a2 := dialaddr.Authorized(netip.MustParseAddr("10.0.0.6"))
	refused := diag.New(diag.StageTCP, "net.tcp.refused", "连接被拒绝", "", true, nil)
	var tried []string
	if err := eachAddr([]dialaddr.Addr{a1, a2}, func(a dialaddr.Addr) error {
		tried = append(tried, a.String())
		if a.String() == "10.0.0.5" {
			return refused
		}
		return nil
	}); err != nil || strings.Join(tried, ",") != "10.0.0.5,10.0.0.6" {
		t.Fatalf("TCP 失败应换下一个地址：tried=%v err=%v", tried, err)
	}
	tried = nil
	if err := eachAddr([]dialaddr.Addr{a1, a2}, func(a dialaddr.Addr) error {
		tried = append(tried, a.String())
		return sshx.ErrHostKeyRejected("SHA256:x")
	}); err == nil || len(tried) != 1 {
		t.Fatalf("非 TCP 失败不得换地址：tried=%v err=%v", tried, err)
	}
	if err := eachAddr(nil, func(dialaddr.Addr) error { return nil }); err == nil {
		t.Fatal("没有放行地址时必须失败")
	}
}

func nowPlus(sec int) func() time.Time {
	t := time.Now().Add(time.Duration(sec) * time.Minute)
	return func() time.Time { return t }
}

// 已固定的主机密钥类型必须被锁进握手算法：否则服务器同时有多把密钥时会协商出另一类型，被误报为「已变更」。
func TestPinnedKeyTypeRestrictsHandshakeAlgorithms(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	if len(e.eps[0].HostKeyAlgorithms) != 0 {
		t.Fatalf("首次连接不应限制算法：%v", e.eps[0].HostKeyAlgorithms)
	}
	e.svc.pool.RecycleAll("测试：强制重新拨号，握手算法在新连接上生效")
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	got := e.eps[1].HostKeyAlgorithms
	if want := sshx.AlgorithmsFor(e.key.Type); len(got) == 0 || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("再次连接应锁定已固定类型的算法 %v，实际 %v", want, got)
	}
}

// 确认框期间记录被别处改动：Replace 与 Forget 都应以专用错误码失败，而不是静默覆盖或删除。
func TestKnownHostChangedDuringConfirmation(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	rewrite := func() {
		hs, _ := e.st.KnownHosts().List(ctx, store.DefaultProjectID)
		other := newHostKey(t, "h", 22)
		next := hs[0]
		next.KeyType, next.PublicKey, next.Fingerprint = other.Type, other.Blob, other.Fingerprint
		if err := e.st.KnownHosts().Replace(ctx, next, hs[0].Fingerprint); err != nil {
			t.Error(err)
		}
	}
	nk := newHostKey(t, "h", 22)
	e.key = &nk
	e.conf.onAsk = rewrite
	if _, err := e.svc.ReplaceHostKey(ctx, op, in(e.asset)); codeOf(err) != CodeKnownHostChanged {
		t.Fatalf("Replace 期间记录被改动应返回 %s：%v", CodeKnownHostChanged, err)
	}
	e.svc.guard.SetClock(nowPlus(10))
	hs, _ := e.svc.ListKnownHosts(ctx, "")
	e.conf.onAsk = func() {
		cur, _ := e.st.KnownHosts().List(ctx, store.DefaultProjectID)
		other := newHostKey(t, "h", 22)
		next := cur[0]
		next.KeyType, next.PublicKey, next.Fingerprint = other.Type, other.Blob, other.Fingerprint
		_ = e.st.KnownHosts().Replace(ctx, next, cur[0].Fingerprint)
	}
	if err := e.svc.ForgetKnownHost(ctx, op, "", hs[0].ID); codeOf(err) != CodeKnownHostChanged {
		t.Fatalf("Forget 期间记录被改动应返回 %s：%v", CodeKnownHostChanged, err)
	}
	if hs, _ := e.svc.ListKnownHosts(ctx, ""); len(hs) != 1 {
		t.Fatal("冲突时不得删除记录")
	}
}

func TestHostPortBracketsIPv6(t *testing.T) {
	if got := hostPort("::1", 22); got != "[::1]:22" {
		t.Fatalf("IPv6 应带方括号：%s", got)
	}
	if got := hostPort("h.example", 2222); got != "h.example:2222" {
		t.Fatal(got)
	}
}

// 池命中：第二次连接复用已建立的会话，不重新拨号，审计写明「复用已有会话」（§9.1）。
func TestConnectReuseIsAuditedWithoutRedial(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	s1, err := e.svc.Connect(ctx, op, in(e.asset))
	if err != nil {
		t.Fatal(err)
	}
	_ = s1.Close()
	s2, err := e.svc.Connect(ctx, op, in(e.asset))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if e.dials != 1 {
		t.Fatalf("复用时不应再拨号：dials=%d", e.dials)
	}
	notes := 0
	for _, r := range e.audits(t) {
		if r.Action == access.ActRemoteSSHConnect && strings.Contains(string(r.Detail), "复用已有会话") {
			notes++
		}
	}
	if notes != 1 {
		t.Fatalf("应只有第二次连接的审计记录「复用已有会话」：%d", notes)
	}
}

// 忘记已固定的主机密钥时，以旧密钥建立的 SSH 会话随之断开：已知主机只有主机与端口，按拨号名找出会话所属资产（§3.4）。
func TestForgetKnownHostClosesPooledSession(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	hs, _ := e.svc.ListKnownHosts(ctx, "")
	if len(hs) != 1 {
		t.Fatalf("应留有一条已固定的主机密钥：%d", len(hs))
	}
	if err := e.svc.ForgetKnownHost(ctx, op, "", hs[0].ID); err != nil {
		t.Fatal(err)
	}
	if !e.sess.closed {
		t.Fatal("忘记主机密钥后，以旧密钥建立的 SSH 会话必须断开")
	}
}

// 替换已固定的主机密钥后，以旧密钥建立的 SSH 会话必须断开，之后的连接重新拨号并校验新密钥。
func TestReplaceHostKeyClosesPooledSession(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	nk := newHostKey(t, "h", 22)
	e.key = &nk
	e.conf.reqs = nil
	e.svc.guard.SetClock(nowPlus(10)) // 越过取消冷却
	if _, err := e.svc.ReplaceHostKey(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	if !e.sess.closed {
		t.Fatal("替换主机密钥后，以旧密钥建立的 SSH 会话必须断开")
	}
}

// 带外核对提示按实际算法给出路径，不能写死 ed25519（服务器可能只有 rsa 或 ecdsa）。
func TestOOBHintFollowsKeyType(t *testing.T) {
	for typ, want := range map[string]string{
		"ssh-ed25519": "ssh_host_ed25519_key.pub", "ssh-rsa": "ssh_host_rsa_key.pub",
		"ecdsa-sha2-nistp256": "ssh_host_ecdsa_key.pub", "weird": "ssh_host_*_key.pub",
	} {
		zh, en := oobHint(typ)
		if !strings.Contains(zh, want) || !strings.Contains(en, want) {
			t.Errorf("%s: 提示应含 %s：%s / %s", typ, want, zh, en)
		}
		for other := range map[string]bool{"ed25519": true, "rsa": true, "ecdsa": true} {
			if !strings.Contains(want, other) && strings.Contains(zh, "ssh_host_"+other) {
				t.Errorf("%s: 提示不应含 %s 路径：%s", typ, other, zh)
			}
		}
	}
}
