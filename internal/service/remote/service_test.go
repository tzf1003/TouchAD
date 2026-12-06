package remote

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/session"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const (
	testSecret  = "S3cret-Pa55!"
	testIP      = "10.0.0.5"
	outsideIP   = "10.0.0.6"
	testCredID  = "c1"
	testAssetHN = "wlws1.win.test"
)

var op = access.Local("tester")

// fixedResolver 让拨号名解析到固定地址，测试不碰真实 DNS。
type fixedResolver struct{}

func (fixedResolver) LookupHost(context.Context, string) ([]string, error) {
	return []string{testIP}, nil
}

func (fixedResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, errors.New("测试中不解析 SRV")
}

// fakeSession 只存在于测试里（真实 WinRM 由 -tags winhost / winlab 覆盖）。
type fakeSession struct {
	closed atomic.Bool
	dead   atomic.Bool
	execs  atomic.Int32
	execFn func(ctx context.Context, cmd remote.Command, stdout, stderr io.Writer) (int, error)
}

func (f *fakeSession) Alive() bool  { return !f.closed.Load() && !f.dead.Load() }
func (f *fakeSession) Close() error { f.closed.Store(true); return nil }
func (f *fakeSession) Shell(context.Context, remote.ShellOptions) (remote.Shell, error) {
	return nil, remote.ErrShellUnsupported
}

func (f *fakeSession) Exec(ctx context.Context, cmd remote.Command, out remote.Streams) (remote.ExecResult, error) {
	f.execs.Add(1)
	if f.execFn != nil {
		code, err := f.execFn(ctx, cmd, out.Stdout, out.Stderr)
		return remote.ExecResult{ExitCode: code}, err
	}
	_, _ = io.WriteString(out.Stdout, "hello\n")
	return remote.ExecResult{}, nil
}

// fakeDialer 记录每次拨号。拨号先经 route.Addrs 走 Guard 的范围判定，与真实协议层一致。
type fakeDialer struct {
	mu     sync.Mutex
	calls  int
	specs  []DialSpec
	err    error
	sess   []*fakeSession
	setup  func(*fakeSession)
	wrap   func(*fakeSession) remote.Session // 可选：把替身包成别的会话类型（如实现 remote.JSONQuerier 的 WinRM 会话）
	during func()                            // 地址判定之后、返回会话之前执行：模拟拨号期间授权被撤销
}

func (d *fakeDialer) Dial(ctx context.Context, spec DialSpec, route Route, report diag.Reporter) (remote.Session, error) {
	if _, err := route.Addrs(ctx); err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.calls++
	spec.Secret = secret.New(spec.Secret.Reveal()) // 服务会在返回后清零原件
	d.specs = append(d.specs, spec)
	during := d.during
	d.mu.Unlock()
	if during != nil {
		during()
	}
	if report != nil {
		report.Report(diag.OK(diag.StageTCP, time.Millisecond, ""))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		return nil, d.err
	}
	s := &fakeSession{}
	if d.setup != nil {
		d.setup(s)
	}
	d.sess = append(d.sess, s)
	if d.wrap != nil {
		return d.wrap(s), nil
	}
	return s, nil
}

type fakeDevices map[string]Device

func (f fakeDevices) Device(_ context.Context, id string) (Device, error) {
	d, ok := f[id]
	if !ok {
		return Device{}, errors.New("设备不存在")
	}
	return d, nil
}

type fakeCreds struct {
	at       time.Time
	resolved atomic.Int32
}

func (f *fakeCreds) Info(context.Context, string) (credential.Info, error) {
	return credential.Info{ID: testCredID, Username: "admin", Realm: "WIN.TEST", UpdatedAt: f.at}, nil
}

func (f *fakeCreds) Resolve(context.Context, string) (credential.Resolved, error) {
	f.resolved.Add(1)
	return credential.Resolved{Info: credential.Info{ID: testCredID, Username: "admin", Realm: "WIN.TEST"}, Secret: secret.FromString(testSecret)}, nil
}

type fakePins struct{ pins []string }

func (f fakePins) PinsFor(context.Context, string) ([]string, error) { return f.pins, nil }

type confirmer struct {
	answer bool
	reqs   []access.ConfirmRequest
}

func (c *confirmer) Confirm(_ context.Context, r access.ConfirmRequest) (bool, error) {
	c.reqs = append(c.reqs, r)
	return c.answer, nil
}

type env struct {
	svc     *Service
	st      store.Store
	rec     *audit.Recorder
	conf    *confirmer
	g       *access.Guard
	creds   *fakeCreds
	d       *fakeDialer
	devices fakeDevices
	asset   string // 在授权清单内的资产（有 allow 规则）
	rule    string // 它的 allow 规则 ID
	outside string // 不在授权清单内的资产
	mu      sync.Mutex
	status  []Status
}

func setup(t *testing.T, pins []string) *env {
	t.Helper()
	return setupIdle(t, pins, time.Minute)
}

func setupIdle(t *testing.T, pins []string, idle time.Duration) *env {
	t.Helper()
	return setupWith(t, pins, idle, nil)
}

// setupWith 同 setupIdle；wrap 可包装审计仓库（写路径的结果审计失败测试用）。
func setupWith(t *testing.T, pins []string, idle time.Duration, wrap func(store.AuditRepo) store.AuditRepo) *env {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var repo store.AuditRepo = db.Audit()
	if wrap != nil {
		repo = wrap(repo)
	}
	rec := audit.New(repo)
	g := access.NewGuard(db, rec, nil, nil)
	g.SetResolver(fixedResolver{})
	e := &env{st: db, rec: rec, conf: &confirmer{answer: true}, g: g, creds: &fakeCreds{at: time.Unix(1, 0)}, d: &fakeDialer{}}
	g.SetConfirmer(e.conf)
	e.asset, e.rule = e.seed(t, testAssetHN, testIP, true)
	e.outside, _ = e.seed(t, "outside.lab.test", outsideIP, false)
	e.devices = fakeDevices{e.asset: winrm(e.asset, false), e.outside: winrm(e.outside, false)}
	e.svc = New(g, Deps{Devices: e.devices, Credentials: e.creds, Pins: fakePins{pins}, Dialer: e.d}, idle)
	e.svc.SetNotify(func(s Status) { e.mu.Lock(); e.status = append(e.status, s); e.mu.Unlock() })
	t.Cleanup(e.svc.Close)
	return e
}

// seed 在台账登记一台手工资产；allow 为真时再放行它（资产级 allow 规则）。返回资产 ID 与规则 ID（未放行时为空）。
func (e *env) seed(t *testing.T, host, ip string, allow bool) (string, string) {
	t.Helper()
	ctx := context.Background()
	asset := store.NewID()
	if err := e.st.Assets().Create(ctx, store.Asset{ID: asset, ProjectID: store.DefaultProjectID,
		Source: store.AssetSourceManual, Hostname: host, IP: ip}); err != nil {
		t.Fatal(err)
	}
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

func winrm(id string, https bool) Device {
	return Device{ID: id, Name: id, Protocol: remote.ProtocolWinRM, Port: 5985, HTTPS: https, Auth: "ntlm"}
}

func (e *env) writeMode(t *testing.T) {
	t.Helper()
	accesstest.EnableWrites(t, e.st)
}

func (e *env) audits(t *testing.T) []store.AuditRecord {
	t.Helper()
	rs, _, err := e.rec.List(context.Background(), store.AuditFilter{}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func (e *env) hasState(s session.State) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, st := range e.status {
		if st.State == s {
			return true
		}
	}
	return false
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

func TestOutOfScopeDeniedBeforeDial(t *testing.T) {
	e := setup(t, nil)
	_, err := e.svc.Connect(context.Background(), op, e.outside, testCredID, nil)
	if !errors.Is(err, access.ErrDenied) || denyCode(err) != access.CodeOutOfScope {
		t.Fatalf("不在授权清单内必须拒绝：%v", err)
	}
	if e.d.calls != 0 || e.creds.resolved.Load() != 0 {
		t.Fatalf("拒绝前不得取凭据或拨号：dials=%d resolved=%d", e.d.calls, e.creds.resolved.Load())
	}
	var denied bool
	for _, r := range e.audits(t) {
		if r.Action == access.ActRemoteConnect && r.Result == store.ResultDenied {
			denied = true
		}
	}
	if !denied {
		t.Fatal("拒绝没有写审计")
	}
}

func TestNoDevicesSourceRefusesConnect(t *testing.T) {
	e := setup(t, nil)
	svc := New(e.g, Deps{Credentials: e.creds, Dialer: e.d}, time.Minute)
	t.Cleanup(svc.Close)
	if _, err := svc.Connect(context.Background(), op, e.asset, testCredID, nil); codeOf(err) != CodeDeviceNotFound {
		t.Fatalf("没有设备来源时必须以设备不存在拒绝：%v", err)
	}
}

func TestConnectAuditsAndReusesSession(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	info, err := e.svc.Connect(ctx, op, e.asset, testCredID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if info.AssetID != e.asset || info.State != session.StateConnected {
		t.Fatalf("连接结果不对：%+v", info)
	}
	if _, err := e.svc.Connect(ctx, op, e.asset, testCredID, nil); err != nil {
		t.Fatal(err)
	}
	if e.d.calls != 1 {
		t.Fatalf("同一资产与凭据应复用会话：dials=%d", e.d.calls)
	}
	if len(e.audits(t)) < 2 {
		t.Fatal("连接的判定与结果两段都应写审计")
	}
}

func TestConnectFailureStates(t *testing.T) {
	e := setup(t, nil)
	e.d.err = diag.New(diag.StageAuth, "winrm.auth.failed", "认证失败", "", false, nil)
	if _, err := e.svc.Connect(context.Background(), op, e.asset, testCredID, nil); err == nil {
		t.Fatal("认证失败必须返回错误")
	}
	if !e.hasState(session.StateAuthFailed) {
		t.Fatal("认证失败应上报 auth_failed 状态")
	}
	e2 := setup(t, nil)
	e2.d.err = errors.New("connection reset")
	if _, err := e2.svc.Connect(context.Background(), op, e2.asset, testCredID, nil); err == nil {
		t.Fatal("连接失败必须返回错误")
	}
	if !e2.hasState(session.StateUnreachable) {
		t.Fatal("未知连接失败应上报 unreachable 状态")
	}
}

func TestExecRequiresWriteModeAndConfirmation(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	req := ExecRequest{AssetID: e.asset, CredentialID: testCredID, Spec: remote.Command{Line: "hostname"}}
	if _, err := e.svc.Exec(ctx, op, req, io.Discard, io.Discard); denyCode(err) == "" {
		t.Fatalf("只读模式下非只读命令必须被拒绝：%v", err)
	}
	e.writeMode(t)
	if _, err := e.svc.Exec(ctx, op, req, io.Discard, io.Discard); err != nil {
		t.Fatalf("写模式且确认通过后应执行：%v", err)
	}
	if len(e.conf.reqs) != 1 {
		t.Fatalf("非只读命令必须经过一次原生确认：%d", len(e.conf.reqs))
	}
}

func TestExecDeclinedDoesNotRun(t *testing.T) {
	e := setup(t, nil)
	e.writeMode(t)
	e.conf.answer = false
	req := ExecRequest{AssetID: e.asset, CredentialID: testCredID, Spec: remote.Command{Line: "shutdown /r"}}
	if _, err := e.svc.Exec(context.Background(), op, req, io.Discard, io.Discard); err == nil {
		t.Fatal("确认被拒绝时不得执行")
	}
	if len(e.d.sess) != 0 && e.d.sess[0].execs.Load() != 0 {
		t.Fatal("确认被拒绝后命令仍然执行了")
	}
}

func TestReadOnlyQueryNeedsNoConfirmationInReadOnlyMode(t *testing.T) {
	e := setup(t, nil)
	req := ExecRequest{AssetID: e.asset, CredentialID: testCredID, Spec: remote.Command{Line: "Get-Date"}, ReadOnly: true}
	if _, err := e.svc.Exec(context.Background(), op, req, io.Discard, io.Discard); err != nil {
		t.Fatalf("只读查询在只读模式下应直接执行：%v", err)
	}
	if len(e.conf.reqs) != 0 {
		t.Fatalf("只读查询不应要求确认：%d", len(e.conf.reqs))
	}
}

func TestExecErrorIsAuditedAndMapped(t *testing.T) {
	e := setup(t, nil)
	e.d.setup = func(s *fakeSession) {
		s.execFn = func(context.Context, remote.Command, io.Writer, io.Writer) (int, error) {
			return 0, errors.New("boom")
		}
	}
	req := ExecRequest{AssetID: e.asset, CredentialID: testCredID, Spec: remote.Command{Line: "dir"}, ReadOnly: true}
	if _, err := e.svc.Exec(context.Background(), op, req, io.Discard, io.Discard); codeOf(err) != CodeFailed {
		t.Fatalf("命令失败应映射为 %s：%v", CodeFailed, err)
	}
	if len(e.audits(t)) < 2 {
		t.Fatal("命令失败也要写结果审计")
	}
}

func TestDeadSessionIsRebuiltBeforeExec(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, e.asset, testCredID, nil); err != nil {
		t.Fatal(err)
	}
	e.d.sess[0].dead.Store(true)
	req := ExecRequest{AssetID: e.asset, CredentialID: testCredID, Spec: remote.Command{Line: "hostname"}, ReadOnly: true}
	if _, err := e.svc.Exec(ctx, op, req, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if e.d.calls != 2 {
		t.Fatalf("失效的会话执行前必须重建：dials=%d", e.d.calls)
	}
}

func TestCredentialChangeRebuildsSession(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, e.asset, testCredID, nil); err != nil {
		t.Fatal(err)
	}
	e.creds.at = time.Unix(2, 0)
	if _, err := e.svc.Connect(ctx, op, e.asset, testCredID, nil); err != nil {
		t.Fatal(err)
	}
	if e.d.calls != 2 {
		t.Fatalf("凭据变更后必须重建会话：dials=%d", e.d.calls)
	}
}

func TestSkipVerifyIsHighRiskEvenWithPins(t *testing.T) {
	for _, pins := range [][]string{nil, {"ab12"}} {
		e := setup(t, pins)
		e.devices[e.asset] = Device{ID: e.asset, Name: "x", Protocol: remote.ProtocolWinRM, Port: 5986, HTTPS: true, SkipVerify: true, Auth: "ntlm"}
		if _, err := e.svc.Connect(context.Background(), op, e.asset, testCredID, nil); err != nil {
			t.Fatal(err)
		}
		if len(e.conf.reqs) != 1 {
			t.Fatalf("跳过证书校验必须经过高风险确认（pins=%v）：%d", pins, len(e.conf.reqs))
		}
	}
}

func TestDisconnectClosesSessions(t *testing.T) {
	e := setup(t, nil)
	if _, err := e.svc.Connect(context.Background(), op, e.asset, testCredID, nil); err != nil {
		t.Fatal(err)
	}
	if n := e.svc.Disconnect(e.asset, ""); n != 1 {
		t.Fatalf("手动断开应回收 1 个会话：%d", n)
	}
	if !e.d.sess[0].closed.Load() || len(e.svc.Sessions()) != 0 {
		t.Fatal("手动断开后会话必须关闭且不再列出")
	}
}

func TestRevokeAssetsClosesSessions(t *testing.T) {
	e := setup(t, nil)
	if _, err := e.svc.Connect(context.Background(), op, e.asset, testCredID, nil); err != nil {
		t.Fatal(err)
	}
	if n := e.svc.RevokeAssets(store.DefaultProjectID, []string{e.asset}, "测试撤销"); n != 1 {
		t.Fatalf("撤销应关闭该资产的 1 个会话：%d", n)
	}
	if !e.d.sess[0].closed.Load() {
		t.Fatal("撤销后会话必须关闭")
	}
}

// 按协议撤销只断开该协议的会话：同一资产的 WinRM 会话不受 SSH 主机密钥变更影响；撤销本身不触发后台重拨（§9.1）。
func TestRevokeAssetsProtocolSparesOtherProtocols(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	dials := 0
	dial := func(context.Context) (remote.Session, error) { dials++; return &fakeSession{}, nil }
	kSSH := Key{ProjectID: store.DefaultProjectID, AssetID: "d1", Protocol: remote.ProtocolSSH, Port: 22, CredentialID: "c1"}
	kWin := Key{ProjectID: store.DefaultProjectID, AssetID: "d1", Protocol: remote.ProtocolWinRM, Port: 5985, CredentialID: "c1"}
	lS, relS, _, err := e.svc.Acquire(ctx, kSSH, "", "h", nil, dial)
	if err != nil {
		t.Fatal(err)
	}
	relS()
	lW, relW, _, err := e.svc.Acquire(ctx, kWin, "", "h", nil, dial)
	if err != nil {
		t.Fatal(err)
	}
	relW()
	if n := e.svc.RevokeAssetsProtocol(store.DefaultProjectID, []string{"d1"}, remote.ProtocolSSH, "主机密钥已变更"); n != 1 {
		t.Fatalf("应只断开该资产的 SSH 会话：%d", n)
	}
	if !lS.Conn.(*fakeSession).closed.Load() {
		t.Fatal("SSH 会话必须断开")
	}
	if lW.Conn.(*fakeSession).closed.Load() {
		t.Fatal("WinRM 会话不得受 SSH 撤销影响")
	}
	if dials != 2 {
		t.Fatalf("撤销不得触发后台重拨：dials=%d", dials)
	}
}

func TestSweepOutOfScopeRecyclesSession(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, e.asset, testCredID, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Scopes().DeleteHostScope(ctx, store.DefaultProjectID, e.rule); err != nil {
		t.Fatal(err)
	}
	e.svc.SweepOutOfScope(ctx)
	if !e.d.sess[0].closed.Load() {
		t.Fatal("已不在范围内的会话必须被清扫")
	}
}

func TestRevokedDuringDialIsNotHandedOut(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	e.d.during = func() { _ = e.st.Scopes().DeleteHostScope(ctx, store.DefaultProjectID, e.rule) }
	if _, err := e.svc.Connect(ctx, op, e.asset, testCredID, nil); err == nil {
		t.Fatal("拨号期间授权被撤销，连接不得交给调用方")
	}
	if len(e.d.sess) != 1 || !e.d.sess[0].closed.Load() {
		t.Fatal("拨号期间撤销后，刚建立的会话必须关闭")
	}
}

func TestPoolKeyRoundTrip(t *testing.T) {
	d := Device{ID: "d1", Protocol: remote.ProtocolWinRM, Port: 5985}
	key := keyOf(d, "c1").String()
	if key != "default|d1|winrm|5985|c1" {
		t.Fatalf("会话键格式变了：%q", key)
	}
	k, ok := parseKey(key)
	if !ok || k != keyOf(d, "c1") {
		t.Fatalf("parseKey 与 keyOf 不一致：%+v ok=%v", k, ok)
	}
}

func TestInvalidRequests(t *testing.T) {
	e := setup(t, nil)
	req := ExecRequest{AssetID: e.asset, CredentialID: testCredID, ReadOnly: true, Spec: remote.Command{Line: "  "}}
	if _, err := e.svc.Exec(context.Background(), op, req, io.Discard, io.Discard); codeOf(err) != CodeInvalidRequest {
		t.Fatalf("空命令必须以 %s 拒绝：%v", CodeInvalidRequest, err)
	}
}

func TestLongExecIsNotRecycledByIdleSweep(t *testing.T) {
	e := setupIdle(t, nil, time.Millisecond)
	e.writeMode(t)
	started, release := make(chan struct{}), make(chan struct{})
	e.d.setup = func(s *fakeSession) {
		s.execFn = func(context.Context, remote.Command, io.Writer, io.Writer) (int, error) {
			close(started)
			<-release
			return 0, nil
		}
	}
	done := make(chan error, 1)
	go func() {
		req := ExecRequest{AssetID: e.asset, CredentialID: testCredID, Spec: remote.Command{Line: "long"}}
		_, err := e.svc.Exec(context.Background(), op, req, io.Discard, io.Discard)
		done <- err
	}()
	<-started
	time.Sleep(5 * time.Millisecond)
	e.svc.pool.Sweep()
	if e.d.sess[0].closed.Load() {
		t.Fatal("执行中的会话不得被空闲清扫回收")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// 同一资产的不同端口、不同协议各自是独立会话（poolKey 含协议与端口）；撤销资产时全部关闭，撤销本身不触发后台重拨（plan §9.1）。
func TestSameAssetSessionsByPortAndProtocolAreRevokedTogether(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, e.asset, testCredID, nil); err != nil { // WinRM 5985
		t.Fatal(err)
	}
	e.devices[e.asset] = Device{ID: e.asset, Name: e.asset, Protocol: remote.ProtocolWinRM, Port: 5986, HTTPS: true, Auth: "ntlm"}
	if _, err := e.svc.Connect(ctx, op, e.asset, testCredID, nil); err != nil { // WinRM 5986
		t.Fatal(err)
	}
	e.devices[e.asset] = Device{ID: e.asset, Name: e.asset, Protocol: remote.ProtocolSSH, Port: 22}
	if _, err := e.svc.Connect(ctx, op, e.asset, testCredID, nil); err != nil { // SSH 22
		t.Fatal(err)
	}
	if e.d.calls != 3 || e.svc.CountByAssets(store.DefaultProjectID, []string{e.asset}) != 3 {
		t.Fatalf("同一资产三个端口/协议应是三个会话：拨号 %d 次", e.d.calls)
	}
	if n := e.svc.RevokeAssets(store.DefaultProjectID, []string{e.asset}, "测试撤销"); n != 3 {
		t.Fatalf("撤销应一次关闭该资产的 3 个会话：%d", n)
	}
	for i, s := range e.d.sess {
		if !s.closed.Load() {
			t.Fatalf("第 %d 个会话撤销后必须关闭", i)
		}
	}
	if e.d.calls != 3 {
		t.Fatalf("撤销不应触发后台重拨：拨号 %d 次", e.d.calls)
	}
}
