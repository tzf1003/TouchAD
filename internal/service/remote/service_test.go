package remote

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/session"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const testSecret = "S3cret-Pa55!"

type fakeSession struct {
	closed  atomic.Bool
	execFn  func(ctx context.Context, cmd remote.Command, stdout, stderr io.Writer) (int, error)
	execs   atomic.Int32
	dead    atomic.Bool
	closeCh chan struct{}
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

type fakeDialer struct {
	mu    sync.Mutex
	calls int
	specs []DialSpec
	err   error
	sess  []*fakeSession
	setup func(*fakeSession)
}

func (d *fakeDialer) Dial(_ context.Context, spec DialSpec, report diag.Reporter) (remote.Session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls++
	spec.Secret = secret.New(spec.Secret.Reveal()) // 服务会在返回后清零原件
	d.specs = append(d.specs, spec)
	report.Report(diag.OK(diag.StageTCP, time.Millisecond, ""))
	if d.err != nil {
		return nil, d.err
	}
	s := &fakeSession{}
	if d.setup != nil {
		d.setup(s)
	}
	d.sess = append(d.sess, s)
	return s, nil
}

type fakeDevices map[string]Device

func (f fakeDevices) Device(_ context.Context, id string) (Device, error) {
	d, ok := f[id]
	if !ok {
		return Device{}, errors.New("not found")
	}
	return d, nil
}

type allowList map[string]bool

func (a allowList) Authorized(_ context.Context, _ string, d remote.Device) (bool, error) {
	return a[d.AssetID], nil
}

type failAuth struct{}

func (failAuth) Authorized(context.Context, string, remote.Device) (bool, error) {
	return true, errors.New("db down")
}

type fakeCreds struct{ at time.Time }

func (f *fakeCreds) Info(context.Context, string) (credential.Info, error) {
	return credential.Info{ID: "c1", Username: "admin", Realm: "WIN.TEST", UpdatedAt: f.at}, nil
}

func (f *fakeCreds) Resolve(context.Context, string) (credential.Resolved, error) {
	return credential.Resolved{Info: credential.Info{ID: "c1", Username: "admin", Realm: "WIN.TEST"}, Secret: secret.FromString(testSecret)}, nil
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
	svc    *Service
	d      *fakeDialer
	rec    *audit.Recorder
	conf   *confirmer
	g      *access.Guard
	creds  *fakeCreds
	status []Status
	mu     sync.Mutex
}

var dev1 = Device{ID: "d1", Name: "WLWS1", Protocol: remote.ProtocolWinRM, Host: "wlws1.win.test", Port: 5985, Auth: "kerberos"}

func setup(t *testing.T, authz remote.DeviceAuthorizer, pins []string) *env {
	t.Helper()
	return setupIdle(t, authz, pins, time.Minute)
}

func setupIdle(t *testing.T, authz remote.DeviceAuthorizer, pins []string, idle time.Duration) *env {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	conf := &confirmer{answer: true}
	g.SetConfirmer(conf)
	e := &env{d: &fakeDialer{}, rec: rec, conf: conf, g: g, creds: &fakeCreds{at: time.Unix(1, 0)}}
	e.svc = New(g, Deps{Devices: fakeDevices{"d1": dev1, "d2": {ID: "d2", Name: "S", Protocol: remote.ProtocolWinRM, Host: "s.win.test", HTTPS: true, SkipVerify: true, Auth: "ntlm"}},
		Authorizer: authz, Credentials: e.creds, Pins: fakePins{pins}, Dialer: e.d}, idle)
	e.svc.SetNotify(func(s Status) { e.mu.Lock(); e.status = append(e.status, s); e.mu.Unlock() })
	t.Cleanup(e.svc.Close)
	return e
}

func (e *env) writeMode(t *testing.T) {
	t.Helper()
	if err := e.g.EnableWriteMode(context.Background(), access.Local("op"), 0); err != nil {
		t.Fatal(err)
	}
	e.conf.reqs = nil
}

func (e *env) audits(t *testing.T) []store.AuditRecord {
	t.Helper()
	rs, _, err := e.rec.List(context.Background(), store.AuditFilter{}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func (e *env) states() []session.State {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []session.State
	for _, s := range e.status {
		out = append(out, s.State)
	}
	return out
}

func codeOf(err error) string {
	var c interface{ ErrorCode() string }
	if errors.As(err, &c) {
		return c.ErrorCode()
	}
	var de *access.DeniedError
	if errors.As(err, &de) {
		return de.Code
	}
	return ""
}

var actor = access.Local("op")

func TestDefaultAuthorizerDeniesEverything(t *testing.T) {
	e := setup(t, nil, nil) // 未注入授权器 → DenyAll
	_, err := e.svc.Connect(context.Background(), actor, "d1", "c1", nil)
	if codeOf(err) != CodeDeviceUnauthorized {
		t.Fatalf("err = %v (%q)", err, codeOf(err))
	}
	e.writeMode(t)
	_, err = e.svc.Exec(context.Background(), actor, ExecRequest{DeviceID: "d1", CredentialID: "c1", Spec: remote.Command{Line: "hostname"}}, io.Discard, io.Discard)
	if codeOf(err) != CodeDeviceUnauthorized {
		t.Fatalf("exec err = %v", err)
	}
	if e.d.calls != 0 {
		t.Fatalf("未授权设备不得拨号，calls=%d", e.d.calls)
	}
	var denied int
	for _, a := range e.audits(t) {
		if strings.HasPrefix(a.Action, "remote.") && a.Phase == store.PhaseDecision && a.Result == store.ResultDenied {
			denied++
		}
	}
	if denied != 2 {
		t.Fatalf("拒绝应写审计: %+v", e.audits(t))
	}
}

func TestAuthorizerErrorFailsClosed(t *testing.T) {
	e := setup(t, failAuth{}, nil)
	_, err := e.svc.Connect(context.Background(), actor, "d1", "c1", nil)
	if codeOf(err) != CodeAuthorizerFailed || e.d.calls != 0 {
		t.Fatalf("err = %v calls=%d", err, e.d.calls)
	}
}

func TestConnectAuditsAndReusesSession(t *testing.T) {
	e := setup(t, allowList{"d1": true}, nil)
	var stages []diag.Stage
	rep := diag.Reporter(func(r diag.StageResult) { stages = append(stages, r.Stage) })
	info, err := e.svc.Connect(context.Background(), actor, "d1", "c1", rep)
	if err != nil || info.State != session.StateConnected {
		t.Fatalf("info=%+v err=%v", info, err)
	}
	if len(stages) != 1 || stages[0] != diag.StageTCP {
		t.Fatalf("阶段应原样上报: %v", stages)
	}
	if _, err := e.svc.Connect(context.Background(), actor, "d1", "c1", nil); err != nil || e.d.calls != 1 {
		t.Fatalf("应复用会话 calls=%d err=%v", e.d.calls, err)
	}
	if got := e.d.specs[0]; got.Username != "admin" || got.Realm != "WIN.TEST" || string(got.Secret.Reveal()) != testSecret {
		t.Fatalf("拨号参数: %+v", got)
	}
	var conn []store.AuditRecord
	for _, a := range e.audits(t) {
		if a.Action == access.ActRemoteConnect {
			conn = append(conn, a)
		}
	}
	if len(conn) < 2 { // 判定 + 结果两段
		t.Fatalf("连接应写两段审计: %+v", conn)
	}
	for _, a := range e.audits(t) {
		if strings.Contains(string(a.Detail), testSecret) {
			t.Fatalf("审计不得含口令: %+v", a)
		}
	}
	if got := e.states(); len(got) < 2 || got[0] != session.StateConnecting || got[len(got)-1] != session.StateConnected {
		t.Fatalf("状态序列: %v", got)
	}
}

func TestConnectFailureStates(t *testing.T) {
	cases := []struct {
		stage diag.Stage
		want  session.State
	}{{diag.StageAuth, session.StateAuthFailed}, {diag.StageTLS, session.StateTLSError}, {diag.StageTCP, session.StateUnreachable}, {diag.StageShell, session.StateUnreachable}}
	for _, c := range cases {
		e := setup(t, allowList{"d1": true}, nil)
		e.d.err = diag.New(c.stage, "winrm.x", "m", "", false, errors.New("boom"))
		_, err := e.svc.Connect(context.Background(), actor, "d1", "c1", nil)
		if de, ok := diag.As(err); !ok || de.Stage != c.stage {
			t.Fatalf("%s: 诊断错误应原样返回: %v", c.stage, err)
		}
		if st := e.states(); st[len(st)-1] != c.want {
			t.Fatalf("%s: states=%v", c.stage, st)
		}
		if rs := e.audits(t); !hasFailedResult(rs, access.ActRemoteConnect) {
			t.Fatalf("%s: 失败应写结果审计: %+v", c.stage, rs)
		}
	}
}

func hasFailedResult(rs []store.AuditRecord, action string) bool {
	for _, r := range rs {
		if r.Action == action && r.Phase == store.PhaseOutcome && r.Result != store.ResultOK {
			return true
		}
	}
	return false
}

func TestExecRequiresWriteModeAndConfirmation(t *testing.T) {
	e := setup(t, allowList{"d1": true}, nil)
	req := ExecRequest{DeviceID: "d1", CredentialID: "c1", Spec: remote.Command{Line: "net user admin " + testSecret}}
	// 默认只读：命令执行被拒，且不拨号。
	_, err := e.svc.Exec(context.Background(), actor, req, io.Discard, io.Discard)
	if codeOf(err) != "access.read_only" || e.d.calls != 0 {
		t.Fatalf("只读模式应拒绝: %v calls=%d", err, e.d.calls)
	}
	e.writeMode(t)
	var out strings.Builder
	res, err := e.svc.Exec(context.Background(), actor, req, &out, io.Discard)
	if err != nil || res.ExitCode != 0 || out.String() != "hello\n" || res.StdoutBytes != 6 {
		t.Fatalf("res=%+v out=%q err=%v", res, out.String(), err)
	}
	if len(e.conf.reqs) == 0 {
		t.Fatal("任意命令执行必须经原生确认")
	}
	for _, a := range e.audits(t) {
		if strings.Contains(string(a.Detail), testSecret) {
			t.Fatalf("命令里的口令不得进审计: %+v", a)
		}
	}
	if !strings.Contains(strings.Join(e.conf.reqs[0].Risks, ""), "命令摘要") {
		t.Fatalf("确认框应带命令摘要: %+v", e.conf.reqs[0])
	}
	// 确认框是给操作员本人看的原生框：必须显示要执行的完整命令（审计里则不记命令正文）。
	if !strings.Contains(e.conf.reqs[0].Summary, "net user admin") {
		t.Fatalf("确认框应显示命令: %+v", e.conf.reqs[0])
	}
}

func TestExecDeclinedDoesNotRun(t *testing.T) {
	e := setup(t, allowList{"d1": true}, nil)
	e.writeMode(t)
	e.conf.answer = false
	_, err := e.svc.Exec(context.Background(), actor, ExecRequest{DeviceID: "d1", CredentialID: "c1", Spec: remote.Command{Line: "hostname"}}, io.Discard, io.Discard)
	if codeOf(err) != "access.confirm_declined" || e.d.calls != 0 {
		t.Fatalf("err=%v calls=%d", err, e.d.calls)
	}
}

func TestReadOnlyQueryNeedsNoConfirmationInReadOnlyMode(t *testing.T) {
	e := setup(t, allowList{"d1": true}, nil)
	_, err := e.svc.Exec(context.Background(), actor, ExecRequest{DeviceID: "d1", CredentialID: "c1", ReadOnly: true, Intent: "读取进程列表",
		Spec: remote.Command{Line: "Get-Process", PowerShell: true}}, io.Discard, io.Discard)
	if err != nil || len(e.conf.reqs) != 0 {
		t.Fatalf("err=%v confirms=%d", err, len(e.conf.reqs))
	}
	var q int
	for _, a := range e.audits(t) {
		if a.Action == access.ActRemoteQuery {
			q++
		}
	}
	if q < 2 {
		t.Fatalf("只读查询也必须写两段审计: %+v", e.audits(t))
	}
}

func TestExecErrorAuditedAndCancelUnverifiedMarked(t *testing.T) {
	e := setup(t, allowList{"d1": true}, nil)
	e.d.setup = func(s *fakeSession) {
		s.execFn = func(ctx context.Context, _ remote.Command, _, _ io.Writer) (int, error) {
			<-ctx.Done()
			return -1, errors.Join(ctx.Err(), remote.ErrCancelUnverified)
		}
	}
	e.writeMode(t)
	_, err := e.svc.Exec(context.Background(), actor, ExecRequest{DeviceID: "d1", CredentialID: "c1", Timeout: 50 * time.Millisecond, Spec: remote.Command{Line: "ping -t x"}}, io.Discard, io.Discard)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, remote.ErrCancelUnverified) {
		t.Fatalf("err = %v", err)
	}
	var found bool
	for _, a := range e.audits(t) {
		if a.Action == access.ActRemoteExec && strings.Contains(string(a.Detail), "cancel_unverified") {
			found = true
		}
	}
	if !found {
		t.Fatalf("审计应标明取消未核实: %+v", e.audits(t))
	}
}

func TestDeadSessionIsRebuiltBeforeExec(t *testing.T) {
	e := setup(t, allowList{"d1": true}, nil)
	e.writeMode(t)
	run := func() error {
		_, err := e.svc.Exec(context.Background(), actor, ExecRequest{DeviceID: "d1", CredentialID: "c1", Spec: remote.Command{Line: "hostname"}}, io.Discard, io.Discard)
		return err
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	e.d.sess[0].dead.Store(true)
	if err := run(); err != nil || e.d.calls != 2 {
		t.Fatalf("应重建会话: calls=%d err=%v", e.d.calls, err)
	}
	if !e.d.sess[0].closed.Load() {
		t.Fatal("失效会话应被关闭")
	}
}

func TestCredentialChangeRebuildsSession(t *testing.T) {
	e := setup(t, allowList{"d1": true}, nil)
	if _, err := e.svc.Connect(context.Background(), actor, "d1", "c1", nil); err != nil {
		t.Fatal(err)
	}
	e.creds.at = e.creds.at.Add(time.Hour) // 凭据被更新
	if _, err := e.svc.Connect(context.Background(), actor, "d1", "c1", nil); err != nil || e.d.calls != 2 || !e.d.sess[0].closed.Load() {
		t.Fatalf("凭据更新后应丢弃旧会话: calls=%d err=%v", e.d.calls, err)
	}
}

func TestSkipVerifyWithoutPinNeedsConfirmationAndPinSkipsIt(t *testing.T) {
	e := setup(t, allowList{"d2": true}, nil)
	e.writeMode(t)
	if _, err := e.svc.Connect(context.Background(), actor, "d2", "c1", nil); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) == 0 || !strings.Contains(strings.Join(e.conf.reqs[0].Risks, ""), "跳过证书校验") {
		t.Fatalf("无 pin 的跳过校验必须高风险确认: %+v", e.conf.reqs)
	}
	e2 := setup(t, allowList{"d2": true}, []string{"ab"})
	e2.writeMode(t)
	if _, err := e2.svc.Connect(context.Background(), actor, "d2", "c1", nil); err != nil || len(e2.conf.reqs) != 0 {
		t.Fatalf("有 pin 时只认 pin，不应再确认: err=%v reqs=%d", err, len(e2.conf.reqs))
	}
	if got := e2.d.specs[0].Pins; len(got) != 1 || got[0] != "ab" {
		t.Fatalf("pin 应传给拨号: %v", got)
	}
}

func TestIdleSweepAndForget(t *testing.T) {
	e := setup(t, allowList{"d1": true}, nil)
	if _, err := e.svc.Connect(context.Background(), actor, "d1", "c1", nil); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.Sessions(); len(got) != 1 || got[0].State != session.StateConnected {
		t.Fatalf("sessions = %+v", got)
	}
	e.svc.Forget("d1")
	if !e.d.sess[0].closed.Load() || len(e.svc.Sessions()) != 0 {
		t.Fatalf("Forget 应断开: %+v", e.svc.Sessions())
	}
}

func TestInvalidRequests(t *testing.T) {
	e := setup(t, allowList{"d1": true}, nil)
	if _, err := e.svc.Exec(context.Background(), actor, ExecRequest{DeviceID: "d1", CredentialID: "c1", Spec: remote.Command{Line: "  "}}, io.Discard, io.Discard); codeOf(err) != CodeInvalidRequest {
		t.Fatalf("空命令: %v", err)
	}
	if _, err := e.svc.Connect(context.Background(), actor, "nope", "c1", nil); codeOf(err) != CodeDeviceNotFound {
		t.Fatalf("未知设备: %v", err)
	}
}

// 长命令运行期间会话不能被空闲回收误杀：keepAlive 要定期 Touch（命令时长远超空闲时间）。
func TestLongExecIsNotRecycledByIdleSweep(t *testing.T) {
	oldTouch := touchEvery
	touchEvery = 20 * time.Millisecond
	defer func() { touchEvery = oldTouch }()

	e := setupIdle(t, allowList{"d1": true}, nil, 150*time.Millisecond)
	e.writeMode(t)
	e.d.setup = func(s *fakeSession) {
		s.execFn = func(ctx context.Context, _ remote.Command, _, _ io.Writer) (int, error) {
			// 命令运行 400ms（> 空闲时间 150ms），期间有人触发空闲回收。
			deadline := time.Now().Add(400 * time.Millisecond)
			for time.Now().Before(deadline) {
				time.Sleep(25 * time.Millisecond)
				if n := e.svc.pool.Sweep(); n != 0 {
					return 0, errors.New("在途命令的会话被空闲回收")
				}
			}
			return 0, nil
		}
	}
	if _, err := e.svc.Exec(context.Background(), actor, ExecRequest{DeviceID: "d1", CredentialID: "c1", Spec: remote.Command{Line: "long"}}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if e.d.sess[0].closed.Load() {
		t.Fatal("会话不应被关闭")
	}
}
