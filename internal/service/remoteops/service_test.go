package remoteops

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/deviceconn"
	"github.com/tzf1003/touchad/internal/service/errs"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
	"github.com/tzf1003/touchad/internal/service/sshconn"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

var actor = access.Local("tester")

// fixedResolver 让 Guard 不做真实 DNS（AGENTS.md：服务单测必须注入解析器，#110 因真实 DNS 在 CI 失败）。
type fixedResolver struct{}

func (fixedResolver) LookupHost(context.Context, string) ([]string, error) {
	return []string{"10.0.0.5"}, nil
}

func (fixedResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, nil
}

// fakeWin 是 WinRM 后端的替身：记录请求，按预设写出 stdout/stderr 并返回预设结果。
type fakeWin struct {
	calls  int
	last   rsvc.ExecRequest
	res    rsvc.ExecResult
	stdout string
	stderr string
	err    error
	// rows 是 QueryArray 解码的 JSON 数组；queryErr 非空时 QueryArray 直接返回它。
	rows     string
	queryErr error
	// writes 记录 Mutate 收到的写请求；writeErr 是 Mutate 返回的结果。
	writes   []rsvc.WriteSpec
	writeErr error
}

// QueryArray 是结构化查询的替身：记录请求并把 rows 解码进 out（与真实后端一样，失败时 out 不变）。
func (f *fakeWin) QueryArray(_ context.Context, _ access.Actor, req rsvc.ExecRequest, _ int, out any) error {
	f.calls++
	f.last = req
	if f.queryErr != nil {
		return f.queryErr
	}
	return json.Unmarshal([]byte(f.rows), out)
}

// Mutate 是写操作的替身：记录请求，返回预设的 writeErr（写脚本不会真的执行）。
func (f *fakeWin) Mutate(_ context.Context, _ access.Actor, ws rsvc.WriteSpec) error {
	f.calls++
	f.writes = append(f.writes, ws)
	return f.writeErr
}

func (f *fakeWin) Exec(_ context.Context, _ access.Actor, req rsvc.ExecRequest, stdout, stderr io.Writer) (rsvc.ExecResult, error) {
	f.calls++
	f.last = req
	if f.stdout != "" {
		_, _ = io.WriteString(stdout, f.stdout)
	}
	if f.stderr != "" {
		_, _ = io.WriteString(stderr, f.stderr)
	}
	return f.res, f.err
}

// fakeSSH 是 SSH 后端的替身：每次 Connect 返回一个新会话，会话的 Shell 返回 shell。
type fakeSSH struct {
	connects int
	last     sshconn.ConnectInput
	shell    *fakeShell
	shellErr error // 非空时 Shell 直接返回它（例如 remote.ErrShellUnsupported）
	opts     remote.ShellOptions
	exec     remote.ExecResult
	execOut  string
	sess     *fakeSession // 最近一次 Connect 返回的会话
}

func (f *fakeSSH) Connect(_ context.Context, _ access.Actor, in sshconn.ConnectInput) (remote.Session, error) {
	f.connects++
	f.last = in
	f.sess = &fakeSession{ssh: f}
	return f.sess, nil
}

type fakeSession struct {
	ssh    *fakeSSH
	closed bool
}

func (s *fakeSession) Exec(_ context.Context, _ remote.Command, out remote.Streams) (remote.ExecResult, error) {
	if s.ssh.execOut != "" {
		_, _ = io.WriteString(out.Stdout, s.ssh.execOut)
	}
	return s.ssh.exec, nil
}

func (s *fakeSession) Shell(_ context.Context, opts remote.ShellOptions) (remote.Shell, error) {
	s.ssh.opts = opts
	if s.ssh.shellErr != nil {
		return nil, s.ssh.shellErr
	}
	return s.ssh.shell, nil
}

func (s *fakeSession) Close() error { s.closed = true; return nil }

// fakeShell 模拟远端终端：emit 写出输出，end 模拟远端退出，Close 模拟本地关闭。
type fakeShell struct {
	pr   *io.PipeReader
	pw   *io.PipeWriter
	done chan struct{}
	once sync.Once
	exit int

	mu      sync.Mutex
	written []byte
	resized [][2]int
}

func newFakeShell() *fakeShell {
	pr, pw := io.Pipe()
	return &fakeShell{pr: pr, pw: pw, done: make(chan struct{})}
}

func (s *fakeShell) Read(p []byte) (int, error) { return s.pr.Read(p) }

func (s *fakeShell) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.written = append(s.written, p...)
	return len(p), nil
}

func (s *fakeShell) Resize(cols, rows int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resized = append(s.resized, [2]int{cols, rows})
	return nil
}

func (s *fakeShell) Wait(ctx context.Context) (int, error) {
	select {
	case <-s.done:
		return s.exit, nil
	case <-ctx.Done():
		return -1, ctx.Err()
	}
}

func (s *fakeShell) Close() error {
	s.end(-1)
	return s.pr.Close()
}

func (s *fakeShell) end(code int) {
	s.once.Do(func() {
		s.exit = code
		close(s.done)
		_ = s.pw.Close()
	})
}

func (s *fakeShell) emit(text string) { _, _ = s.pw.Write([]byte(text)) }

func (s *fakeShell) input() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.written)
}

func (s *fakeShell) resizes() [][2]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][2]int(nil), s.resized...)
}

// lockedBuffer 让测试在终端仍运行时读取已写出的输出。
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type env struct {
	st     store.Store
	rec    *audit.Recorder
	g      *access.Guard
	win    *fakeWin
	ssh    *fakeSSH
	svc    *Service
	sshDev string // 已授权且已配置（SSH）
	winDev string // 已授权且已配置（WinRM）
}

func setup(t *testing.T) *env {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	accesstest.EnableWrites(t, db)
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	g.SetResolver(fixedResolver{})
	e := &env{st: db, rec: rec, g: g, win: &fakeWin{}, ssh: &fakeSSH{shell: newFakeShell()}}
	e.svc = New(db, g, e.win, e.ssh)
	t.Cleanup(e.svc.Close)
	e.sshDev = e.seed(t, "ssh.lab.test", "10.0.0.10", true)
	e.configure(t, e.sshDev, remote.ProtocolSSH)
	e.winDev = e.seed(t, "win.lab.test", "10.0.0.11", true)
	e.configure(t, e.winDev, remote.ProtocolWinRM)
	return e
}

// seed 在台账登记一台手工资产；allow 为真时再放行它（资产级 allow 规则）。
func (e *env) seed(t *testing.T, host, ip string, allow bool) string {
	t.Helper()
	ctx := context.Background()
	id := store.NewID()
	if err := e.st.Assets().Create(ctx, store.Asset{ID: id, ProjectID: store.DefaultProjectID,
		Source: store.AssetSourceManual, Hostname: host, IP: ip}); err != nil {
		t.Fatal(err)
	}
	if allow {
		if err := e.st.Scopes().CreateHostScope(ctx, store.HostScope{ID: store.NewID(), ProjectID: store.DefaultProjectID,
			Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, AssetID: id, CreatedBy: string(actor)}); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// configure 保存设备的远程连接配置（协议与端口）；没有它的资产视为未配置。
func (e *env) configure(t *testing.T, assetID string, protocol remote.Protocol) {
	t.Helper()
	c := store.DeviceConn{ProjectID: store.DefaultProjectID, AssetID: assetID, Protocol: string(protocol), Port: 22}
	if protocol == remote.ProtocolWinRM { // 表的 CHECK 约束要求 WinRM 配置必须带认证方式
		c.Port, c.WinRMAuth = 5985, "kerberos"
	}
	if err := e.st.DeviceConns().Put(context.Background(), c); err != nil {
		t.Fatal(err)
	}
}

// denied 数出针对该资产、该动作的拒绝审计记录条数。
func (e *env) denied(t *testing.T, action, assetID string) int {
	t.Helper()
	recs, _, err := e.rec.List(context.Background(), store.AuditFilter{Action: action, Result: store.ResultDenied}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		if r.TargetID == assetID {
			n++
		}
	}
	return n
}

func assertCode(t *testing.T, err error, want string) {
	t.Helper()
	if got := errs.CodeOr(err, ""); got != want {
		t.Fatalf("code = %q (err %v), want %q", got, err, want)
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// 越界（未授权）的资产：三种操作都在读取配置或连接之前拒绝、写拒绝审计，后端一次都不调用。
func TestUnauthorizedAssetIsRefusedBeforeAnyBackendAndAudited(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	stray := e.seed(t, "stray.lab.test", "10.0.0.30", false)

	_, err := e.svc.Exec(ctx, actor, ExecInput{AssetID: stray, Line: "whoami"}, io.Discard, io.Discard)
	assertCode(t, err, access.CodeOutOfScope)
	_, err = e.svc.OpenTerminal(ctx, actor, TerminalInput{SessionID: "t-stray", AssetID: stray}, io.Discard)
	assertCode(t, err, access.CodeOutOfScope)
	_, err = e.svc.SystemInfo(ctx, actor, stray, "")
	assertCode(t, err, access.CodeOutOfScope)

	if e.win.calls != 0 || e.ssh.connects != 0 {
		t.Fatalf("a backend was reached for an out-of-scope asset: win=%d ssh=%d", e.win.calls, e.ssh.connects)
	}
	for _, action := range []string{access.ActRemoteExec, access.ActRemoteShell, access.ActRemoteQuery} {
		if n := e.denied(t, action, stray); n != 1 {
			t.Fatalf("%s: denial audit records = %d, want 1", action, n)
		}
	}
}

// 已授权但未配置：报 remote.not_configured，同样不调用后端。
func TestAuthorizedUnconfiguredAssetReportsNotConfigured(t *testing.T) {
	e := setup(t)
	bare := e.seed(t, "bare.lab.test", "10.0.0.31", true)

	_, err := e.svc.Exec(context.Background(), actor, ExecInput{AssetID: bare, Line: "whoami"}, io.Discard, io.Discard)
	assertCode(t, err, deviceconn.CodeNotConfigured)
	if e.win.calls != 0 || e.ssh.connects != 0 {
		t.Fatalf("a backend was reached for an unconfigured asset: win=%d ssh=%d", e.win.calls, e.ssh.connects)
	}
}

func TestSSHExecRunsOnSessionAndReturnsExitCode(t *testing.T) {
	e := setup(t)
	e.ssh.exec = remote.ExecResult{ExitCode: 3}
	e.ssh.execOut = "hi\n"
	var stdout bytes.Buffer

	code, err := e.svc.Exec(context.Background(), actor, ExecInput{AssetID: e.sshDev, CredentialID: "cred-1", Line: "uptime"}, &stdout, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if code != 3 || stdout.String() != "hi\n" {
		t.Fatalf("code=%d stdout=%q, want 3 and %q", code, stdout.String(), "hi\n")
	}
	if e.ssh.last.Target.AssetID != e.sshDev || e.ssh.last.CredentialID != "cred-1" {
		t.Fatalf("connect input = %+v, want the asset and credential from the request", e.ssh.last)
	}
	if e.win.calls != 0 {
		t.Fatalf("WinRM backend called for an SSH device")
	}
}

func TestSSHExecRefusesPowerShellModeAndAudits(t *testing.T) {
	e := setup(t)
	_, err := e.svc.Exec(context.Background(), actor, ExecInput{AssetID: e.sshDev, Line: "Get-Date", PowerShell: true}, io.Discard, io.Discard)
	assertCode(t, err, rsvc.CodeUnsupported)
	if e.ssh.connects != 0 {
		t.Fatalf("SSH connected although the PowerShell mode was refused")
	}
	if n := e.denied(t, access.ActRemoteExec, e.sshDev); n != 1 {
		t.Fatalf("denial audit records = %d, want 1", n)
	}
}

// WinRM 的 stdout、stderr 与退出码原样转交（stderr 的 CLIXML 过滤在装配层，见 app.winRMExec）。
func TestWinRMExecForwardsStreamsAndExitCode(t *testing.T) {
	e := setup(t)
	e.win.stdout = "out\n"
	e.win.stderr = "boom\n"
	e.win.res = rsvc.ExecResult{ExitCode: 7}
	var stdout, stderr bytes.Buffer

	code, err := e.svc.Exec(context.Background(), actor, ExecInput{AssetID: e.winDev, Line: "Get-Thing", PowerShell: true}, &stdout, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if code != 7 || stdout.String() != "out\n" || stderr.String() != "boom\n" {
		t.Fatalf("code=%d stdout=%q stderr=%q, want 7, %q and %q", code, stdout.String(), stderr.String(), "out\n", "boom\n")
	}
	if !e.win.last.Spec.PowerShell {
		t.Fatalf("the WinRM request did not run in PowerShell mode")
	}
}

// 会话不提供交互终端（remote.ErrShellUnsupported）是能力缺失：给稳定的不支持码而不是连接失败；会话要关，终端不留在表里。
func TestTerminalWithoutShellCapabilityIsUnsupportedAndSessionClosed(t *testing.T) {
	e := setup(t)
	e.ssh.shellErr = remote.ErrShellUnsupported

	_, err := e.svc.OpenTerminal(context.Background(), actor, TerminalInput{SessionID: "t-cap", AssetID: e.sshDev, Cols: 80, Rows: 24}, io.Discard)
	assertCode(t, err, rsvc.CodeUnsupported)
	if e.ssh.sess == nil || !e.ssh.sess.closed {
		t.Fatalf("the SSH session was not closed after the shell was refused")
	}
	assertCode(t, e.svc.WriteTerminal("t-cap", []byte("x")), CodeTerminalNotFound)
}

func TestWinRMTerminalIsRefusedAndAudited(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	_, err := e.svc.OpenTerminal(ctx, actor, TerminalInput{SessionID: "t-win", AssetID: e.winDev}, io.Discard)
	assertCode(t, err, rsvc.CodeUnsupported)
	if e.ssh.connects != 0 || e.win.calls != 0 {
		t.Fatalf("a backend was reached for a refused WinRM terminal")
	}
	if n := e.denied(t, access.ActRemoteShell, e.winDev); n != 1 {
		t.Fatalf("denial audit records = %d, want 1", n)
	}
	// 拒绝时不占用会话 ID：之后对它的写入应报不存在。
	assertCode(t, e.svc.WriteTerminal("t-win", []byte("x")), CodeTerminalNotFound)
}

func TestSystemInfoParsesWinRMOutputAsReadOnlyPowerShell(t *testing.T) {
	e := setup(t)
	e.win.stdout = "warning: noise before\n" +
		`{"computerName":"WLWS1","osCaption":"Microsoft Windows 11 Pro","osVersion":"10.0.22631","osBuild":"22631",` +
		`"servicePack":"","updateRevision":2861,"lastBoot":"2026-12-01T08:00:00.0000000Z","manufacturer":"LENOVO","model":"ThinkPad",` +
		`"memoryBytes":17179869184,"cpuName":"Intel Core i7","cpuCores":8}` + "\nnoise after\n"

	got, err := e.svc.SystemInfo(context.Background(), actor, e.winDev, "cred-1")
	if err != nil {
		t.Fatal(err)
	}
	want := Info{ComputerName: "WLWS1", OSCaption: "Microsoft Windows 11 Pro", OSVersion: "10.0.22631", OSBuild: "22631",
		UpdateRevision: 2861, LastBoot: "2026-12-01T08:00:00.0000000Z", Manufacturer: "LENOVO", Model: "ThinkPad",
		MemoryBytes: 17179869184, CPUName: "Intel Core i7", CPUCores: 8}
	if got != want {
		t.Fatalf("info = %+v, want %+v", got, want)
	}
	if !e.win.last.ReadOnly || !e.win.last.Spec.PowerShell || e.win.last.Timeout != sysInfoTimeout || e.win.last.CredentialID != "cred-1" {
		t.Fatalf("the query request = %+v, want a read-only PowerShell request with the credential", e.win.last)
	}
}

func TestSystemInfoFailuresAreReported(t *testing.T) {
	e := setup(t)
	ctx := context.Background()

	e.win.res = rsvc.ExecResult{ExitCode: 1}
	_, err := e.svc.SystemInfo(ctx, actor, e.winDev, "")
	assertCode(t, err, CodeSysInfoFailed)

	e.win.res = rsvc.ExecResult{}
	e.win.stdout = "not json at all"
	_, err = e.svc.SystemInfo(ctx, actor, e.winDev, "")
	assertCode(t, err, CodeSysInfoInvalid)
}

func TestSystemInfoRefusedOnSSHDeviceAndAudited(t *testing.T) {
	e := setup(t)
	_, err := e.svc.SystemInfo(context.Background(), actor, e.sshDev, "")
	assertCode(t, err, rsvc.CodeUnsupported)
	if e.ssh.connects != 0 {
		t.Fatalf("SSH connected although system info is WinRM-only")
	}
	if n := e.denied(t, access.ActRemoteQuery, e.sshDev); n != 1 {
		t.Fatalf("denial audit records = %d, want 1", n)
	}
}

// 终端的完整生命周期：输出实时到达调用方，输入与窗口大小转发给远端，页面关闭后 OpenTerminal 正常返回并移除条目。
func TestTerminalStreamsOutputAndEndsWhenClosedByPage(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	shell := newFakeShell()
	e.ssh.shell = shell
	out := &lockedBuffer{}
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := e.svc.OpenTerminal(ctx, actor, TerminalInput{SessionID: "t1", AssetID: e.sshDev, Cols: 80, Rows: 24}, out)
		done <- result{code, err}
	}()

	waitUntil(t, "the terminal to accept input", func() bool { return e.svc.WriteTerminal("t1", []byte("uname\n")) == nil })
	shell.emit("Linux lab\n")
	waitUntil(t, "the remote output to reach the caller", func() bool { return out.String() == "Linux lab\n" })
	if !strings.Contains(shell.input(), "uname\n") {
		t.Fatalf("remote input = %q, want it to contain the typed command", shell.input())
	}
	if err := e.svc.ResizeTerminal("t1", 100, 30); err != nil {
		t.Fatal(err)
	}
	if got := shell.resizes(); len(got) == 0 || got[len(got)-1] != [2]int{100, 30} {
		t.Fatalf("resizes = %v, want the last one to be 100x30", got)
	}
	if e.ssh.opts.Term != defaultTermType || e.ssh.opts.Cols != 80 || e.ssh.opts.Rows != 24 {
		t.Fatalf("shell options = %+v, want xterm-256color 80x24", e.ssh.opts)
	}

	if err := e.svc.CloseTerminal("t1"); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("OpenTerminal after a page close returned %v, want nil", r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("OpenTerminal did not return after the page closed the terminal")
	}
	assertCode(t, e.svc.WriteTerminal("t1", []byte("x")), CodeTerminalNotFound)
}

// 远端自己退出：OpenTerminal 返回远端退出码。
func TestTerminalReportsRemoteExitCode(t *testing.T) {
	e := setup(t)
	shell := newFakeShell()
	e.ssh.shell = shell
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := e.svc.OpenTerminal(context.Background(), actor, TerminalInput{SessionID: "t2", AssetID: e.sshDev, Cols: 80, Rows: 24}, io.Discard)
		done <- result{code, err}
	}()
	waitUntil(t, "the terminal to be attached", func() bool { return e.svc.ResizeTerminal("t2", 80, 24) == nil })
	shell.end(7)

	select {
	case r := <-done:
		if r.err != nil || r.code != 7 {
			t.Fatalf("OpenTerminal = (%d, %v), want (7, nil)", r.code, r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("OpenTerminal did not return after the remote shell exited")
	}
}

func TestTerminalSessionIDRules(t *testing.T) {
	e := setup(t)
	ctx := context.Background()

	_, err := e.svc.OpenTerminal(ctx, actor, TerminalInput{SessionID: "", AssetID: e.sshDev}, io.Discard)
	assertCode(t, err, errs.CodeInvalidArgument)
	_, err = e.svc.OpenTerminal(ctx, actor, TerminalInput{SessionID: strings.Repeat("x", maxSessionIDLen+1), AssetID: e.sshDev}, io.Discard)
	assertCode(t, err, errs.CodeInvalidArgument)
	if e.ssh.connects != 0 {
		t.Fatalf("SSH connected for an invalid session ID")
	}

	// 占住一个 ID（尚未挂上会话）：同一 ID 的第二次打开应报已占用，且不建连接。
	if _, err := e.svc.reserve("busy"); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.OpenTerminal(ctx, actor, TerminalInput{SessionID: "busy", AssetID: e.sshDev}, io.Discard)
	assertCode(t, err, CodeTerminalExists)

	// 达到上限后再开报上限，并写审计。
	for i := len(e.svc.terms); i < maxTerminals; i++ {
		if _, err := e.svc.reserve(fmt.Sprintf("fill-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	_, err = e.svc.OpenTerminal(ctx, actor, TerminalInput{SessionID: "over", AssetID: e.sshDev}, io.Discard)
	assertCode(t, err, CodeTerminalLimit)
	if n := e.denied(t, access.ActRemoteShell, e.sshDev); n != 4 {
		t.Fatalf("denial audit records for remote.shell = %d, want 4 (empty, too long, busy, limit)", n)
	}
}

// 服务关闭（应用退出）时结束所有终端，之后的打开一律拒绝。
func TestServiceCloseEndsTerminalsAndRefusesNewOnes(t *testing.T) {
	e := setup(t)
	shell := newFakeShell()
	e.ssh.shell = shell
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.OpenTerminal(context.Background(), actor, TerminalInput{SessionID: "t3", AssetID: e.sshDev}, io.Discard)
		done <- err
	}()
	waitUntil(t, "the terminal to be attached", func() bool { return e.svc.ResizeTerminal("t3", 80, 24) == nil })

	e.svc.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("OpenTerminal after service Close returned %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("OpenTerminal did not return after the service closed")
	}
	_, err := e.svc.OpenTerminal(context.Background(), actor, TerminalInput{SessionID: "t4", AssetID: e.sshDev}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), closedServiceMsg) {
		t.Fatalf("OpenTerminal on a closed service = %v, want %q", err, closedServiceMsg)
	}
}

func TestParseInfoRejectsOutputWithoutAnObject(t *testing.T) {
	for _, out := range []string{"", "no braces", "{not json}", "} reversed {"} {
		if _, err := parseInfo([]byte(out)); err == nil {
			t.Fatalf("parseInfo(%q) succeeded, want an error", out)
		}
	}
}
