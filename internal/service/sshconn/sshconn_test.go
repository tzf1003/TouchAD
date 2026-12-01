package sshconn

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/sshx"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const testPassword = "s3cret-Pw-do-not-log"

var op = access.Local("tester")

type allowAll struct{}

func (allowAll) Authorized(context.Context, string, remote.Device) (bool, error) { return true, nil }

type errAuthz struct{}

func (errAuthz) Authorized(context.Context, string, remote.Device) (bool, error) {
	return true, errors.New("backend down") // 同时返回 true 与错误：仍须按拒绝处理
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
	key   *sshx.HostKey // 服务器当前出示的主机密钥
	dials int
	eps   []sshx.Endpoint // 每次拨号收到的 Endpoint
}

func setup(t *testing.T, devices remote.DeviceAuthorizer, writable bool) *env {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	if writable {
		accesstest.EnableWrites(t, db)
	}
	e := &env{rec: rec, conf: &scriptedConfirm{answer: true}, creds: &fakeCreds{}, st: db, sess: &fakeSession{}}
	g.SetConfirmer(e.conf)
	hk := newHostKey(t, "h", 22)
	e.key = &hk
	e.svc = New(db, g, e.creds, devices)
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
	return e
}

func in(host string) ConnectInput {
	return ConnectInput{Target: Target{Host: host, Port: 22}, CredentialID: "cred1"}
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

func TestDefaultDeniesEveryDevice(t *testing.T) {
	e := setup(t, nil, true) // nil → remote.DenyAll
	_, err := e.svc.Connect(context.Background(), op, in("h"))
	if !errors.Is(err, access.ErrDenied) || codeOf(err) != CodeDeviceNotAuthorized {
		t.Fatalf("默认实现必须拒绝：%v", err)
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

func TestAuthorizerErrorFailsClosed(t *testing.T) {
	e := setup(t, errAuthz{}, true)
	if _, err := e.svc.Connect(context.Background(), op, in("h")); codeOf(err) != CodeDeviceNotAuthorized {
		t.Fatalf("授权检查出错必须拒绝：%v", err)
	}
	if e.dials != 0 {
		t.Fatal("不应拨号")
	}
}

func TestTargetValidation(t *testing.T) {
	e := setup(t, allowAll{}, true)
	for _, h := range []string{"", "  ", "a b", "x/y"} {
		if _, err := e.svc.Connect(context.Background(), op, in(h)); codeOf(err) != CodeInvalidTarget {
			t.Errorf("主机 %q 应被拒绝：%v", h, err)
		}
	}
	bad := in("h")
	bad.Port = 70000
	if _, err := e.svc.Connect(context.Background(), op, bad); codeOf(err) != CodeInvalidTarget {
		t.Errorf("端口越界应被拒绝：%v", err)
	}
}

func TestTOFUConfirmsThenPins(t *testing.T) {
	e := setup(t, allowAll{}, true)
	ctx := context.Background()
	sess, err := e.svc.Connect(ctx, op, ConnectInput{Target: Target{Host: "Host.Lab.Test.", Port: 2222}, CredentialID: "c"})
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
	if _, err := e.svc.Connect(ctx, op, ConnectInput{Target: Target{Host: "host.lab.test", Port: 2222}, CredentialID: "c"}); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != 1 {
		t.Fatal("已固定的主机不应再弹确认")
	}
	// 同主机不同端口是另一台服务：独立 TOFU。
	if _, err := e.svc.Connect(ctx, op, ConnectInput{Target: Target{Host: "host.lab.test", Port: 22}, CredentialID: "c"}); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != 2 {
		t.Fatal("不同端口应各自首次确认")
	}
}

func TestTOFUDeclinedStoresNothing(t *testing.T) {
	e := setup(t, allowAll{}, true)
	e.conf.answer = false
	_, err := e.svc.Connect(context.Background(), op, in("h"))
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
	e := setup(t, allowAll{}, false) // 默认只读
	_, err := e.svc.Connect(context.Background(), op, in("h"))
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
	e := setup(t, allowAll{}, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in("h")); err != nil {
		t.Fatal(err)
	}
	old := *e.key
	nk := newHostKey(t, "h", 22)
	e.key = &nk
	e.conf.reqs = nil
	_, err := e.svc.Connect(ctx, op, in("h"))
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
	e := setup(t, allowAll{}, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in("h")); err != nil {
		t.Fatal(err)
	}
	// 未变：无需替换。
	if _, err := e.svc.ReplaceHostKey(ctx, op, in("h")); codeOf(err) != CodeKnownHostUnchanged {
		t.Fatalf("指纹未变应提示无需替换：%v", err)
	}
	old := *e.key
	nk := newHostKey(t, "h", 22)
	e.key = &nk
	e.conf.reqs = nil

	// 拒绝 → 不变。
	e.conf.answer = false
	if _, err := e.svc.ReplaceHostKey(ctx, op, in("h")); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("操作员拒绝应返回 Guard 拒绝：%v", err)
	}
	if hs, _ := e.svc.ListKnownHosts(ctx, ""); hs[0].Fingerprint != old.Fingerprint {
		t.Fatal("拒绝后不得替换")
	}
	// 确认 → 替换；确认框并排展示新旧指纹。
	e.conf.answer = true
	e.conf.reqs = nil
	e.svc.guard.SetClock(nowPlus(10)) // 越过取消冷却
	info, err := e.svc.ReplaceHostKey(ctx, op, in("h"))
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
	if _, err := e.svc.Connect(ctx, op, in("h")); err != nil {
		t.Fatalf("替换后应能连接：%v", err)
	}
	if _, err := e.svc.ReplaceHostKey(ctx, op, ConnectInput{Target: Target{Host: "unknown"}}); codeOf(err) != CodeNoSuchKnownHost {
		t.Fatalf("未固定的主机无从替换：%v", err)
	}
}

func TestForgetKnownHost(t *testing.T) {
	e := setup(t, allowAll{}, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in("h")); err != nil {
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

func TestKnownHostsAreProjectScoped(t *testing.T) {
	e := setup(t, allowAll{}, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in("h")); err != nil {
		t.Fatal(err)
	}
	if hs, err := e.svc.ListKnownHosts(ctx, "other-project"); err != nil || len(hs) != 0 {
		t.Fatalf("别的项目不应看到：%v %v", hs, err)
	}
}

func TestUnsupportedCredentialKind(t *testing.T) {
	e := setup(t, allowAll{}, true)
	e.creds.kind = "kerberos_keytab"
	if _, err := e.svc.Connect(context.Background(), op, in("h")); codeOf(err) != CodeCredentialKind {
		t.Fatalf("非口令/私钥凭据不能用于 SSH：%v", err)
	}
	if e.dials != 0 {
		t.Fatal("不应拨号")
	}
}

func TestExecAndShellGuardedAndAudited(t *testing.T) {
	e := setup(t, allowAll{}, true)
	ctx := context.Background()
	sess, err := e.svc.Connect(ctx, op, in("h"))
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
	e := setup(t, allowAll{}, true)
	ctx := context.Background()
	sess, err := e.svc.Connect(ctx, op, in("h"))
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

func nowPlus(sec int) func() time.Time {
	t := time.Now().Add(time.Duration(sec) * time.Minute)
	return func() time.Time { return t }
}

// 已固定的主机密钥类型必须被锁进握手算法：否则服务器同时有多把密钥时会协商出另一类型，被误报为「已变更」。
func TestPinnedKeyTypeRestrictsHandshakeAlgorithms(t *testing.T) {
	e := setup(t, allowAll{}, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in("h")); err != nil {
		t.Fatal(err)
	}
	if len(e.eps[0].HostKeyAlgorithms) != 0 {
		t.Fatalf("首次连接不应限制算法：%v", e.eps[0].HostKeyAlgorithms)
	}
	if _, err := e.svc.Connect(ctx, op, in("h")); err != nil {
		t.Fatal(err)
	}
	got := e.eps[1].HostKeyAlgorithms
	if want := sshx.AlgorithmsFor(e.key.Type); len(got) == 0 || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("再次连接应锁定已固定类型的算法 %v，实际 %v", want, got)
	}
}

// 确认框期间记录被别处改动：Replace 与 Forget 都应以专用错误码失败，而不是静默覆盖或删除。
func TestKnownHostChangedDuringConfirmation(t *testing.T) {
	e := setup(t, allowAll{}, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in("h")); err != nil {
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
	if _, err := e.svc.ReplaceHostKey(ctx, op, in("h")); codeOf(err) != CodeKnownHostChanged {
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

func TestAddrBracketsIPv6(t *testing.T) {
	if got := (Target{Host: "::1", Port: 22}).addr(); got != "[::1]:22" {
		t.Fatalf("IPv6 应带方括号：%s", got)
	}
	if got := (Target{Host: "h.example", Port: 2222}).addr(); got != "h.example:2222" {
		t.Fatal(got)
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
