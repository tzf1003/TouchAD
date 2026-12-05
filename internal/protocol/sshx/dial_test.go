package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
)

func acceptAll(context.Context, HostKey) error { return nil }

func pwAuth(pw string) Auth {
	return Auth{Kind: AuthPassword, Username: "alice", Secret: secret.FromString(pw)}
}

func mustCode(t *testing.T, err error, code string, stage diag.Stage) *diag.Error {
	t.Helper()
	de, ok := diag.As(err)
	if !ok {
		t.Fatalf("want *diag.Error %s, got %T %v", code, err, err)
	}
	if de.Code != code || de.Stage != stage {
		t.Fatalf("want %s/%s, got %s/%s (%v)", code, stage, de.Code, de.Stage, de)
	}
	return de
}

func TestFingerprintFormat(t *testing.T) {
	s, _ := newSigner(t)
	fp := Fingerprint(s.PublicKey())
	if !strings.HasPrefix(fp, "SHA256:") || strings.ContainsAny(fp, "=") || len(fp) != len("SHA256:")+43 {
		t.Fatalf("指纹格式不是 OpenSSH 的 SHA256:<43 位 base64 无填充>: %q", fp)
	}
}

func TestDialPasswordStagesAndSession(t *testing.T) {
	srv := startServer(t, nil)
	var mu sync.Mutex
	var stages []string
	report := func(r diag.StageResult) {
		mu.Lock()
		stages = append(stages, string(r.Stage)+":"+string(r.Status))
		mu.Unlock()
	}
	var seen HostKey
	c, err := Dial(context.Background(), srv.endpoint(), pwAuth("s3cret-pw"), func(_ context.Context, hk HostKey) error { seen = hk; return nil }, report)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want := []string{"dns:skipped", "tcp:ok", "handshake:ok", "hostkey:ok", "auth:ok"}
	if fmt.Sprint(stages) != fmt.Sprint(want) {
		t.Fatalf("阶段 = %v, want %v", stages, want)
	}
	if seen.Fingerprint != Fingerprint(srv.hostKey.PublicKey()) || seen.Type != "ssh-ed25519" || seen.Port != srv.port() {
		t.Fatalf("主机密钥信息不对: %+v", seen)
	}
}

func TestDialRejectsWithoutVerifier(t *testing.T) {
	srv := startServer(t, nil)
	_, err := Dial(context.Background(), srv.endpoint(), pwAuth("s3cret-pw"), nil, nil)
	mustCode(t, err, CodeConfig, StageHandshake)
	if srv.authAttempts.Load() != 0 {
		t.Fatal("没有校验回调时不应发起连接")
	}
}

func TestHostKeyRejectedSendsNoCredentials(t *testing.T) {
	srv := startServer(t, nil)
	_, err := Dial(context.Background(), srv.endpoint(), pwAuth("s3cret-pw"), func(_ context.Context, hk HostKey) error {
		return ErrHostKeyRejected(hk.Fingerprint)
	}, nil)
	mustCode(t, err, CodeHostKeyRejected, StageHostKey)
	if n := srv.authAttempts.Load(); n != 0 {
		t.Fatalf("主机密钥未被信任，却发起了 %d 次认证", n)
	}
}

func TestHostKeyChangedBlocks(t *testing.T) {
	srv := startServer(t, nil)
	pinned, _ := newSigner(t) // 「已固定」的是另一把
	_, err := Dial(context.Background(), srv.endpoint(), pwAuth("s3cret-pw"), func(_ context.Context, hk HostKey) error {
		return ErrHostKeyChanged(hk.Host, Fingerprint(pinned.PublicKey()), hk.Fingerprint)
	}, nil)
	de := mustCode(t, err, CodeHostKeyChanged, StageHostKey)
	if !strings.Contains(de.Message, Fingerprint(pinned.PublicKey())) || !strings.Contains(de.Message, Fingerprint(srv.hostKey.PublicKey())) {
		t.Fatalf("变更错误应同时给出新旧指纹: %s", de.Message)
	}
	if srv.authAttempts.Load() != 0 {
		t.Fatal("主机密钥变更时不得发送凭据")
	}
}

func TestUnsupportedHostCertificate(t *testing.T) {
	ca, _ := newSigner(t)
	hostSigner, _ := newSigner(t)
	cert := &ssh.Certificate{Key: hostSigner.PublicKey(), CertType: ssh.HostCert, ValidBefore: ssh.CertTimeInfinity, ValidPrincipals: []string{"127.0.0.1"}}
	if err := cert.SignCert(strings.NewReader(strings.Repeat("x", 4096)), ca); err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(cert, hostSigner)
	if err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, func(s *testServer) { s.hostKey = certSigner })
	_, err = Dial(context.Background(), srv.endpoint(), pwAuth("s3cret-pw"), acceptAll, nil)
	mustCode(t, err, CodeHostKeyUnsupport, StageHostKey)
	if srv.authAttempts.Load() != 0 {
		t.Fatal("不支持的主机密钥不得发送凭据")
	}
}

func TestAuthFailureNoSecretLeak(t *testing.T) {
	srv := startServer(t, nil)
	_, err := Dial(context.Background(), srv.endpoint(), pwAuth("wrong-PASSWORD-123"), acceptAll, nil)
	de := mustCode(t, err, CodeAuthFailed, StageAuth)
	if strings.Contains(err.Error(), "wrong-PASSWORD-123") || strings.Contains(de.Message+de.Hint, "wrong-PASSWORD-123") {
		t.Fatal("错误信息不得含口令")
	}
}

func TestPublicKeyAuth(t *testing.T) {
	signer, priv := newSigner(t)
	srv := startServer(t, func(s *testServer) { s.userKey = signer.PublicKey() })
	packed, err := EncodePrivateKey(marshalKeyPEM(t, priv, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Dial(context.Background(), srv.endpoint(), Auth{Kind: AuthPrivateKey, Username: "alice", Secret: packed}, acceptAll, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	// 带口令的私钥。
	packed2, err := EncodePrivateKey(marshalKeyPEM(t, priv, "kp-pass"), []byte("kp-pass"))
	if err != nil {
		t.Fatal(err)
	}
	c, err = Dial(context.Background(), srv.endpoint(), Auth{Kind: AuthPrivateKey, Username: "alice", Secret: packed2}, acceptAll, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	// 服务器不认的私钥 → 认证失败。
	_, other := newSigner(t)
	packed3, _ := EncodePrivateKey(marshalKeyPEM(t, other, ""), nil)
	_, err = Dial(context.Background(), srv.endpoint(), Auth{Kind: AuthPrivateKey, Username: "alice", Secret: packed3}, acceptAll, nil)
	mustCode(t, err, CodeAuthFailed, StageAuth)
}

func TestEncodePrivateKeyErrors(t *testing.T) {
	_, priv := newSigner(t)
	encrypted := marshalKeyPEM(t, priv, "kp-pass")
	if _, err := EncodePrivateKey(encrypted, nil); err == nil {
		t.Fatal("加密私钥缺口令应被拒绝")
	} else {
		mustCode(t, err, CodeKeyPassphrase, StageAuth)
	}
	if _, err := EncodePrivateKey(encrypted, []byte("bad")); err == nil {
		t.Fatal("口令错误应被拒绝")
	} else {
		mustCode(t, err, CodeKeyInvalid, StageAuth)
	}
	_, err := EncodePrivateKey([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET-BODY-xyz\n-----END OPENSSH PRIVATE KEY-----\n"), nil)
	de := mustCode(t, err, CodeKeyInvalid, StageAuth)
	if strings.Contains(err.Error(), "SECRET-BODY") || strings.Contains(de.Message, "SECRET-BODY") {
		t.Fatal("错误信息不得含私钥内容")
	}
	if _, err := EncodePrivateKey(nil, nil); err == nil {
		t.Fatal("空私钥应被拒绝")
	}
	fp, err := PublicKeyFingerprint(func() secret.Bytes { p, _ := EncodePrivateKey(marshalKeyPEM(t, priv, ""), nil); return p }())
	if err != nil || !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("fp=%q err=%v", fp, err)
	}
	// 信封被破坏。
	if err := ValidatePrivateKey(secret.FromString("garbage")); err == nil {
		t.Fatal("损坏的信封应被拒绝")
	}
}

func TestFetchHostKeyNoCredentials(t *testing.T) {
	srv := startServer(t, nil)
	hk, err := FetchHostKey(context.Background(), srv.endpoint())
	if err != nil {
		t.Fatal(err)
	}
	if hk.Fingerprint != Fingerprint(srv.hostKey.PublicKey()) {
		t.Fatalf("fingerprint = %s", hk.Fingerprint)
	}
	if srv.authAttempts.Load() != 0 {
		t.Fatal("FetchHostKey 不得发起认证")
	}
}

func TestAlgorithmsForPinnedType(t *testing.T) {
	if got := AlgorithmsFor("ssh-rsa"); len(got) != 3 || got[0] != ssh.KeyAlgoRSASHA512 {
		t.Fatalf("rsa: %v", got)
	}
	if got := AlgorithmsFor("ssh-ed25519"); len(got) != 1 {
		t.Fatalf("ed25519: %v", got)
	}
	if AlgorithmsFor("") != nil {
		t.Fatal("空类型应不限制")
	}
}

// 已固定 ecdsa 而服务器只提供 ed25519：不是普通的握手失败，必须按「主机密钥已变更」阻断且不发凭据。
func TestPinnedTypeGoneIsHostKeyChanged(t *testing.T) {
	srv := startServer(t, nil)
	ep := srv.endpoint()
	ep.HostKeyAlgorithms = AlgorithmsFor("ecdsa-sha2-nistp256")
	var hostKeyFailed bool
	rec := func(r diag.StageResult) {
		if r.Stage == StageHostKey && r.Status == diag.StatusFailed {
			hostKeyFailed = true
		}
	}
	_, err := Dial(context.Background(), ep, pwAuth("s3cret-pw"), acceptAll, rec)
	mustCode(t, err, CodeHostKeyChanged, StageHostKey)
	if srv.authAttempts.Load() != 0 {
		t.Fatal("不得发起认证")
	}
	if !hostKeyFailed {
		t.Fatal("应上报 hostkey 阶段失败")
	}
	// 对照：去掉固定算法限制后，同一台服务器应能正常连接（说明上面失败确实源于固定算法不匹配；非 SSH 对端的握手失败另见 TestNotSSHServerIsHandshakeError）。
	ep.HostKeyAlgorithms = nil
	if _, err := Dial(context.Background(), ep, pwAuth("s3cret-pw"), acceptAll, nil); err != nil {
		t.Fatalf("未固定时应正常连接：%v", err)
	}
}

func TestTCPRefusedHintIsSSH(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	_, err := Dial(context.Background(), Endpoint{Host: "127.0.0.1", Addr: loopbackAddr(), Port: port, Timeout: time.Second}, pwAuth("x"), acceptAll, nil)
	de := mustCode(t, err, "net.tcp.refused", diag.StageTCP)
	if strings.Contains(de.Hint, "389") || !strings.Contains(de.Hint, "SSH") {
		t.Fatalf("提示应面向 SSH: %q", de.Hint)
	}
}

func TestNotSSHServerIsHandshakeError(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	_, err := Dial(context.Background(), Endpoint{Host: "127.0.0.1", Addr: loopbackAddr(), Port: ln.Addr().(*net.TCPAddr).Port, Timeout: time.Second}, pwAuth("x"), acceptAll, nil)
	mustCode(t, err, CodeHandshakeFailed, StageHandshake)
}

func TestDialCancelled(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0") // 接受后不说话，握手会一直卡住
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	start := time.Now()
	_, err := Dial(ctx, Endpoint{Host: "127.0.0.1", Addr: loopbackAddr(), Port: ln.Addr().(*net.TCPAddr).Port, Timeout: 30 * time.Second}, pwAuth("x"), acceptAll, nil)
	mustCode(t, err, CodeCancelled, StageHandshake)
	if time.Since(start) > 3*time.Second {
		t.Fatal("取消后应迅速返回")
	}
}

func dialOK(t *testing.T, srv *testServer) *Client {
	t.Helper()
	c, err := Dial(context.Background(), srv.endpoint(), pwAuth("s3cret-pw"), acceptAll, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestExecStreamsAndExitCodes(t *testing.T) {
	c := dialOK(t, startServer(t, nil))
	var so, se bytes.Buffer
	res, err := c.Exec(context.Background(), remote.Command{Line: "out"}, remote.Streams{Stdout: &so, Stderr: &se})
	if err != nil || res.ExitCode != 0 || so.String() != "hello-out" || se.String() != "hello-err" {
		t.Fatalf("res=%+v err=%v out=%q err=%q", res, err, so.String(), se.String())
	}
	res, err = c.Exec(context.Background(), remote.Command{Line: "fail"}, remote.Streams{})
	if err != nil || res.ExitCode != 3 {
		t.Fatalf("非零退出码不应是错误: res=%+v err=%v", res, err)
	}
	so.Reset()
	res, err = c.Exec(context.Background(), remote.Command{Line: "cat", Stdin: strings.NewReader("via-stdin")}, remote.Streams{Stdout: &so})
	if err != nil || res.ExitCode != 0 || so.String() != "via-stdin" {
		t.Fatalf("stdin: res=%+v err=%v out=%q", res, err, so.String())
	}
}

func TestExecCancelSendsSIGTERM(t *testing.T) {
	srv := startServer(t, nil)
	c := dialOK(t, srv)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(150 * time.Millisecond); cancel() }()
	start := time.Now()
	_, err := c.Exec(ctx, remote.Command{Line: "hang"}, remote.Streams{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > cancelGrace {
		t.Fatalf("远端响应 SIGTERM 时不应等满宽限期: %v", time.Since(start))
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.signals) != 1 || srv.signals[0] != "TERM" {
		t.Fatalf("signals = %v", srv.signals)
	}
}

func TestExecCancelForceClosesAfterGrace(t *testing.T) {
	c := dialOK(t, startServer(t, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.Exec(ctx, remote.Command{Line: "hang-ignore-signal"}, remote.Streams{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d < cancelGrace || d > cancelGrace+3*time.Second {
		t.Fatalf("应在宽限期后强制关闭: %v", d)
	}
	// 连接本身仍可用。
	if _, err := c.Exec(context.Background(), remote.Command{Line: "fail"}, remote.Streams{}); err != nil {
		t.Fatalf("取消一个命令不应影响连接: %v", err)
	}
}

func TestShellPTYResizeAndExit(t *testing.T) {
	srv := startServer(t, nil)
	c := dialOK(t, srv)
	sh, err := c.Shell(context.Background(), remote.ShellOptions{Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	readUntil := func(want string) {
		t.Helper()
		var got []byte
		buf := make([]byte, 64)
		deadline := time.After(5 * time.Second)
		for !bytes.Contains(got, []byte(want)) {
			type r struct {
				n   int
				err error
			}
			ch := make(chan r, 1)
			go func() { n, err := sh.Read(buf); ch <- r{n, err} }()
			select {
			case x := <-ch:
				got = append(got, buf[:x.n]...)
				if x.err != nil && !bytes.Contains(got, []byte(want)) {
					t.Fatalf("读到 %q 时出错 %v，期望 %q", got, x.err, want)
				}
			case <-deadline:
				t.Fatalf("等待 %q 超时，已读到 %q", want, got)
			}
		}
	}
	readUntil("ready$ ")
	if _, err := sh.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	readUntil("echo:hi")
	if err := sh.Resize(120, 40); err != nil {
		t.Fatal(err)
	}
	if err := sh.Resize(0, 40); err == nil {
		t.Fatal("非法尺寸应报错")
	}
	for i := 0; i < 200; i++ { // window-change 在服务端异步处理，先等它落地再让 shell 退出
		srv.mu.Lock()
		n := len(srv.winSizes)
		srv.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, _ = sh.Write([]byte("q"))
	code, err := sh.Wait(context.Background())
	if err != nil || code != 7 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.ptyReqs != 1 {
		t.Fatalf("pty-req = %d", srv.ptyReqs)
	}
	if len(srv.winSizes) != 1 || srv.winSizes[0] != [2]uint32{120, 40} {
		t.Fatalf("window-change = %v（应为 cols=120 rows=40）", srv.winSizes)
	}
}

func TestShellWaitHonorsContext(t *testing.T) {
	c := dialOK(t, startServer(t, nil))
	sh, err := c.Shell(context.Background(), remote.ShellOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := sh.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}

func TestKeepAliveClosesDeadConnection(t *testing.T) {
	srv := startServer(t, nil)
	ep := srv.endpoint()
	ep.KeepAlive = 40 * time.Millisecond
	c, err := Dial(context.Background(), ep, pwAuth("s3cret-pw"), acceptAll, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-c.Done():
		t.Fatal("链路正常时不应关闭")
	case <-time.After(300 * time.Millisecond):
	}
	srv.dropKeepAlive.Store(true)
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("keepalive 连续失败后应关闭连接")
	}
	_, err = c.Exec(context.Background(), remote.Command{Line: "out"}, remote.Streams{})
	mustCode(t, err, CodeConnectionLost, StageSession)
}

func TestCloseEndsSessions(t *testing.T) {
	c := dialOK(t, startServer(t, nil))
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Done():
	default:
		t.Fatal("Close 后 Done 应已关闭")
	}
	_ = c.Close() // 幂等
}
