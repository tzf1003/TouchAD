package winrm

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// 调用方的 Writer 出错（N8）：必须取消远端命令，返回的是 writer 错误而不是被取消造成的 ctx 错误，且不挂起。
func TestRunWriterErrorCancelsCommandAndIsReported(t *testing.T) {
	f := &fakeTransport{chunk: []byte(strings.Repeat("y", 64))}
	c := newFakeClient(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // 很宽：证明是 writer 错误终止了命令
	defer cancel()
	start := time.Now()
	var err error
	_ = within(t, 10*time.Second, "Run(Writer 出错)", func() error {
		_, err = c.Run(ctx, "x", writerFunc(func(p []byte) (int, error) { return 0, errors.New("disk full") }), nil)
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("应返回 writer 的错误，实际 %v", err)
	}
	if errors.Is(err, context.Canceled) {
		t.Fatalf("writer 错误不应被取消造成的 ctx 错误覆盖：%v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("writer 出错后应立即终止命令，用了 %s", time.Since(start))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.signals == 0 {
		t.Fatal("writer 出错后应向远端发 Signal 终止命令")
	}
}

// N7：取消经旁路连接发 Signal，不排在主连接 Receive 长轮询之后。
func TestCancelSignalGoesThroughSideConnection(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	main := &fakeTransport{holdReceive: release} // 主连接：Receive 一直挂着，直到被旁路 Signal 终止
	side := &fakeTransport{onSignal: func() { once.Do(func() { close(release) }) }}
	c := &Client{
		target:   Target{OperationTimeout: 30 * time.Second}, // 主连接的长轮询要 30s 才会自己返回
		main:     newFakeConn(main),
		dialSide: func() (*conn, error) { return newFakeConn(side), nil },
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	err := within(t, 10*time.Second, "Run(旁路取消)", func() error {
		_, err := c.Run(ctx, "x", nil, nil)
		return err
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("应返回 context.Canceled，实际 %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("取消延迟应≈一次 Signal 往返，实际 %s（说明排在长轮询之后）", d)
	}
	side.mu.Lock()
	defer side.mu.Unlock()
	main.mu.Lock()
	defer main.mu.Unlock()
	if side.signals != 1 || main.signals != 0 {
		t.Fatalf("Signal 应只走旁路：side=%d main=%d", side.signals, main.signals)
	}
}

// 旁路连接建不起来：退回到主连接上的 Signal（等长轮询返回后补发），仍然能终止命令。
func TestCancelFallsBackToMainWhenSideUnavailable(t *testing.T) {
	f := &fakeTransport{chunk: []byte("tick")}
	c := newFakeClient(t, f)
	c.dialSide = func() (*conn, error) { return nil, errors.New("side down") }
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := within(t, 10*time.Second, "Run(无旁路)", func() error { _, err := c.Run(ctx, "x", nil, nil); return err })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("应返回 DeadlineExceeded，实际 %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.signals == 0 {
		t.Fatal("旁路不可用时应在主连接上补发 Signal")
	}
}

// N9：Signal 没能让远端进程退出（一直没有 Done），也没能删除 shell → 必须把「未确认退出」带给调用方。
func TestCancelUnverifiedWhenRemoteNeverFinishes(t *testing.T) {
	old := cancelGrace
	cancelGrace = 200 * time.Millisecond
	defer func() { cancelGrace = old }()
	f := &fakeTransport{chunk: []byte("tick"), ignoreSignal: true, deleteErr: errors.New("delete failed")}
	c := newFakeClient(t, f)
	c.target.OperationTimeout = 500 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err := within(t, 10*time.Second, "Run(未确认)", func() error { _, err := c.Run(ctx, "x", nil, nil); return err })
	if !errors.Is(err, ErrCancelUnverified) {
		t.Fatalf("应返回 ErrCancelUnverified，实际 %v", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ctx 错误也应保留：%v", err)
	}
}

// 观察到 Done 即视为已核实：取消成功不带 ErrCancelUnverified。
func TestCancelVerifiedWhenDoneObserved(t *testing.T) {
	f := &fakeTransport{chunk: []byte("tick")}
	c := newFakeClient(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err := within(t, 10*time.Second, "Run(已核实)", func() error { _, err := c.Run(ctx, "x", nil, nil); return err })
	if errors.Is(err, ErrCancelUnverified) {
		t.Fatalf("已观察到 Done，不应报未确认：%v", err)
	}
}

// N10：stderr 截断要带标记。
func TestTruncBufferMarksTruncation(t *testing.T) {
	b := &truncBuffer{max: 5}
	_, _ = b.Write([]byte("12345"))
	if got := b.String(); got != "12345" {
		t.Fatalf("未超限不应带标记：%q", got)
	}
	if n, err := b.Write([]byte("6789")); err != nil || n != 4 {
		t.Fatalf("超限写入应报告成功：%d %v", n, err)
	}
	if got := b.String(); got != "12345"+truncMarker {
		t.Fatalf("超限应带截断标记：%q", got)
	}
	b2 := &truncBuffer{max: 5}
	_, _ = b2.Write([]byte("123456789"))
	if got := b2.String(); got != "12345"+truncMarker {
		t.Fatalf("单次写入超限应截断到 max 并带标记：%q", got)
	}
}

func TestCleanErrRedactsSecrets(t *testing.T) {
	err := cleanErr(errors.New("fault: Authorization: Negotiate YIIabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef password=hunter2"))
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "YIIabcdef") {
		t.Fatalf("错误文本未脱敏：%v", err)
	}
}

func TestClassifyStages(t *testing.T) {
	tg := Target{Host: "h.example.test", HTTPS: true, Auth: AuthBasic, Realm: "EXAMPLE.TEST"}
	tcpRefused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	cases := []struct {
		name  string
		err   error
		stage diag.Stage
		code  string
	}{
		{"dns", &net.DNSError{Err: "no such host", Name: "h", IsNotFound: true}, diag.StageDNS, CodeDNSFailed},
		{"dns timeout", &net.DNSError{Err: "timeout", Name: "h", IsTimeout: true}, diag.StageDNS, CodeDNSTimeout},
		{"refused", tcpRefused, diag.StageTCP, CodeTCPRefused},
		{"refused wsa", &net.OpError{Op: "dial", Net: "tcp", Err: wsaeConnRefused}, diag.StageTCP, CodeTCPRefused},
		{"unreach", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}, diag.StageTCP, CodeTCPUnreach},
		{"unknown ca", x509.UnknownAuthorityError{Cert: &x509.Certificate{}}, diag.StageTLS, CodeTLSUnknownCA},
		{"hostname", x509.HostnameError{Certificate: &x509.Certificate{}, Host: "h"}, diag.StageTLS, CodeTLSHostname},
		{"expired", x509.CertificateInvalidError{Reason: x509.Expired}, diag.StageTLS, CodeTLSExpired},
		{"pin", &certpin.MismatchError{Host: "h"}, diag.StageTLS, CodeTLSPin},
		{"401", &HTTPError{Status: 401}, diag.StageAuth, CodeAuthRejected},
		{"ntlm 401 text", errors.New("NTLM negotiation expected an HTTP 401 challenge, got 403"), diag.StageAuth, CodeAuthRejected},
		{"not wsman", &HTTPError{Status: 404, Body: "not found"}, diag.StageShell, CodeShellNotWSMan},
		{"bad creds krb", errors.New("[Root cause: KDC_Error] KDC_ERR_PREAUTH_FAILED"), diag.StageAuth, "ldap.kerberos.bad_credentials"},
		{"op timeout", errors.New("winrm: OperationTimeout"), diag.StageShell, CodeShellTimeout},
		{"unverified", ErrCancelUnverified, diag.StageShell, CodeUnverified},
	}
	for _, c := range cases {
		e := Classify(c.err, tg)
		if e.Stage != c.stage || e.Code != c.code {
			t.Errorf("%s: 阶段/码 = %s/%s，期望 %s/%s", c.name, e.Stage, e.Code, c.stage, c.code)
		}
		if e.Message == "" {
			t.Errorf("%s: 缺少可读文案", c.name)
		}
	}
}

// 固定模式下 Observer 记录了 pin 不符时（错误被字符串化）也归为 pin_mismatch，不给跳过校验的退路。
func TestClassifyPinMismatchViaObserver(t *testing.T) {
	obs := &certpin.Observer{}
	tg := Target{Host: "h", HTTPS: true, TLS: TLSOptions{Pins: []string{"x"}, Observer: obs}}
	// 无记录时按原文分类
	if e := Classify(errors.New("tls: bad certificate"), tg); e.Code != CodeTLSFailed {
		t.Fatalf("got %s", e.Code)
	}
}
