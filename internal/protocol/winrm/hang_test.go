package winrm

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	mwinrm "github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"
)

func TestLimitedBuffer(t *testing.T) {
	overs := 0
	l := &limitedBuffer{max: 8, onOver: func() { overs++ }}
	if n, err := l.Write([]byte("12345")); err != nil || n != 5 {
		t.Fatal(n, err)
	}
	// 超限：必须报告写成功（否则底层 io.Pipe 的读端会停读、轮询协程永久阻塞），数据丢弃，onOver 只调一次。
	for i := 0; i < 3; i++ {
		if n, err := l.Write([]byte("6789")); err != nil || n != 4 {
			t.Fatalf("超限写入应报告成功: %d %v", n, err)
		}
	}
	if !l.over || overs != 1 {
		t.Fatalf("over=%v onOver 次数=%d", l.over, overs)
	}
	if l.buf.String() != "12345" {
		t.Fatalf("超限的块不应被写入: %q", l.buf.String())
	}
}

func TestNTLMSettingsRequire128Bit(t *testing.T) {
	if got := ntlmSettings().NTLMKeyExchangeOptions.MinimumKeyBits; got != 128 {
		t.Fatalf("NTLM 最低密钥强度 = %d，要求 128（零值会接受 40/56 位）", got)
	}
}

// ---- 假 Transporter：不连网，驱动 masterzen 的 shell/command/receive 状态机 ----

const (
	xmlHead = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer"><s:Header><a:Action>`
	xmlMid  = `</a:Action></s:Header><s:Body>`
	xmlTail = `</s:Body></s:Envelope>`
	nsShell = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/"
)

type fakeTransport struct {
	chunk    []byte // 每次 Receive 返回的 stdout（命令永远在 Running，直到收到 Signal）
	mu       sync.Mutex
	signals  int
	finished bool
}

func (f *fakeTransport) Transport(*mwinrm.Endpoint) error { return nil }

func (f *fakeTransport) Post(_ *mwinrm.Client, msg *soap.SoapMessage) (string, error) {
	s := msg.String()
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.Contains(s, nsShell+"Signal"):
		f.signals++
		f.finished = true
		return "", nil
	case strings.Contains(s, nsShell+"Receive"):
		time.Sleep(time.Millisecond) // 不要空转吃满 CPU
		state, extra := "Running", ""
		if f.finished {
			state, extra = "Done", "<rsp:ExitCode>1</rsp:ExitCode>"
		}
		out := ""
		if len(f.chunk) > 0 {
			out = `<rsp:Stream Name="stdout" CommandId="C1">` + base64.StdEncoding.EncodeToString(f.chunk) + `</rsp:Stream>`
		}
		return xmlHead + nsShell + "ReceiveResponse" + xmlMid + `<rsp:ReceiveResponse>` + out +
			`<rsp:CommandState CommandId="C1" State="` + nsShell + `CommandState/` + state + `">` + extra + `</rsp:CommandState></rsp:ReceiveResponse>` + xmlTail, nil
	case strings.Contains(s, "transfer/Delete"):
		return "", nil
	case strings.Contains(s, "transfer/Create"):
		return xmlHead + "http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse" + xmlMid + `<rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell>` + xmlTail, nil
	case strings.Contains(s, nsShell+"Command"):
		return xmlHead + nsShell + "CommandResponse" + xmlMid + `<rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse>` + xmlTail, nil
	}
	return "", errors.New("fake: unexpected request")
}

func newFakeClient(t *testing.T, f *fakeTransport) *Client {
	t.Helper()
	params := mwinrm.NewParameters("PT5S", "en-US", 153600)
	params.TransportDecorator = func() mwinrm.Transporter { return f }
	inner, err := mwinrm.NewClientWithParameters(mwinrm.NewEndpoint("fake", 5985, false, false, nil, nil, nil, 0), "u", "p", params)
	if err != nil {
		t.Fatal(err)
	}
	return &Client{inner: inner}
}

// 必须在 d 内返回，否则判为挂起（B3：超限时不能卡死在 io.Pipe 写上）。
func within(t *testing.T, d time.Duration, what string, fn func() error) error {
	t.Helper()
	ch := make(chan error, 1)
	go func() { ch <- fn() }()
	select {
	case err := <-ch:
		return err
	case <-time.After(d):
		t.Fatalf("%s 在 %s 内没有返回（挂起）", what, d)
		return nil
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestQueryJSONOutputOverLimitReturnsAndTerminatesCommand(t *testing.T) {
	f := &fakeTransport{chunk: []byte(strings.Repeat("x", 100))}
	c := newFakeClient(t, f)
	var out any
	// ctx 给得很宽：证明是「超限取消」让它返回，而不是 ctx 到期。
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	err := within(t, 10*time.Second, "QueryJSON(超限)", func() error { return c.queryJSON(ctx, "x", &out, 250) })
	if !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("应返回 ErrOutputTooLarge，实际 %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("超限后应立即返回，用了 %s", time.Since(start))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.signals == 0 {
		t.Fatal("超限后应向远端发 Signal 终止命令")
	}
}

func TestRunReturnsOnContextDeadlineWhileOutputKeepsFlowing(t *testing.T) {
	f := &fakeTransport{chunk: []byte("tick")}
	c := newFakeClient(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var mu sync.Mutex
	n := 0
	err := within(t, 5*time.Second, "Run(ctx 超时)", func() error {
		_, err := c.Run(ctx, "x", writerFunc(func(p []byte) (int, error) { mu.Lock(); n += len(p); mu.Unlock(); return len(p), nil }), nil)
		return err
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("应返回 context.DeadlineExceeded，实际 %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if n == 0 {
		t.Fatal("应该收到过部分输出")
	}
}

func TestQueryJSONContextCancelReturns(t *testing.T) {
	f := &fakeTransport{chunk: []byte("{")}
	c := newFakeClient(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	var out any
	err := within(t, 5*time.Second, "QueryJSON(取消)", func() error { return c.QueryJSON(ctx, "x", &out) })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("应返回 context.Canceled，实际 %v", err)
	}
}

// 调用方的 Writer 出错也不能卡住 Run（见 Run 的注释）：继续排空，不挂起。
func TestRunWriterErrorDoesNotHang(t *testing.T) {
	f := &fakeTransport{chunk: []byte(strings.Repeat("y", 64))}
	c := newFakeClient(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	err := within(t, 5*time.Second, "Run(Writer 出错)", func() error {
		_, err := c.Run(ctx, "x", writerFunc(func(p []byte) (int, error) { return 0, errors.New("disk full") }), nil)
		return err
	})
	if err == nil {
		t.Fatal("应返回错误（ctx 超时）")
	}
}
