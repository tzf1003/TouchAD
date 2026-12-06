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

// 输出流结束标记：服务端在命令完成的那一帧里，对 stdout 与 stderr 各返回一个 End="true" 的 Stream（即使没有输出）。
// 真实服务端的成功帧（ExitCode 为 7）就带有这两个标记；缺少它们的 Done 不可信（#121）。
const (
	stdoutEnd = `<rsp:Stream Name="stdout" CommandId="C1" End="true"></rsp:Stream>`
	stderrEnd = `<rsp:Stream Name="stderr" CommandId="C1" End="true"></rsp:Stream>`
	bothEnd   = stdoutEnd + stderrEnd
)

type fakeTransport struct {
	chunk    []byte // 每次 Receive 返回的 stdout（命令永远在 Running，直到收到 Signal）
	mu       sync.Mutex
	signals  int
	finished bool

	holdReceive  chan struct{} // 非空：Receive 阻塞到它被关闭（模拟长轮询）
	onSignal     func()        // 收到 Signal 时回调（在锁外）
	ignoreSignal bool          // Signal 不能让命令结束
	deleteErr    error         // 非空：Delete 失败
	deletes      int           // 收到的 Delete 次数
	requests     int           // 收到的请求总数
	errChunk     []byte        // 非空：stderr 流，与 stdout 在同一次 Receive 里返回
	single       bool          // 输出只返回一次，并在同一次 Receive 里以 Done 结束（一次性输出的查询脚本）
	exitOK       bool          // 命令以 0 退出；默认 1，保持既有测试
}

func (f *fakeTransport) Transport(*mwinrm.Endpoint) error { return nil }

func (f *fakeTransport) Post(_ *mwinrm.Client, msg *soap.SoapMessage) (string, error) {
	return f.respond(msg.String())
}

// respond 按请求报文模拟 WinRS 服务端；HTTPS 的假服务器（https_secret_test.go）复用它。
func (f *fakeTransport) respond(s string) (string, error) {
	f.mu.Lock()
	f.requests++
	f.mu.Unlock()
	if strings.Contains(s, nsShell+"Receive") && f.holdReceive != nil {
		<-f.holdReceive
		f.mu.Lock()
		f.finished = true
		f.mu.Unlock()
	}
	f.mu.Lock()
	if strings.Contains(s, nsShell+"Signal") && f.onSignal != nil {
		cb := f.onSignal
		defer cb()
	}
	defer f.mu.Unlock()
	switch {
	case strings.Contains(s, nsShell+"Signal"):
		f.signals++
		if !f.ignoreSignal {
			f.finished = true
		}
		return "", nil
	case strings.Contains(s, nsShell+"Receive"):
		time.Sleep(time.Millisecond) // 不要空转吃满 CPU
		out := ""
		if len(f.chunk) > 0 {
			out = `<rsp:Stream Name="stdout" CommandId="C1">` + base64.StdEncoding.EncodeToString(f.chunk) + `</rsp:Stream>`
		}
		if len(f.errChunk) > 0 {
			out += `<rsp:Stream Name="stderr" CommandId="C1">` + base64.StdEncoding.EncodeToString(f.errChunk) + `</rsp:Stream>`
		}
		if f.single {
			f.chunk, f.errChunk, f.finished = nil, nil, true
		}
		state, extra := "Running", ""
		if f.finished {
			code := "1"
			if f.exitOK {
				code = "0"
			}
			out += bothEnd
			state, extra = "Done", "<rsp:ExitCode>"+code+"</rsp:ExitCode>"
		}
		return xmlHead + nsShell + "ReceiveResponse" + xmlMid + `<rsp:ReceiveResponse>` + out +
			`<rsp:CommandState CommandId="C1" State="` + nsShell + `CommandState/` + state + `">` + extra + `</rsp:CommandState></rsp:ReceiveResponse>` + xmlTail, nil
	case strings.Contains(s, "transfer/Delete"):
		f.deletes++
		return "", f.deleteErr
	case strings.Contains(s, "transfer/Create"):
		return xmlHead + "http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse" + xmlMid + `<rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell>` + xmlTail, nil
	case strings.Contains(s, nsShell+"Command"):
		return xmlHead + nsShell + "CommandResponse" + xmlMid + `<rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse>` + xmlTail, nil
	}
	return "", errors.New("fake: unexpected request")
}

func newFakeConn(f *fakeTransport) *conn {
	return &conn{tr: f, uri: "http://fake:5985/wsman"}
}

func newFakeClient(t *testing.T, f *fakeTransport) *Client {
	t.Helper()
	return &Client{
		target:   Target{OperationTimeout: 2 * time.Second},
		main:     newFakeConn(f),
		dialSide: func() (*conn, error) { return newFakeConn(f), nil },
	}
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
