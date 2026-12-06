package winrm

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	mwinrm "github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"

	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// timeoutFrame 让对应的 Receive 返回 OperationTimeout：长轮询里没有新输出，不是失败。
const timeoutFrame = "<timeout>"

// scriptedReceive 让 Receive 依次返回脚本里的帧（最后一条重复）；Create/Command/Delete 仍由 fakeTransport 应答。
type scriptedReceive struct {
	*fakeTransport
	frames []string
	next   int
}

func (s *scriptedReceive) Post(_ *mwinrm.Client, msg *soap.SoapMessage) (string, error) {
	body := msg.String()
	if !strings.Contains(body, nsShell+"Receive") {
		return s.respond(body)
	}
	frame := s.frames[s.next]
	if s.next < len(s.frames)-1 {
		s.next++
	}
	if frame == timeoutFrame {
		return "", errors.New("OperationTimeout")
	}
	return frame, nil
}

// exitElem 构造 ExitCode 元素；v 为空时是空元素。
func exitElem(v string) string { return "<rsp:ExitCode>" + v + "</rsp:ExitCode>" }

// doneFrame 构造一条 Receive 响应：CommandState 为 Done，inner 原样放在其中。
func doneFrame(inner string) string {
	return xmlHead + nsShell + "ReceiveResponse" + xmlMid + `<rsp:ReceiveResponse>` +
		`<rsp:CommandState CommandId="C1" State="` + nsShell + `CommandState/Done">` + inner +
		`</rsp:CommandState></rsp:ReceiveResponse>` + xmlTail
}

// runScripted 以脚本化的 Receive 执行 cmd /c exit 7，返回 Run 的结果；挂起即失败。
func runScripted(t *testing.T, frames ...string) (int, error) {
	t.Helper()
	s := &scriptedReceive{fakeTransport: &fakeTransport{}, frames: frames}
	c := &Client{
		target:   Target{OperationTimeout: 2 * time.Second},
		main:     &conn{tr: s, uri: "http://fake:5985/wsman"},
		dialSide: func() (*conn, error) { return &conn{tr: s, uri: "http://fake:5985/wsman"}, nil },
	}
	var code int
	var err error
	within(t, 10*time.Second, "Run", func() error {
		var so, se bytes.Buffer
		code, err = c.Run(context.Background(), "cmd /c exit 7", &so, &se)
		return nil
	})
	return code, err
}

// 退出码只能取自 Done 状态里的 ExitCode。Done 没有可用退出码时，要么在后续帧里取到，要么报错，绝不当作 0 报告成功（#121）。
func TestRunTakesExitCodeFromDoneFrame(t *testing.T) {
	cases := []struct {
		name   string
		frames []string
		want   int
	}{
		{"ExitCode 与 Done 同帧", []string{doneFrame(exitElem("7"))}, 7},
		{"Done 帧缺少 ExitCode，随后的帧给出", []string{doneFrame(""), doneFrame(exitElem("7"))}, 7},
		{"ExitCode 前后有空白", []string{doneFrame(exitElem(" 7\n"))}, 7},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, err := runScripted(t, tc.frames...)
			if err != nil || code != tc.want {
				t.Fatalf("Run = (%d, %v)，要求 (%d, nil)", code, err, tc.want)
			}
		})
	}
}

// Done 之后始终没有可用的退出码：返回 CodeExecExitMissing 与 -1，绝不报告 0。
func TestRunExitCodeMissingIsAnError(t *testing.T) {
	for _, inner := range []string{"", exitElem(""), exitElem("exit")} {
		code, err := runScripted(t, doneFrame(inner))
		var de *diag.Error
		if code != -1 || !errors.As(err, &de) || de.Code != CodeExecExitMissing {
			t.Fatalf("ExitCode 内容 %q：Run = (%d, %v)，要求 (-1, %s)", inner, code, err, CodeExecExitMissing)
		}
	}
}

// Done 之后的 Receive 一直超时：超时也计入有限的次数，报错而不是空等。
func TestRunExitCodeMissingThenTimeoutsIsBounded(t *testing.T) {
	code, err := runScripted(t, doneFrame(""), timeoutFrame)
	var de *diag.Error
	if code != -1 || !errors.As(err, &de) || de.Code != CodeExecExitMissing {
		t.Fatalf("Run = (%d, %v)，要求 (-1, %s)", code, err, CodeExecExitMissing)
	}
}
