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
	return frame, nil
}

// exitElem 构造 ExitCode 元素；v 为空时是空元素。
func exitElem(v string) string { return "<rsp:ExitCode>" + v + "</rsp:ExitCode>" }

// receiveFrame 构造一条 Receive 响应：streams 放在 CommandState 之前，state 为 Done 或 Running，inner 放在 CommandState 里。
func receiveFrame(state, streams, inner string) string {
	return xmlHead + nsShell + "ReceiveResponse" + xmlMid + `<rsp:ReceiveResponse>` + streams +
		`<rsp:CommandState CommandId="C1" State="` + nsShell + `CommandState/` + state + `">` + inner +
		`</rsp:CommandState></rsp:ReceiveResponse>` + xmlTail
}

// runScripted 以脚本化的 Receive 执行命令，返回 Run 的结果；挂起即失败。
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

// 只有命令真正结束才采信退出码：stdout 与 stderr 都已输出完毕（可跨帧），且 Done 带有可解析的 ExitCode。真正的 0 照常返回（#121）。
func TestRunTakesExitCodeWhenCommandEnded(t *testing.T) {
	cases := []struct {
		name   string
		frames []string
		want   int
	}{
		{"输出结束标记与 Done 同帧，退出码 7", []string{receiveFrame("Done", bothEnd, exitElem("7"))}, 7},
		{"真正的 0：输出结束标记与 Done 同帧", []string{receiveFrame("Done", bothEnd, exitElem("0"))}, 0},
		{"ExitCode 前后有空白", []string{receiveFrame("Done", bothEnd, exitElem(" 7\n"))}, 7},
		{"输出结束标记在 Running 帧先到，Done 帧随后给出", []string{
			receiveFrame("Running", bothEnd, ""), receiveFrame("Done", "", exitElem("7")),
		}, 7},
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

// Done 没有可信的结束证据（输出流没有结束标记，或退出码缺失/不可解析）时，返回 CodeExecExitMissing 与 -1，绝不报告 0 或任何猜测值（#121）。
// 失效形态是 Done + ExitCode 0 + 没有任何 Stream 元素：命令在第一个 Receive 到达之前已经退出，服务端不再保留其输出与退出码。
func TestRunRejectsUnverifiedDone(t *testing.T) {
	cases := []struct {
		name   string
		frames []string
	}{
		{"失效形态：Done + ExitCode 0 且没有任何输出流", []string{receiveFrame("Done", "", exitElem("0"))}},
		{"Done + ExitCode 7 但没有输出结束标记", []string{receiveFrame("Done", "", exitElem("7"))}},
		{"只有 stdout 结束", []string{receiveFrame("Done", stdoutEnd, exitElem("7"))}},
		{"输出结束，但 Done 没有 ExitCode 元素", []string{receiveFrame("Done", bothEnd, "")}},
		{"输出结束，ExitCode 为空", []string{receiveFrame("Done", bothEnd, exitElem(""))}},
		{"输出结束，ExitCode 不是整数", []string{receiveFrame("Done", bothEnd, exitElem("exit"))}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, err := runScripted(t, tc.frames...)
			var de *diag.Error
			if code != -1 || !errors.As(err, &de) || de.Code != CodeExecExitMissing {
				t.Fatalf("Run = (%d, %v)，要求 (-1, %s)", code, err, CodeExecExitMissing)
			}
		})
	}
}
