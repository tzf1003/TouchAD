package app

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
	remotesvc "github.com/tzf1003/touchad/internal/service/remote"
)

// fakeWinExecer 把预设的 stderr 原样写出（模拟 WinRM 会话把 CLIXML 错误记录放在 stderr 上），并记下收到的请求。
type fakeWinExecer struct {
	stderr string
	got    remotesvc.ExecRequest
}

func (f *fakeWinExecer) Exec(_ context.Context, _ access.Actor, req remotesvc.ExecRequest, _, stderr io.Writer) (remotesvc.ExecResult, error) {
	f.got = req
	_, _ = io.WriteString(stderr, f.stderr)
	return remotesvc.ExecResult{ExitCode: 3}, nil
}

// QueryArray 与 Mutate 不参与这里的 CLIXML 过滤测试，只需满足接口。
func (f *fakeWinExecer) QueryArray(context.Context, access.Actor, remotesvc.ExecRequest, int, any) error {
	return nil
}

func (f *fakeWinExecer) Mutate(context.Context, access.Actor, remotesvc.WriteSpec) error {
	return nil
}

// PowerShell 错误记录在 stderr 上是 CLIXML：调用方只看到纯文本；退出码与 PowerShell 模式请求原样保留。
func TestWinRMExecFiltersStderrCLIXMLToPlainText(t *testing.T) {
	f := &fakeWinExecer{stderr: "#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">" +
		"<S S=\"Error\">Get-Thing : not found_x000D__x000A_</S></Objs>"}
	var stderr bytes.Buffer

	res, err := winRMExec{next: f}.Exec(context.Background(), "tester",
		remotesvc.ExecRequest{Spec: remote.Command{Line: "Get-Thing", PowerShell: true}}, io.Discard, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if got := stderr.String(); got != "Get-Thing : not found\n" {
		t.Fatalf("stderr = %q, want the plain error text without CLIXML", got)
	}
	if res.ExitCode != 3 {
		t.Fatalf("exit code = %d, want 3", res.ExitCode)
	}
	if !f.got.Spec.PowerShell {
		t.Fatalf("the WinRM request did not run in PowerShell mode")
	}
}
