package winrm

import (
	"context"
	"errors"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/remote"
)

var (
	_ remote.Session     = (*Client)(nil)
	_ remote.Aliver      = (*Client)(nil)
	_ remote.JSONQuerier = (*Client)(nil)
)

// Exec 实现 remote.Session：cmd 命令行直接交给 WinRS，PowerShell 脚本经 -EncodedCommand。
// 取消/超时、输出端写错误、取消未确认等语义见 Run。
//
// 失败一律返回 *diag.Error（阶段/错误码可读），原始错误在 Unwrap 链里：errors.Is(err, remote.ErrCancelUnverified)、
// errors.Is(err, context.DeadlineExceeded)、errors.As(err, *WriterError) 仍然成立。
func (c *Client) Exec(ctx context.Context, cmd remote.Command, out remote.Streams) (remote.ExecResult, error) {
	if cmd.Stdin != nil {
		// WinRS 路径不转发标准输入；不静默丢弃，明确拒绝。
		return remote.ExecResult{ExitCode: -1}, diag.New(diag.StageShell, CodeStdinUnsupported, "WinRM 会话不支持向命令提供标准输入", "把输入写进命令/脚本里，或改用 SSH", false, errors.New("winrm: stdin is not supported"))
	}
	var code int
	var err error
	if cmd.PowerShell {
		code, err = c.RunPowerShell(ctx, cmd.Line, out.Stdout, out.Stderr)
	} else {
		code, err = c.Run(ctx, cmd.Line, out.Stdout, out.Stderr)
	}
	if err != nil {
		return remote.ExecResult{ExitCode: code}, c.execError(err)
	}
	return remote.ExecResult{ExitCode: code}, nil
}

// execError 把 Run 的错误翻译成结构化诊断。执行期的超时/取消不是「TCP 超时」，所以先于 Classify 判断。
func (c *Client) execError(err error) error {
	if _, ok := diag.As(err); ok {
		return err
	}
	var we *WriterError
	switch {
	case errors.Is(err, ErrClosed):
		return diag.New(diag.StageShell, CodeSessionClosed, "WinRM 会话已关闭", "重新连接后再执行", false, err)
	case errors.Is(err, ErrCancelUnverified), errors.Is(err, ErrOutputTooLarge) && !errors.As(err, &we):
		return Classify(err, c.target)
	case errors.As(err, &we):
		return diag.New(diag.StageShell, CodeWriterFailed, "输出端写入失败（"+we.Stream+"），已取消远端命令", "检查输出目标（磁盘空间/文件权限）后重试", false, err)
	case errors.Is(err, context.DeadlineExceeded):
		return diag.New(diag.StageShell, CodeExecTimeout, "命令超过了执行期限，已请求终止远端进程", "调大超时或缩小范围；到目标主机核对进程是否已退出", false, err)
	case errors.Is(err, context.Canceled):
		return Classify(err, c.target)
	}
	return Classify(err, c.target)
}

// Shell 实现 remote.Session：WinRM 不做交互终端（选型结论见 docs/spikes/winrm-psrp.md；交互终端走 OpenSSH，#28/#29）。
func (c *Client) Shell(context.Context, remote.ShellOptions) (remote.Shell, error) {
	return nil, remote.ErrShellUnsupported
}

// Alive 报告会话能否继续使用：已关闭，或主连接因取消/超时被放弃后为 false。
func (c *Client) Alive() bool {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	return !closed && !c.main.isDead()
}
