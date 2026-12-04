package app

import (
	"context"
	"io"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/winrm"
	remotesvc "github.com/tzf1003/touchad/internal/service/remote"
)

// winRMExecer 是 WinRM 命令执行的底层（remote.Service 满足它）。
type winRMExecer interface {
	Exec(ctx context.Context, actor access.Actor, req remotesvc.ExecRequest, stdout, stderr io.Writer) (remotesvc.ExecResult, error)
}

// winRMExec 把 WinRM 命令执行接到 remoteops。PowerShell 的错误记录以 CLIXML 写到 stderr，这里先过滤成纯文本（winrm.StderrFilter）。
// 放在装配层：service 不直接依赖 protocol/winrm（archtest）。
type winRMExec struct{ next winRMExecer }

// Exec 转交给 next，stderr 经过滤器再写给调用方；过滤器刷新失败且没有其它错误时，返回刷新错误。
func (w winRMExec) Exec(ctx context.Context, actor access.Actor, req remotesvc.ExecRequest, stdout, stderr io.Writer) (remotesvc.ExecResult, error) {
	filter := winrm.NewStderrFilter(stderr)
	res, err := w.next.Exec(ctx, actor, req, stdout, filter)
	if ferr := filter.Flush(); err == nil {
		err = ferr
	}
	return res, err
}
