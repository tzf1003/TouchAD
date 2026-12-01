// Package remote 定义远程管理连接器（SSH、WinRM）共用的最小会话契约（ARCHITECTURE.md §6.3）。
//
// 契约刻意保持最小：Exec 做一次性命令（流式输出 + 退出码），Shell 开交互式终端（PTY、窗口调整、关闭）。
// 本包不依赖业务、权限与存储；Guard 与审计由 service 层包装，协议实现（protocol/sshx、protocol/winrm）只管协议。
package remote

import (
	"context"
	"io"
)

// Command 是一次性命令。Line 由目标 shell 解释；Stdin 为空表示不提供标准输入。
type Command struct {
	Line  string
	Stdin io.Reader
	// PowerShell 为 true 时 Line 是 PowerShell 脚本文本，由实现编码后传输（WinRM 用 -EncodedCommand）。
	// SSH 实现忽略它（远端 shell 由服务器决定）；WinRM 需要它区分 cmd 命令行与 PowerShell。
	PowerShell bool
}

// Streams 接收命令的流式输出；任一字段为 nil 表示丢弃该路输出。
type Streams struct {
	Stdout io.Writer
	Stderr io.Writer
}

// ExecResult 是命令的结局。ExitCode 在被信号终止或无法取得时为 -1，此时 Signal 可能给出信号名。
type ExecResult struct {
	ExitCode int
	Signal   string
}

// ShellOptions 是交互式终端的参数。
type ShellOptions struct {
	Term string // 终端类型，空值取 xterm-256color
	Cols int    // 初始列数，<=0 取 80
	Rows int    // 初始行数，<=0 取 24
}

// Shell 是一个交互式终端：Read 读取远端输出（PTY 下 stdout 与 stderr 合并），Write 发送键盘输入。
type Shell interface {
	io.ReadWriteCloser
	// Resize 通知远端窗口大小变化。
	Resize(cols, rows int) error
	// Wait 阻塞到远端 shell 结束或 ctx 取消，返回退出码；ctx 取消时不关闭 shell。
	Wait(ctx context.Context) (exitCode int, err error)
}

// Session 是到一台远程主机的已认证会话。实现必须并发安全：同一 Session 上可以同时有多个 Exec 与 Shell。
//
// Exec 与 Close 是必备能力；Shell 是可选能力：不支持交互终端的协议（例如只做 WinRM 命令执行的实现）
// 对 Shell 返回说明原因的错误即可（WinRM 返回 ErrShellUnsupported，见 ext.go；不要 panic，也不要返回 nil Shell）；调用方应把它当作能力缺失而非连接故障，降级到 Exec。
type Session interface {
	// Exec 执行一次性命令。ctx 取消时实现须尽力终止远端进程并返回 ctx 的错误；
	// 命令以非零状态退出不算错误，错误只表示执行本身没有完成。
	Exec(ctx context.Context, cmd Command, out Streams) (ExecResult, error)
	// Shell 打开交互式终端；不支持时返回错误。
	Shell(ctx context.Context, opts ShellOptions) (Shell, error)
	// Close 关闭会话及其上的全部 Exec 与 Shell。
	Close() error
}

// Device 是一台待连接的设备，用于设备授权检查。
type Device struct {
	AssetID string // 资产台账里的 ID，可空（#24 之前或临时目标）
	Host    string
	Port    int
}

// DeviceAuthorizer 判定某项目下的设备是否已被授权为可远程管理的目标（#26 设备白名单）。
// 实现必须 fail-closed：拿不到结论时返回 (false, err)，调用方一律拒绝。
type DeviceAuthorizer interface {
	Authorized(ctx context.Context, projectID string, d Device) (bool, error)
}

// DenyAll 是 #26 落地之前的默认实现：一律拒绝，保证没有授权机制时不会放行任何远程连接。
type DenyAll struct{}

// Authorized 总是返回 false。
func (DenyAll) Authorized(context.Context, string, Device) (bool, error) { return false, nil }
