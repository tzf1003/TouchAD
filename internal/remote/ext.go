package remote

import "errors"

// Protocol 是远程协议标识（设备台账与审计里使用）。
type Protocol string

// 已知协议。
const (
	ProtocolWinRM Protocol = "winrm"
	ProtocolSSH   Protocol = "ssh"
)

// ErrShellUnsupported 表示该协议的会话不提供交互式终端（WinRM 不做交互终端；交互终端走 OpenSSH，见 #28/#29）。
var ErrShellUnsupported = errors.New("remote: interactive shell is not supported by this session")

// ErrCancelUnverified 表示命令已被要求取消但没能确认远端进程已退出（命令可能仍在远端运行）。
// Session.Exec 须让它能被 errors.Is 识别（可与 ctx 的错误并存）。
var ErrCancelUnverified = errors.New("remote: could not confirm the remote process exited after cancel")

// Aliver 是可选接口：会话报告自己是否仍可用（连接被放弃或已关闭时为 false）。服务层据此换新会话。
type Aliver interface {
	Alive() bool
}

// IsAlive 报告会话是否仍可用；没有实现 Aliver 的会话视为可用。
func IsAlive(s Session) bool {
	if a, ok := s.(Aliver); ok {
		return a.Alive()
	}
	return true
}
