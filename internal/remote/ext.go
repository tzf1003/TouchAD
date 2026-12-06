package remote

import (
	"context"
	"errors"
)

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

// ErrOutputTooLarge 表示远端输出超过上限，结果已整体丢弃（不返回部分数据）。协议层把它包进自己的错误码（winrm.output_too_large），
// 服务层据此映射为 remote.output_too_large；服务层不能直接导入协议包（archtest 禁止），所以哨兵放在这里。
var ErrOutputTooLarge = errors.New("remote: output exceeds the size limit")

// MaxJSONBytes 是结构化查询（JSONQuerier）输出的上限，超过即整体失败。
const MaxJSONBytes = 8 << 20

// Aliver 是可选接口：会话报告自己是否仍可用（连接被放弃或已关闭时为 false）。服务层据此换新会话。
type Aliver interface {
	Alive() bool
}

// JSONQuerier 是可选接口：会话能执行固定的 PowerShell 查询脚本并把输出解码为 JSON（只读查询，见 #31）。
// QueryJSONArray 把脚本输出固定为数组（0 个、1 个或多个元素都解码为切片），QueryJSON 解码单个对象。
// SSH 会话不实现它，服务层据此返回 remote.unsupported_protocol。
type JSONQuerier interface {
	QueryJSON(ctx context.Context, script string, out any) error
	QueryJSONArray(ctx context.Context, script string, depth int, out any) error
}

// IsAlive 报告会话是否仍可用；没有实现 Aliver 的会话视为可用。
func IsAlive(s Session) bool {
	if a, ok := s.(Aliver); ok {
		return a.Alive()
	}
	return true
}
