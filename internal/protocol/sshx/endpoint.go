// Package sshx 是 SSH 连接器的协议层（golang.org/x/crypto/ssh）：分阶段拨号与诊断、口令/私钥认证、
// 主机密钥校验回调（TOFU 的存储与确认在 service 层）、PTY、窗口调整、keepalive，并实现 remote.Session。
//
// 协议层不依赖业务、权限与存储（ARCHITECTURE.md §3）：主机密钥是否可信由调用方给的 HostKeyVerifier 决定，
// 且保证在它返回 nil 之前不会发送任何凭据。交互终端的产品形态走系统 OpenSSH（#23 spike 结论）；
// 本包的 Shell 用于应用内会话与自动化，两者共用同一份已固定的主机密钥。
package sshx

import (
	"time"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/secret"
)

const clientVersion = "SSH-2.0-TouchAD"

// Endpoint 是要连接的 SSH 服务器。
//
// 拨号地址只能来自 access.Guard 放行的结果（Addr 必填，零值会在 TCP 前被拒绝）；本包不做名字解析，
// 因此没有 Resolver 字段。
type Endpoint struct {
	Host string        // 主机名或 IP，进入已知主机记录与 TLS/SPN 校验，不用于拨号
	Addr dialaddr.Addr // 已授权的拨号地址（access.Guard.AuthorizeDial 给出）
	Port int           // 默认 22

	Timeout   time.Duration // TCP 与握手的超时，默认 15s
	KeepAlive time.Duration // keepalive 间隔，默认 30s；负数关闭
	// HostKeyAlgorithms 限制协商的主机密钥算法；已固定过主机密钥时传 AlgorithmsFor(已固定类型)。
	HostKeyAlgorithms []string
}

func (e Endpoint) port() int {
	if e.Port <= 0 {
		return 22
	}
	return e.Port
}

func (e Endpoint) timeout() time.Duration {
	if e.Timeout <= 0 {
		return 15 * time.Second
	}
	return e.Timeout
}

func (e Endpoint) keepAlive() time.Duration {
	switch {
	case e.KeepAlive < 0:
		return 0
	case e.KeepAlive == 0:
		return 30 * time.Second
	}
	return e.KeepAlive
}

// AuthKind 是认证方式。
type AuthKind string

const (
	AuthPassword   AuthKind = "password"
	AuthPrivateKey AuthKind = "private_key"
)

// Auth 是认证材料。Secret：口令认证时是口令本身；私钥认证时是 EncodePrivateKey 打包后的信封。
// 明文只经 Reveal 在认证时使用，不进日志、审计与错误信息。
type Auth struct {
	Kind     AuthKind
	Username string
	Secret   secret.Bytes
}
