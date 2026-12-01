package sshx

import (
	"strings"

	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// SSH 连接的阶段（ARCHITECTURE.md §6.5：远程协议在 dns/tcp 之后追加握手、主机密钥与认证）。
// dns、tcp 沿用 diag 的阶段名与 netprobe 的错误码。
const (
	StageHandshake diag.Stage = "handshake"
	StageHostKey   diag.Stage = "hostkey"
	StageAuth      diag.Stage = "auth"
	StageSession   diag.Stage = "session"
)

// 错误码。前端按 err.<code> 本地化（zh-CN 与 en 各一份）。
const (
	CodeHandshakeFailed  = "ssh.handshake.failed"
	CodeHostKeyChanged   = "ssh.hostkey.changed"
	CodeHostKeyRejected  = "ssh.hostkey.rejected"
	CodeHostKeyUnsupport = "ssh.hostkey.unsupported"
	CodeAuthFailed       = "ssh.auth.failed"
	CodeKeyInvalid       = "ssh.key.invalid"
	CodeKeyPassphrase    = "ssh.key.passphrase_required"
	CodeConfig           = "ssh.config.invalid"
	CodeSessionFailed    = "ssh.session.failed"
	CodeExecExitMissing  = "ssh.exec.exit_missing"
	CodeConnectionLost   = "ssh.connection.lost"
	CodeHostKeyFailed    = "ssh.hostkey.failed"
	CodeCancelled        = "net.cancelled"
)

func errHandshake(cause error) *diag.Error {
	return diag.New(StageHandshake, CodeHandshakeFailed, "SSH 握手失败",
		"确认目标端口运行的是 SSH 服务，且双方支持相同的加密算法；服务器日志里通常有更具体的原因", true, cause)
}

func errAuth(cause error) *diag.Error {
	return diag.New(StageAuth, CodeAuthFailed, "SSH 认证失败：用户名、口令或私钥不被服务器接受",
		"核对用户名与凭据；服务器可能只允许公钥登录，或已锁定该账户", false, cause)
}

func errHostKeyChanged(host string, oldFP, newFP string) *diag.Error {
	return diag.New(StageHostKey, CodeHostKeyChanged,
		"主机密钥已变更（已固定 "+oldFP+"，现在收到 "+newFP+"）；连接已中止，没有发送任何凭据",
		"这可能是中间人攻击，也可能是服务器重装或更换了密钥。请通过带外方式向服务器管理员核对新指纹，确认无误后在「已知主机」里显式替换", false, nil)
}

// errHostKeyTypeGone：已固定的主机密钥类型不再被服务器提供（只能是换了密钥、重装，或中间人）。
func errHostKeyTypeGone(offered []string) *diag.Error {
	return diag.New(StageHostKey, CodeHostKeyChanged,
		"服务器不再提供已固定类型的主机密钥（现提供："+strings.Join(offered, "、")+"）；连接已中止，没有发送任何凭据",
		"这可能是中间人攻击，也可能是服务器重装或更换了密钥。请通过带外方式向服务器管理员核对，确认无误后在「已知主机」里显式替换", false, nil)
}

func errHostKeyUnsupported(keyType string) *diag.Error {
	return diag.New(StageHostKey, CodeHostKeyUnsupport, "不支持的主机密钥类型 "+keyType,
		"目前只支持 ssh-ed25519、ecdsa-sha2-*、ssh-rsa 主机密钥，不支持 SSH 证书", false, nil)
}

func errConfig(msg string) *diag.Error {
	return diag.New(StageHandshake, CodeConfig, msg, "", false, nil)
}

// ErrHostKeyRejected 是主机密钥未被接受（操作者拒绝信任）时的错误，由 service 层的校验回调返回。
func ErrHostKeyRejected(fp string) *diag.Error {
	return diag.New(StageHostKey, CodeHostKeyRejected, "未信任该主机密钥（"+fp+"），连接已中止，没有发送任何凭据",
		"首次连接需要核对并确认服务器的主机密钥指纹", false, nil)
}

// ErrHostKeyChanged 构造「主机密钥已变更」错误，供 service 层的校验回调使用。
func ErrHostKeyChanged(host, oldFP, newFP string) *diag.Error {
	return errHostKeyChanged(host, oldFP, newFP)
}
