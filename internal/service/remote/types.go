// Package remote 是远程管理会话服务（#27）：按「设备 + 凭据」管理到被管设备的远程会话（WinRM 等），
// 提供连接状态机、空闲回收与状态事件，并保证每次连接与命令执行都先过设备授权清单与 Guard、写两段式审计。
//
// 本包只依赖统一接口 internal/remote 与诊断类型，不导入任何具体协议包（internal/archtest 有规则）；
// 具体协议由装配层注入的 Dialer 提供。设备授权清单（#26）尚未实现时，默认授权器一律拒绝（fail closed）。
package remote

import (
	"context"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/session"
)

// 错误码（服务层自己产生的；协议层的错误码见各协议包，如 winrm.*）。
const (
	CodeDeviceNotFound     = "remote.device_not_found"
	CodeDeviceUnauthorized = "remote.device_unauthorized"
	CodeUnsupported        = "remote.unsupported_protocol"
	CodeInvalidRequest     = "remote.invalid_request"
	CodeAuthorizerFailed   = "remote.authorizer_failed"
)

// Device 是被管设备的连接信息。它由设备台账（#24）提供；本服务不关心设备如何入库。
type Device struct {
	ID        string
	ProjectID string // 空取默认项目
	Name      string
	Protocol  remote.Protocol
	Host      string // 主机名（Kerberos 须为 FQDN，HTTPS 证书按它校验）
	Addr      string // 可选：手工指定的 IP，覆盖 DNS 解析
	Port      int    // 0 取协议默认端口
	HTTPS     bool
	Auth      string // 协议自己的认证方式名（winrm：ntlm/kerberos/basic）
	Realm     string // Kerberos 域（空则取凭据的 Realm）
	KDCs      []string
	CAPEM     string // 可选：额外信任的 CA（PEM）
	// SkipVerify 跳过 HTTPS 证书校验。有 pin 时不生效（只认 pin，§6.1）；无 pin 时要求高风险原生确认。
	SkipVerify bool
}

// Devices 提供设备信息。
type Devices interface {
	Device(ctx context.Context, id string) (Device, error)
}

// Credentials 提供连接用的凭据。*credential.Service 满足它。
type Credentials interface {
	Info(ctx context.Context, id string) (credential.Info, error)
	Resolve(ctx context.Context, id string) (credential.Resolved, error)
}

// Pins 返回某主机已固定的证书公钥指纹（SPKI SHA-256，十六进制）。有 pin 时 TLS 只认 pin。nil 表示没有固定。
type Pins interface {
	PinsFor(ctx context.Context, host string) ([]string, error)
}

// DialSpec 是一次拨号的全部输入。Secret 由服务在拨号返回后清零，Dialer 若要保留须自行复制。
type DialSpec struct {
	Device   Device
	Username string
	Realm    string
	Secret   secret.Bytes
	Pins     []string
}

// Dialer 建立一条已认证会话，并经 report 实时上报阶段（dns/tcp/tls/auth/shell）。失败时返回带阶段与错误码的错误
// （*diag.Error）。具体协议由装配层实现。
type Dialer interface {
	Dial(ctx context.Context, spec DialSpec, report diag.Reporter) (remote.Session, error)
}

// Status 是一条会话的状态变化（事件 remote:status 的载荷）。
type Status struct {
	DeviceID     string
	CredentialID string
	Protocol     remote.Protocol
	State        session.State
	Reason       string
	Code         string
	Generation   uint64
	At           time.Time
}

// ExecRequest 是一次命令执行。
type ExecRequest struct {
	DeviceID     string
	CredentialID string
	Spec         remote.Command
	// ReadOnly 由 Go 侧内置功能声明「这是只读查询」：走 remote.query（低风险）。默认 false：
	// 视为任意命令，走 remote.exec（写类、高风险、原生确认）。页面不能设置它——服务没有对页面开放的 Exec 绑定。
	ReadOnly bool
	Timeout  time.Duration // 0 取默认 2 分钟，上限 1 小时
	// Intent 是一句人话（如「读取进程列表」），写进审计与确认框；为空则用命令摘要。
	Intent   string
	IntentEN string
}

// ExecResult 是执行结果。
type ExecResult struct {
	ExitCode    int
	Duration    time.Duration
	StdoutBytes int64
	StderrBytes int64
}

// Info 是一条会话的当前信息。
type Info struct {
	DeviceID     string
	CredentialID string
	Protocol     remote.Protocol
	State        session.State
	Code         string
	Generation   uint64
	At           time.Time
}
