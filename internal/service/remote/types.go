// Package remote 是远程管理会话服务（#27，并入 #26 范围检查）：按「资产 + 凭据」管理到被管设备的远程会话（WinRM 等），
// 提供连接状态机、空闲回收与状态事件，并保证每次连接与命令执行都先过 access.Guard（含 #26 范围检查）与写两段式审计。
//
// 本包只依赖统一接口 internal/remote 与诊断类型，不导入任何具体协议包（internal/archtest 有规则）；
// 具体协议由装配层注入的 Dialer 提供。拨号地址与 KDC 只经 Route 从 access.Guard 取得，本包不持有地址（archtest 规则 f）。
package remote

import (
	"context"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/session"
)

// 错误码（服务层自己产生的；协议层的错误码见各协议包，如 winrm.*）。
const (
	CodeDeviceNotFound     = "remote.device_not_found"
	CodeUnsupported        = "remote.unsupported_protocol"
	CodeInvalidRequest     = "remote.invalid_request"
	CodeCredentialRequired = "remote.credential_required"
	CodeOutputTooLarge     = "remote.output_too_large"
)

// Device 是被管设备的连接参数（协议与认证方式）。ID 即资产 ID。地址、域与 KDC 不在这里：
// 只经 Route 从 access.Guard 取得（#26，T12/T17），所以这个结构不会把目标地址带进连接配置。
type Device struct {
	ID        string // 资产 ID
	ProjectID string // 空取默认项目
	Name      string
	Protocol  remote.Protocol
	Port      int // 0 取协议默认端口
	HTTPS     bool
	Auth      string // 协议自己的认证方式名（winrm：ntlm/kerberos/basic）
	CAPEM     string // 可选：额外信任的 CA（PEM）
	// SkipVerify 跳过 HTTPS 证书校验。有 pin 时不生效（只认 pin，§6.1）；无 pin 时要求高风险原生确认。
	SkipVerify bool
	// DefaultCredentialID 是设备保存的默认凭据；请求没有指定凭据时使用，空表示没有默认凭据。
	DefaultCredentialID string
}

// Devices 提供资产的远程连接参数（由资产服务适配，#24/#26）。
type Devices interface {
	Device(ctx context.Context, id string) (Device, error)
}

// Credentials 提供连接用的凭据。*credential.Service 满足它。
type Credentials interface {
	Info(ctx context.Context, id string) (credential.Info, error)
	Resolve(ctx context.Context, id string) (credential.Resolved, error)
}

// Pins 返回某主机已固定的证书公钥指纹（SPKI SHA-256，十六进制）。有 pin 时 TLS 只认 pin。nil 表示没有固定。
// 调用方传入的 host 是 Guard 给出的拨号名（gr.DialHost()），与拨号时用的名字一致。
type Pins interface {
	PinsFor(ctx context.Context, host string) ([]string, error)
}

// Route 给出一次拨号可用的地址与 KDC，全部来自 access.Guard（#26）。只在 Guard 检查通过之后、拨号之前使用，
// 每次调用都重新判定；dialaddr.Addr 只能由 Guard 产生，本包与协议层都不能伪造。
type Route interface {
	// Addrs 返回资产当前在范围内的可拨号地址（按优先顺序）。没有则返回错误，且不发出任何报文。
	Addrs(ctx context.Context) ([]dialaddr.Addr, error)
	// KDCs 返回 Kerberos 用的 KDC（只对目录设备有效；手工设备被拒绝）。credentialRealm 为凭据的 realm，可空。
	KDCs(ctx context.Context, credentialRealm string) ([]access.KDCRealm, error)
}

// DialSpec 是一次拨号的全部输入（不含地址；地址经 Route 取得）。Secret 由服务在拨号返回后清零，
// Dialer 若要保留须自行复制。
type DialSpec struct {
	Device Device
	// Host 是拨号名（TLS 校验与 Kerberos SPN 用），来自 Guard 的 DialHost()；它不用于拨号，拨号只用 Route 给出的地址。
	Host            string
	Username        string
	CredentialRealm string // 凭据的 realm，可空
	Secret          secret.Bytes
	Pins            []string
}

// Dialer 建立一条已认证会话，并经 report 实时上报阶段（dns/tcp/tls/auth/shell）。地址从 route 取得：
// 协议层按顺序尝试 route.Addrs 给出的地址，失败时返回带阶段与错误码的错误（*diag.Error）。具体协议由装配层实现。
type Dialer interface {
	Dial(ctx context.Context, spec DialSpec, route Route, report diag.Reporter) (remote.Session, error)
}

// Status 是一条会话的状态变化（事件 remote:status 的载荷）。AssetID 即资产 ID。
type Status struct {
	AssetID      string
	CredentialID string
	Protocol     remote.Protocol
	State        session.State
	Reason       string
	Code         string
	Generation   uint64
	At           time.Time
}

// ExecRequest 是一次命令执行。AssetID 即资产 ID（T12：输入只接受资产 ID，地址不由页面给出）。
type ExecRequest struct {
	AssetID      string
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

// Info 是一条会话的当前信息。AssetID 即资产 ID。
type Info struct {
	AssetID      string
	CredentialID string
	Protocol     remote.Protocol
	State        session.State
	Code         string
	Generation   uint64
	At           time.Time
}
