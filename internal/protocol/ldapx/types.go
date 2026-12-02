// Package ldapx 封装 LDAP 连接：分阶段拨号（dns→tcp→tls→kerberos→bind→rootdse）、搜索与 RootDSE 读取。
//
// 本包只依赖标准库、go-ldap、gokrb5 与 internal/secret、internal/protocol/*，不依赖业务、权限与存储。
// 安全不变量（ARCHITECTURE.md §6.2、PR #50 评审）：
//   - 明文 LDAP（389、未升级 TLS）上，除非端点显式 AllowPlaintextBind，否则**不发送任何凭据**，也不做 Kerberos 取票后绑定；
//   - StartTLS 失败即失败，绝不回退成明文；
//   - 不支持 NTLM 绑定（不暴露任何 pass-the-hash 式绑定入口，CI 的 archtest 会拦截）；
//   - Kerberos 只走 LDAPS/StartTLS：我们协商「无安全层」，不做 SASL 签名/封装（取舍见 ARCHITECTURE.md §6.2）；
//     TLS 连接上的 Kerberos 绑定带 tls-server-end-point 通道绑定，且校验服务器的 AP-REP（internal/protocol/kerb.Initiator），
//     取不到通道绑定即失败，不回退成不带通道绑定。
package ldapx

import (
	"context"
	"time"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
	"github.com/tzf1003/touchad/internal/secret"
)

// Transport 是传输方式。
type Transport string

const (
	TransportLDAP     Transport = "ldap"     // 明文（默认拒绝发送凭据）
	TransportLDAPS    Transport = "ldaps"    // 隐式 TLS
	TransportStartTLS Transport = "starttls" // 明文连接后升级为 TLS
)

// AuthKind 是认证方式。
type AuthKind string

const (
	AuthAnonymous AuthKind = "anonymous"
	AuthSimple    AuthKind = "simple"
	AuthKerberos  AuthKind = "kerberos"
	// AuthKerberosSSPI 用当前 Windows 登录身份做 Kerberos（经 SSPI，无需口令）。仅 Windows 构建可用，
	// 其他平台一律返回 ldap.kerberos.sspi_unsupported。协议层能力：尚未接入域服务/存储/界面（见 ARCHITECTURE.md §6.2 待决项）。
	AuthKerberosSSPI AuthKind = "kerberos_sspi"
)

// TLSOptions 是 TLS 校验选项。
type TLSOptions struct {
	CAPEM      string // 额外信任的 CA（PEM，可多段）；与系统根证书并用
	SkipVerify bool   // 跳过证书校验（高风险，须经 Guard 与原生确认）
	// Pins 是该主机已固定的叶证书公钥指纹（SPKI SHA-256，小写十六进制，至多 certpin.MaxPinsPerHost 个）。
	// 非空即固定模式：证书是否可信只取决于是否命中 pin，SkipVerify、CAPEM、主机名与有效期都不参与；
	// 不符即握手失败（ldap.tls.pin_mismatch），绝不回退到 CA 链、跳过校验或明文，更不会发送凭据（ARCHITECTURE.md §6.1）。
	Pins []string
	// Observer 可选：接收握手里服务器出示的叶证书（含 pin 不符时的那一张），供调用方展示与记录。
	Observer *certpin.Observer
}

// Endpoint 描述一个要连接的服务器。
type Endpoint struct {
	Host      string        // 仅用于 TLS 校验与 Kerberos SPN（ldap/<Host>），不参与拨号
	Addr      dialaddr.Addr // 必填：access.Guard 放行的地址；零值时 Dial 直接失败，不发任何包
	Port      int           // 0 则按 Transport 取默认（389/636）；全局编录用 3268/3269
	Transport Transport
	TLS       TLSOptions
	Timeout   time.Duration // 单个网络阶段的超时；0 取 10 秒

	// AllowPlaintextBind 是按域的高风险开关：为 true 才允许在未加密连接上发送口令（simple）或取 Kerberos 票据。
	// Kerberos 在这条路径上只保护口令，不保护会话（没有 SASL 签名/封装）。
	AllowPlaintextBind bool
}

// Auth 是认证信息。Password 为 secret.Bytes，永不被格式化输出。
type Auth struct {
	Kind     AuthKind
	Username string // simple：DN 或 UPN；kerberos：用户名（不含域前缀）
	Password secret.Bytes
	Realm    string     // kerberos
	KDCs     []kerb.KDC // kerberos：access.Guard 放行的 KDC 地址（为空则登录失败，不做 SRV 发现）
}

// RootDSE 是 RootDSE 里 TouchAD 关心的属性。
type RootDSE struct {
	DefaultNamingContext          string   `json:"defaultNamingContext"`
	RootDomainNamingContext       string   `json:"rootDomainNamingContext"`
	ConfigurationNamingContext    string   `json:"configurationNamingContext"`
	SchemaNamingContext           string   `json:"schemaNamingContext"`
	NamingContexts                []string `json:"namingContexts"`
	DNSHostName                   string   `json:"dnsHostName"`
	ServerName                    string   `json:"serverName"`
	DSServiceName                 string   `json:"dsServiceName"`       // 本台域控的 NTDS Settings 对象 DN
	HighestCommittedUSN           string   `json:"highestCommittedUSN"` // 本台域控已提交的最大 USN（每次读取都会变）
	DomainFunctionality           string   `json:"domainFunctionality"`
	ForestFunctionality           string   `json:"forestFunctionality"`
	DomainControllerFunctionality string   `json:"domainControllerFunctionality"`
	SupportedLDAPVersion          []string `json:"supportedLDAPVersion"`
	SupportedSASLMechanisms       []string `json:"supportedSASLMechanisms"`
	SupportedControl              []string `json:"supportedControl"`
	SupportedCapabilities         []string `json:"supportedCapabilities"`
	IsGlobalCatalogReady          string   `json:"isGlobalCatalogReady"`
	CurrentTime                   string   `json:"currentTime"`
}

// Scope 是搜索范围。
type Scope int

const (
	ScopeBase Scope = iota
	ScopeOne
	ScopeSub
)

// SearchRequest 是一次搜索。
type SearchRequest struct {
	BaseDN     string
	Scope      Scope
	Filter     string
	Attributes []string
	SizeLimit  int // 0 = 服务器默认
	TimeLimit  time.Duration
	// SDFlags 非零时附带 LDAP_SERVER_SD_FLAGS_OID 控件（1.2.840.113556.1.4.801），只取安全描述符的指定部分。
	// 只读 OWNER/GROUP/DACL（SDFlagsReadACL）不要求 SeSecurityPrivilege；带 SACL 位则需要。
	SDFlags int32
}

// nTSecurityDescriptor 的部分选择位（MS-ADTS §3.1.1.3.4.1.11）。
const (
	SDFlagOwner int32 = 1
	SDFlagGroup int32 = 2
	SDFlagDACL  int32 = 4
	SDFlagSACL  int32 = 8
	// SDFlagsReadACL 是只读查看 ACL 用的组合：所有者、主组与 DACL，不含 SACL（不需要审计权限）。
	SDFlagsReadACL = SDFlagOwner | SDFlagGroup | SDFlagDACL
)

// Entry 是一条结果。属性值一律是字符串；二进制属性以原始字节的字符串形式保存，由调用方决定如何展示。
type Entry struct {
	DN         string
	Attributes map[string][]string
}

// 常用控件 OID。
const (
	OIDPagedResults = "1.2.840.113556.1.4.319"
	OIDServerSort   = "1.2.840.113556.1.4.473"
	OIDShowDeleted  = "1.2.840.113556.1.4.417"
)

// PageRequest 是分页搜索的一页。Cookie 为空表示第一页；PageSize<=0 且 Cookie 非空表示放弃游标。
type PageRequest struct {
	SearchRequest
	PageSize int
	Cookie   []byte
}

// PageResult 是一页结果。Done 表示没有下一页；SizeLimited 表示服务器因大小上限截断了结果集。
type PageResult struct {
	Entries     []Entry
	Cookie      []byte
	Done        bool
	SizeLimited bool
}

// Conn 是已建立并完成认证的连接。方法可被多个 goroutine 并发调用（连接池复用）。
type Conn interface {
	RootDSE(ctx context.Context) (RootDSE, error)
	Search(ctx context.Context, req SearchRequest) ([]Entry, error)
	// SearchPage 取分页搜索的一页；取消 ctx 立即返回，但不关闭连接。
	SearchPage(ctx context.Context, req PageRequest) (PageResult, error)
	// 写操作（#17）。请求发出后连接中断/取消 → 返回 ldap.write.outcome_unknown，调用方须读回核对，不得盲目重试。
	Add(ctx context.Context, dn string, attrs []NewAttr) error
	Modify(ctx context.Context, dn string, changes []Change) error
	Delete(ctx context.Context, dn string) error
	// DeleteTree 用树删除控件（critical）一次删除条目及整棵子树。
	DeleteTree(ctx context.Context, dn string) error
	// ModifyDN 改名/移动；newSuperior 为空表示只改名。
	ModifyDN(ctx context.Context, dn, newRDN, newSuperior string, deleteOldRDN bool) error
	// Alive 报告连接是否仍可用。
	Alive() bool
	// Secure 报告连接是否已加密（LDAPS 或已升级的 StartTLS）。
	Secure() bool
	Close() error
}

// Dialer 建立连接。report 实时上报各阶段（可为 nil）。
type Dialer interface {
	Dial(ctx context.Context, ep Endpoint, auth Auth, report diag.Reporter) (Conn, error)
	// FetchCert 只做 TCP 与 TLS 握手（StartTLS 则先升级）取回服务器的叶证书，不校验也不发送任何凭据、不做绑定。
	// 用于「固定证书」时由 Go 侧自己取指纹，而不是信任页面传来的值（ARCHITECTURE.md §6.1）。
	FetchCert(ctx context.Context, ep Endpoint) (certpin.Info, error)
}

// NetDialer 是基于真实网络的 Dialer。它只拨 Endpoint.Addr，不解析名字（解析在 access.Guard 里完成）。
type NetDialer struct{}

func (ep Endpoint) port() int {
	if ep.Port != 0 {
		return ep.Port
	}
	if ep.Transport == TransportLDAPS {
		return 636
	}
	return 389
}

func (ep Endpoint) timeout() time.Duration {
	if ep.Timeout > 0 {
		return ep.Timeout
	}
	return 10 * time.Second
}

// Plaintext 报告该端点的连接是否会停留在明文上。
func (ep Endpoint) Plaintext() bool { return ep.Transport == "" || ep.Transport == TransportLDAP }
