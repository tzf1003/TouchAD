package domain

import (
	"time"
)

// 状态码：LastTestStatus 在 ok / failed 之外还有 tls_error——服务器出示的证书公钥与已固定的不一致（§6.1）。
const StatusTLSError = "tls_error"

// PinMode 是 PinCertificate 的写入方式。
const (
	PinReplace = "replace" // 该主机只保留新取到的公钥（首次固定与「核对后替换」）
	PinAdd     = "add"     // 把新取到的公钥加为备用（计划内换密钥：先固定新钥，再换证书）
)

// CertView 是服务器出示的叶证书的展示信息（全部来自 Go 侧握手，不取自页面）。
type CertView struct {
	SPKISHA256 string
	CertSHA256 string
	CertSHA1   string
	Subject    string
	Issuer     string
	NotBefore  time.Time
	NotAfter   time.Time
}

// PinInfo 是一条已固定的公钥（公钥指纹不是秘密）。
type PinInfo struct {
	Host       string
	SPKISHA256 string
	CertSHA256 string
	Subject    string
	Issuer     string
	NotBefore  time.Time
	NotAfter   time.Time
	PinnedAt   time.Time
	ReissuedAt time.Time // 非零：同一把公钥换发过证书（记录已刷新，公钥未变）
	Expiry     string    // ok | soon（30 天内到期）| expired
}

// PinMismatch 是 pin 不符时的并排对照：已固定的公钥与服务器这次出示的证书。
type PinMismatch struct {
	Host   string
	Pinned []PinInfo
	Peer   CertView
}

// Server 是域控候选。Host 用于 TLS 证书校验与 Kerberos SPN；Addr 可选，指定实际拨号地址（IP 直连）。
type Server struct {
	Host string
	Addr string
}

// Input 是新建/更新域的输入。Update 是整体替换（页面提交完整表单）。
// 凭据只以 CredentialID 引用，口令永远不经过域服务。
type Input struct {
	Name         string
	DNSName      string
	BaseDN       string
	NetBIOSName  string
	Servers      []Server
	Port         int // 0 = 按传输方式取默认（389/636；全局编录 3268/3269）
	Transport    string
	UseGC        bool
	AuthType     string
	CredentialID string
	Realm        string
	KDCs         []string
	TLSCAPEM     string
	TimeoutSec   int // 0 = 10

	// 以下三项是安全开关。收紧（关闭/恢复默认）不需要确认；放宽（见 downgrades）按高风险处理。
	TLSSkipVerify      bool
	AllowPlaintextBind bool
	ReadOnly           bool
}

// Info 是域的展示信息（不含任何凭据）。
type Info struct {
	ID                 string
	Name               string
	DNSName            string
	BaseDN             string
	NetBIOSName        string
	Servers            []Server
	Port               int
	EffectivePort      int // 实际使用的端口（Port 为 0 时的默认值）
	Transport          string
	UseGC              bool
	AuthType           string
	CredentialID       string
	Realm              string
	KDCs               []string
	TLSCAPEM           string
	TLSSkipVerify      bool
	AllowPlaintextBind bool
	ReadOnly           bool
	TimeoutSec         int
	TLSPins            []PinInfo
	NamingContexts     []string
	LastTestAt         *time.Time
	LastTestStatus     string // "" | ok | failed | tls_error
	LastTestError      string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// StageError 是阶段失败的诊断。
type StageError struct {
	Code      string
	Message   string
	Hint      string
	Retryable bool
}

// Stage 是连接测试里一个阶段的结果（dns → tcp → tls → kerberos → bind → rootdse）。
type Stage struct {
	Server    string // 正在尝试的服务器（host）
	Stage     string
	Status    string // ok | failed | skipped
	ElapsedMs int64
	Detail    string
	Error     *StageError
}

// Sink 接收实时阶段结果。Send 返回错误（例如页面已关闭通道）会取消正在进行的测试。
type Sink interface {
	Send(Stage) error
}

// Discovery 是从 RootDSE 等读到的域信息，用来在新建域时自动填表。
type Discovery struct {
	DNSName             string
	BaseDN              string
	NetBIOSName         string
	NamingContexts      []string
	DNSHostName         string
	ServerName          string
	DomainFunctionality string
	ForestFunctionality string
	SASLMechanisms      []string
	TopContainers       []string
	Warnings            []string
}

// TestResult 是一次连接测试的最终结果。失败不作为 Go error 返回（诊断在 Error/Stages 里）；
// 只有被 Guard 拒绝、域不存在等「没有测试成」的情形才返回 error。
type TestResult struct {
	OK        bool
	Server    string // 成功连上的服务器
	Secure    bool   // 连接是否加密
	ElapsedMs int64
	Stages    []Stage
	Error     *StageError
	Discovery *Discovery
	// PinMismatch 非空表示失败原因是证书公钥与已固定的不一致；此时没有向服务器发送任何凭据。
	PinMismatch *PinMismatch
	// AuditFailed 为 true 表示测试已完成、结果有效，但「结果」记录没能写进审计日志（判定记录已写）。界面须提示。
	AuditFailed bool
}
