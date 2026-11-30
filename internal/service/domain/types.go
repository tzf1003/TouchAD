package domain

import (
	"time"
)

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
	NamingContexts     []string
	LastTestAt         *time.Time
	LastTestStatus     string // "" | ok | failed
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
}
