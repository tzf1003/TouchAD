package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// 常见错误；仓储实现必须用 errors.Is 可识别的形式返回。
var (
	ErrNotFound = errors.New("store: 记录不存在")
	ErrConflict = errors.New("store: 记录冲突（唯一约束或外键）")
)

// DefaultProjectID 是 P1 唯一的默认项目（P5 起才启用多项目）。
const DefaultProjectID = "default"

// Project 是项目/演练范围。
type Project struct {
	ID          string
	Name        string
	Description string
	CreatedAt   time.Time
}

// Credential 只含密文；明文永远不进入仓储层。
type Credential struct {
	ID         string
	ProjectID  string
	Name       string
	Kind       string // password | kerberos_keytab | ssh_key …
	Username   string
	Realm      string
	Ciphertext []byte
	Nonce      []byte
	KeyVersion int
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// Server 是域控候选：Host 用于 TLS 证书校验与 Kerberos SPN，Addr（可选）是实际拨号地址（IP 直连时用）。
type Server struct {
	Host string `json:"host"`
	Addr string `json:"addr,omitempty"`
}

// TLSPin 是固定下来的一把服务器叶证书公钥（SPKI SHA-256，ARCHITECTURE.md §6.1）。
// 公钥指纹不是秘密；其余字段是固定时证书的快照，供界面与「证书已换发」提示对照。
type TLSPin struct {
	Host       string    `json:"host"`       // servers[].host；全局编录端口与同主机的 636 共用
	SPKISHA256 string    `json:"spkiSha256"` // 小写十六进制，64 位
	CertSHA256 string    `json:"certSha256"` // 固定时（或同钥换发后最近一次）的整证书指纹
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	NotBefore  time.Time `json:"notBefore"`
	NotAfter   time.Time `json:"notAfter"`
	PinnedAt   time.Time `json:"pinnedAt"`
	// ReissuedAt 非零表示同一把公钥后来换发过证书（记录的证书信息已刷新），值是最近一次刷新的时间。
	ReissuedAt time.Time `json:"reissuedAt,omitempty"`
}

// Domain 是一个域连接配置。
type Domain struct {
	ID            string
	ProjectID     string
	Name          string
	DNSName       string
	BaseDN        string
	NetBIOSName   string
	Servers       []Server
	Port          int
	Transport     string // ldap | ldaps | starttls
	UseGC         bool
	AuthType      string // simple | kerberos
	CredentialID  string // 空表示未绑定
	Realm         string
	KDCs          []string
	TLSCAPEM      string
	TLSSkipVerify bool
	// AllowPlaintextBind 显式允许在明文 389 上做简单绑定（口令明文过网，高风险，须经 Guard 确认与审计）。默认 false。
	AllowPlaintextBind bool
	ReadOnly           bool
	TimeoutSec         int
	NamingContexts     []string
	// TLSPins 是按主机固定的证书公钥（每台至多 2 个：当前 + 备用）。只能经 SetTLSPins 写入（Update 不动它），
	// 因此通用的域更新路径无法顺手改掉 pin（ARCHITECTURE.md §3.1、§6.1）。
	TLSPins        []TLSPin
	LastTestAt     *time.Time
	LastTestStatus string
	LastTestError  string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// EffectivePort 返回实际使用的端口：Port 为 0 时按传输与是否全局编录（UseGC）取默认值。
// 放在 store 是因为 access.Guard 判定拨号时也要用它（§3.3），与服务层保持同一份默认值。
func (d Domain) EffectivePort() int {
	if d.Port != 0 {
		return d.Port
	}
	switch {
	case d.Transport == "ldaps" && d.UseGC:
		return 3269
	case d.Transport == "ldaps":
		return 636
	case d.UseGC:
		return 3268
	}
	return 389
}

// Audit 的 Phase 与 Result 取值。
const (
	PhaseDecision = "decision" // Guard 的判定记录（动作执行前）
	PhaseOutcome  = "outcome"  // 动作的执行结果记录（与判定记录共享 RequestID）

	// 判定记录的结果：allowed | denied；结果记录的结果：ok | error | cancelled（ARCHITECTURE.md §5.1）。
	ResultAllowed   = "allowed"
	ResultDenied    = "denied"
	ResultOK        = "ok"
	ResultError     = "error"
	ResultCancelled = "cancelled"
)

// ValidAuditResult 判断 result 是否与 phase 相容。
func ValidAuditResult(phase, result string) bool {
	switch phase {
	case PhaseDecision:
		return result == ResultAllowed || result == ResultDenied
	case PhaseOutcome:
		return result == ResultOK || result == ResultError || result == ResultCancelled
	}
	return false
}

// AuditRecord 是审计日志的一行（只追加）。
type AuditRecord struct {
	Seq        int64 // 链内序号，从 1 开始连续
	ID         string
	RequestID  string // 关联同一次请求的判定与结果记录
	Phase      string
	TS         time.Time
	Actor      string
	ProjectID  string
	Action     string
	TargetType string
	TargetID   string
	DomainID   string
	Result     string
	Risk       string
	Detail     json.RawMessage // 已脱敏的规范化 JSON 对象
	PrevHash   string
	Hash       string
}

// AuditFilter 是审计查询条件，零值字段不参与过滤。
type AuditFilter struct {
	Actor     string
	Action    string
	DomainID  string
	RequestID string
	Result    string
	Phase     string
	Since     time.Time
	Until     time.Time
}

// Page 是分页参数；Limit<=0 取默认 100，上限 1000。
type Page struct {
	Offset int
	Limit  int
}

// Normalize 返回规整后的分页参数。
func (p Page) Normalize() Page {
	if p.Limit <= 0 {
		p.Limit = 100
	}
	if p.Limit > 1000 {
		p.Limit = 1000
	}
	if p.Offset < 0 {
		p.Offset = 0
	}
	return p
}

// SettingsRepo 是应用设置（KV，value 为 JSON）。
type SettingsRepo interface {
	Get(ctx context.Context, key string) (json.RawMessage, error) // 不存在返回 ErrNotFound
	Set(ctx context.Context, key string, value json.RawMessage) error
	List(ctx context.Context) (map[string]json.RawMessage, error)
}

// SecurityPrefix 是安全开关键的保留前缀：这些键与通用设置存放在同一张表，
// 但通用 SettingsRepo 读不到、写不了，只有 SecurityRepo（供 access 使用）能读写（ARCHITECTURE.md §3.1）。
const SecurityPrefix = "sec."

// ErrReservedKey 表示通用设置接口被用来触碰安全开关键（或安全接口被用于普通键）。
var ErrReservedKey = errors.New("store: 键属于保留命名空间")

// SecurityRepo 保存全局只读等安全开关。只应被 internal/access 使用；
// 通用的 SettingsRepo 对 `sec.` 前缀的键一律拒绝。
type SecurityRepo interface {
	Get(ctx context.Context, key string) (json.RawMessage, error) // 不存在返回 ErrNotFound
	Set(ctx context.Context, key string, value json.RawMessage) error
}

// ProjectRepo 管理项目。
type ProjectRepo interface {
	Get(ctx context.Context, id string) (Project, error)
	List(ctx context.Context) ([]Project, error)
	// Create 新建项目（P5 起由项目管理使用；P3 的仓储测试用它验证项目间隔离）。ID 已存在返回 ErrConflict。
	Create(ctx context.Context, p Project) error
}

// CredentialRepo 管理密文凭据。
type CredentialRepo interface {
	Create(ctx context.Context, c Credential) error
	Update(ctx context.Context, c Credential) error
	Get(ctx context.Context, id string) (Credential, error)
	List(ctx context.Context, projectID string) ([]Credential, error)
	Delete(ctx context.Context, id string) error // 仍被域引用时返回 ErrConflict
}

// DomainRepo 管理域连接。
type DomainRepo interface {
	Create(ctx context.Context, d Domain) error
	Update(ctx context.Context, d Domain) error
	Get(ctx context.Context, id string) (Domain, error)
	List(ctx context.Context, projectID string) ([]Domain, error)
	Delete(ctx context.Context, id string) error
	// SetTLSPins 是按内容比较并交换（CAS）：仅当该域当前的 pin 列表与 expect 完全一致时，才整体替换为 pins
	// （只改 tls_pins 与 updated_at）。期间被别处改过返回 ErrConflict，调用方应重读后重试；域不存在返回 ErrNotFound。
	// 这样「读—改—写」之间的并发改动（含刷新快照复活已移除的 pin）不会被静默覆盖。
	SetTLSPins(ctx context.Context, id string, expect, pins []TLSPin, at time.Time) error
	// RecordTest 只更新最近一次连接测试的结果与发现到的命名上下文。
	RecordTest(ctx context.Context, id string, at time.Time, status, errText string, namingContexts []string) error
}

// SavedQuery 是保存的 LDAP 查询。只存查询条件，不存任何结果（结果里可能有敏感值）。
type SavedQuery struct {
	ID         string
	ProjectID  string
	DomainID   string // 空 = 对所有域可用
	Name       string
	BaseDN     string
	Scope      string // base | one | sub
	Filter     string
	Attributes []string
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// SavedQueryRepo 管理保存的查询；所有读取都按项目隔离。
type SavedQueryRepo interface {
	Create(ctx context.Context, q SavedQuery) error // 同项目同名返回 ErrConflict
	Update(ctx context.Context, q SavedQuery) error // 按 id 与 project_id 匹配；不存在 ErrNotFound
	Get(ctx context.Context, projectID, id string) (SavedQuery, error)
	List(ctx context.Context, projectID string) ([]SavedQuery, error)
	Delete(ctx context.Context, projectID, id string) error
}

// KnownHost 是 TOFU 固定的 SSH 主机公钥（每个项目、主机、端口至多一把）。
type KnownHost struct {
	ID          string
	ProjectID   string
	Host        string // 规范化：小写、去尾点
	Port        int
	KeyType     string // 如 ssh-ed25519
	PublicKey   []byte // 线格式公钥
	Fingerprint string // SHA256:<base64>
	CreatedBy   string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// KnownHostRepo 管理已固定的 SSH 主机密钥；所有读写都按项目隔离。
type KnownHostRepo interface {
	// Get 按主机与端口取；不存在返回 ErrNotFound。
	Get(ctx context.Context, projectID, host string, port int) (KnownHost, error)
	List(ctx context.Context, projectID string) ([]KnownHost, error)
	// Create 首次固定；该主机已有记录返回 ErrConflict（并发首连时只有一个能写入，另一个应重读后按已固定的密钥比对）。
	Create(ctx context.Context, h KnownHost) error
	// Replace 是按指纹比较并交换（CAS）：仅当当前记录的指纹等于 expectFingerprint 时才替换密钥与更新时间；
	// 期间被别处改动或已删除返回 ErrConflict。
	Replace(ctx context.Context, h KnownHost, expectFingerprint string) error
	// Delete 同样按指纹做 CAS，防止误删在确认期间已被替换的记录。
	Delete(ctx context.Context, projectID, id, expectFingerprint string) error
}

// DeviceConn 是资产的远程管理连接配置（0007_device_conns.sql，#26 PR-A3）。
// 不含主机地址、realm 或 KDC：拨号地址只来自台账（经 Guard.AuthorizeDial），realm/KDC 只来自域。
// 证书钉扎不在此处引用：钉扎按主机存于域（ARCHITECTURE.md §6.1），由域服务的 PinsFor(host) 取得。
type DeviceConn struct {
	ProjectID           string
	AssetID             string
	Protocol            string // ssh | winrm
	Port                int    // 0 取协议默认端口
	WinRMHTTPS          bool   // 仅 winrm
	WinRMAuth           string // ntlm | kerberos | basic（仅 winrm；basic 只允许 HTTPS）
	SkipVerify          bool   // 仅 winrm HTTPS；有钉扎时不生效
	CAPEM               string // 额外信任的 CA（公开证书，PEM）
	DefaultCredentialID string // 可空：未指定凭据时使用
	UpdatedBy           string
	UpdatedAt           time.Time
}

// DeviceConnRepo 管理设备连接配置；按项目与资产隔离。写入只触及本表，不动资产的任何列。
type DeviceConnRepo interface {
	// Get 不存在返回 ErrNotFound。
	Get(ctx context.Context, projectID, assetID string) (DeviceConn, error)
	// Put 新建或整行覆盖（每台资产至多一条）。
	Put(ctx context.Context, c DeviceConn) error
	// Delete 不存在返回 ErrNotFound。
	Delete(ctx context.Context, projectID, assetID string) error
}

// ProbeSettings 是项目的在线探测设置（0008_asset_probe_settings.sql，#25）。
// 没有记录时由调用方按默认值处理（启用，间隔 1800 秒），见 ARCHITECTURE.md §6.4。
type ProbeSettings struct {
	ProjectID   string
	Enabled     bool
	IntervalSec int
	UpdatedBy   string
	UpdatedAt   time.Time
}

// ProbeSettingsRepo 管理在线探测设置；按项目隔离，每项目至多一行。
type ProbeSettingsRepo interface {
	// Get 不存在返回 ErrNotFound。
	Get(ctx context.Context, projectID string) (ProbeSettings, error)
	// Put 新建或整行覆盖。
	Put(ctx context.Context, s ProbeSettings) error
}

// AuditRepo 只追加。哈希链由 internal/audit 计算，仓储只负责在一个事务里
// 读取链尾、写入新行（AppendChained），防止并发写出分叉的链。
type AuditRepo interface {
	// AppendChained 在事务内读取链尾，调用 build 生成待写记录（填充 Seq/PrevHash/Hash），再写入。
	AppendChained(ctx context.Context, build func(prev *AuditRecord) (AuditRecord, error)) (AuditRecord, error)
	List(ctx context.Context, f AuditFilter, p Page) ([]AuditRecord, int, error) // 新到旧；返回总数
	// Scan 按 Seq 升序遍历全部记录，供校验。fn 返回错误则中止。
	Scan(ctx context.Context, fn func(AuditRecord) error) error
}

// Store 聚合各仓储。业务只依赖本接口。
type Store interface {
	Settings() SettingsRepo
	Security() SecurityRepo
	Projects() ProjectRepo
	Credentials() CredentialRepo
	Domains() DomainRepo
	Audit() AuditRepo
	SavedQueries() SavedQueryRepo
	Assets() AssetRepo
	KnownHosts() KnownHostRepo
	Scopes() ScopeRepo
	DeviceConns() DeviceConnRepo
	ProbeSettings() ProbeSettingsRepo

	// InTx 在事务内运行 fn；fn 里只能使用传入的 Store。fn 返回错误则回滚。
	InTx(ctx context.Context, fn func(tx Store) error) error
	// Driver 返回数据库驱动名（sqlite | postgres），供 Health 展示。
	Driver() string
	Close() error
}
