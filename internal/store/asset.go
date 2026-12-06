package store

import (
	"context"
	"time"
)

// 资产来源与字段来源。
const (
	AssetSourceLDAP   = "ldap"   // 由目录同步创建的计算机对象
	AssetSourceManual = "manual" // 手工录入或 CSV 导入的设备（含非域设备）

	FieldSourceLDAP   = "ldap"
	FieldSourceManual = "manual"
	FieldSourceProbe  = "probe" // 在线探测（#25）
)

// 目录对象状态（LDAP 计算机对象的维度；与「实际在线」无关）。
const (
	DirStateNone    = ""        // 手工录入的设备，没有目录对象
	DirStatePresent = "present" // 最近一次同步时对象仍在目录里
	DirStateDeleted = "deleted" // 同步发现对象已从目录消失（资产保留，只标记）
)

// 授权管理状态（#26 接入；#24 只保存默认值）。
const (
	AuthUnauthorized = "unauthorized"
	AuthAuthorized   = "authorized"
)

// ScopeFact 是范围判定（设备授权清单 §2.2）需要的资产字段，加上当前授权状态。只读，不含备注、标签、探测等无关列。
type ScopeFact struct {
	ID, ProjectID, Source, DomainID, DomainName string
	DirState                                    string
	DirEnabled, DirIsDC                         bool
	DN, Hostname, FQDN, IP                      string
	Authorization                               string
}

// FieldMeta 记录一个字段的来源与最近一次变更时间。
type FieldMeta struct {
	Source string    `json:"source"`
	At     time.Time `json:"at"`
}

// Asset 是台账里的一台设备/计算机对象。
type Asset struct {
	ID         string
	ProjectID  string
	Source     string // AssetSourceLDAP | AssetSourceManual
	DomainID   string // 空：非域设备，或所属域已被删除
	DomainName string
	Hostname   string
	FQDN       string
	IP         string
	OU         string // 对象的父 DN
	DN         string
	ObjectGUID string // 小写 GUID 文本
	SID        string
	OS         string
	OSVersion  string
	LastLogon  *time.Time
	Note       string
	// Authorization 是授权管理状态（#26），默认 unauthorized。
	Authorization string

	// 目录对象维度（仅 Source=ldap 有意义）。
	DirState       string
	DirEnabled     bool
	DirIsDC        bool
	DirWhenChanged *time.Time
	DirUSN         string
	DirDeletedAt   *time.Time
	DirSyncedAt    *time.Time

	// FieldMeta 的键是字段名（hostname、fqdn、ip、os、os_version、ou、last_logon、note、domain）。
	FieldMeta map[string]FieldMeta

	// 以下由仓储在读取时联表填充，不是 assets 表的列。
	Tags     []string
	Favorite bool
	Probe    *AssetProbe // 最近一次探测；从未探测为 nil（界面显示「未探测」，不是「离线」）

	CreatedAt time.Time
	UpdatedAt time.Time
}

// AssetProbe 是一次探测的结果（#25 写入）。
type AssetProbe struct {
	ID        string
	ProjectID string
	AssetID   string
	ProbedAt  time.Time
	Online    *bool // nil = 未能判断
	Detail    []byte
}

// AssetFilter 是台账查询条件，零值字段不参与过滤。
type AssetFilter struct {
	Query         string // 在主机名/FQDN/IP/DN/系统/备注/标签里做不区分大小写的子串匹配
	DomainID      string
	NoDomain      bool   // 只要非域设备（domain_id 为空）
	OU            string // 子树：对象所在容器等于该 DN 或在其下
	OS            string // 操作系统子串
	Tag           string // 精确匹配（不区分大小写）
	FavoriteOnly  bool
	Source        string // ldap | manual
	DirState      string // present | deleted
	Online        string // online | offline | unknown（未探测或无法判断）
	Authorization string
	Group         *AssetGroupRef // 选中的分组（精确匹配，与 Groups 同源）；nil 表示不按分组过滤
}

// AssetGroupRef 是分组视图里选中的分组。By 为 domain | ou | os | tag；Key 为空串表示「未设置」分组（与 Groups 返回的空键一致）。
type AssetGroupRef struct {
	By  string
	Key string
}

// AssetCursor 是 ListAfter 的游标：上一页最后一行的主机名与 id。
type AssetCursor struct {
	Hostname string
	ID       string
}

// AssetSort 是排序条件。Field 取值由仓储白名单限定。
type AssetSort struct {
	Field string
	Desc  bool
}

// AssetGroup 是分组视图的一行。
type AssetGroup struct {
	Key   string // 分组键（域名/OU DN/操作系统/标签）；空串表示「未设置」
	Count int
}

// AssetSyncState 是某个域的目录同步水位。
type AssetSyncState struct {
	ProjectID    string
	DomainID     string
	Server       string // 上次所连域控的 dnsHostName（仅展示）
	InvocationID string // 域控的复制身份（invocationId / dsServiceName）；与当前不同则水位作废、做全量同步
	MaxUSN       int64  // 同步开始前读到的 highestCommittedUSN（在 InvocationID 那台域控上）
	LastFullAt   *time.Time
	LastSyncAt   *time.Time
	LastResult   []byte // JSON
}

// DirectoryMetaKeys 是目录同步拥有的 field_meta 键（UpdateDirectory 只合并这些键，note、ip 的来源标记不动）。
var DirectoryMetaKeys = []string{"hostname", "fqdn", "os", "os_version", "ou", "domain", "last_logon", "dir_state"}

// ManualMetaKeys 是手工编辑（UpdateManual）与 IP 写入（SetIP）拥有的 field_meta 键；备注由 SetNote 单独写，不在此列。
var ManualMetaKeys = []string{"hostname", "fqdn", "ip", "os", "os_version", "domain", "ou"}

// AssetRepo 管理台账。所有方法都按项目隔离：用别的项目的 ID 读写一律表现为不存在。
type AssetRepo interface {
	// Create 写入新资产。授权状态不由调用方决定：列默认 unauthorized，之后只由 SetAuthorization（范围重算）改动（§2.4）。
	Create(ctx context.Context, a Asset) error // 目录对象或手工主机名重复返回 ErrConflict
	// UpdateManual 是手工设备的用户侧列级更新：只写 hostname、fqdn、ip、os、os_version、ou、domain_name 与
	// field_meta 里 ManualMetaKeys 的键；不写备注（SetNote）、标签、收藏、domain_id、目录列、授权状态、探测。只作用于 source='manual' 的行。
	UpdateManual(ctx context.Context, a Asset) error
	// SetIP 是 IP 的列级写入（用户手工改动、CSV 导入、探测回填共用）：只写 ip、field_meta["ip"] 与 updated_at。
	// 不做授权判定；调用方必须在 scopeTx 里调用，随后重算（§2.6）。不存在返回 ErrNotFound。
	SetIP(ctx context.Context, projectID, id, ip string, meta FieldMeta) error
	// SetAuthorization 是授权状态的唯一写入口，只由范围重算（服务层 scopeTx）调用（§2.4）。不存在返回 ErrNotFound。
	SetAuthorization(ctx context.Context, projectID, id, authorization string) error
	// ScopeFacts 返回项目内全部资产的判定输入（§2.2）与当前授权状态，供重算一次性读取。
	ScopeFacts(ctx context.Context, projectID string) ([]ScopeFact, error)
	// ScopeFactOf 返回单台资产的判定输入；Guard 每次检查时实时读取（§2.4：Guard 不读物化列，判定不缓存）。
	ScopeFactOf(ctx context.Context, projectID, id string) (ScopeFact, error)
	// UpdateDirectory 是目录同步专用的列级更新：只写目录拥有的列（来源、域、主机名、FQDN、OU、DN、GUID、SID、系统、最近登录、
	// dir_* 状态）与 field_meta 里的 DirectoryMetaKeys；**不写** IP、备注、授权状态、创建时间，也不碰标签/收藏/探测。
	// 同步先读后写，读到写回之间用户改的备注或撤销的授权不会被旧值覆盖。updated_at 只会向前（取较大者）。
	UpdateDirectory(ctx context.Context, a Asset) error
	// ClaimOrphan 把孤儿资产（domain_id 为空）改挂到 domainID。只改这一列与 updated_at，**不改授权状态**：
	// 认领后的授权由调用方在同一事务里清掉显式授权并重算（§7.2）。资产不存在或已不是孤儿返回 ErrNotFound。
	ClaimOrphan(ctx context.Context, projectID, id, domainID string, at time.Time) error
	Get(ctx context.Context, projectID, id string) (Asset, error) // 含标签、收藏与最近探测
	// FindByGUID 按（域, objectGUID）查目录同步建出的资产；不存在 ErrNotFound。
	FindByGUID(ctx context.Context, projectID, domainID, guid string) (Asset, error)
	// FindByHostname 按主机名（不区分大小写）找资产，优先返回手工录入的那条；不存在 ErrNotFound。
	FindByHostname(ctx context.Context, projectID, hostname string) (Asset, error)
	// ListByDomain 返回某个域下由目录同步建出的全部资产（同步对账用；不含标签与探测）。
	// 域被删除后资产的 domain_id 变空、domain_name 保留；domainName 非空时一并返回这些「孤儿」，
	// 这样同一个域被重新添加（新 ID）后，同步按 GUID 认领它们而不是再新建一份。
	ListByDomain(ctx context.Context, projectID, domainID, domainName string) ([]Asset, error)
	List(ctx context.Context, projectID string, f AssetFilter, s AssetSort, p Page) ([]Asset, int, error)
	// ListAfter 按 (主机名 NOCASE, id) 升序做 keyset 分页（导出用）：after 为 nil 取第一页，
	// 否则取排在游标之后的 limit 行。不用 OFFSET，遍历期间增删不会造成重复或错位。
	ListAfter(ctx context.Context, projectID string, f AssetFilter, after *AssetCursor, limit int) ([]Asset, error)
	// Groups 返回分组视图：by 为 domain | ou | os | tag。
	Groups(ctx context.Context, projectID string, f AssetFilter, by string) ([]AssetGroup, error)
	// Delete 删除资产（连带标签、收藏、探测）；业务层只对手工录入的设备开放。
	Delete(ctx context.Context, projectID, id string) error

	// SetTags 整体替换标签（已规范化、去重）；SetNote/SetFavorite 同理。资产不存在返回 ErrNotFound。
	SetTags(ctx context.Context, projectID, id string, tags []string) error
	SetNote(ctx context.Context, projectID, id, note string, at time.Time) error
	SetFavorite(ctx context.Context, projectID, id string, fav bool, at time.Time) error

	// AppendProbe 追加一条探测结果（#25）；LatestProbe 返回该资产最近一条，没有返回 ErrNotFound。
	AppendProbe(ctx context.Context, p AssetProbe) error
	LatestProbe(ctx context.Context, projectID, assetID string) (AssetProbe, error)

	GetSyncState(ctx context.Context, projectID, domainID string) (AssetSyncState, error) // 没有返回 ErrNotFound
	PutSyncState(ctx context.Context, s AssetSyncState) error
}
