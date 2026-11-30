package directory

// 信任关系、ACL 与 GPO 的只读视图类型（#20）。时间一律 RFC3339（UTC）；来自目录的字符串（名称、DN、SDDL、WQL 等）是目标环境数据，
// 界面按纯文本渲染、不翻译。

// Principal 是 ACL 里引用的主体（SID 及其解析结果）。解析不到时 Kind 为 "unresolved"，Name 为空——界面显示 SID 本身。
type Principal struct {
	SID  string `json:"sid"`
	Name string `json:"name,omitempty"` // sAMAccountName 或内建主体的规范名称
	DN   string `json:"dn,omitempty"`
	Kind string `json:"kind"` // wellknown | user | group | computer | foreign | other | unresolved
}

// RightBit 是访问掩码里置位的一项。
type RightBit struct {
	Name string `json:"name"`           // DS_READ_PROP 等
	Code string `json:"code,omitempty"` // SDDL 两字母代码
}

// GUIDRef 是 ACE 里对象类型 GUID 的解析结果。Kind：extended-right | validated-write | property-set | attribute | class | unknown。
type GUIDRef struct {
	GUID string `json:"guid"`
	Name string `json:"name,omitempty"`
	Kind string `json:"kind"`
}

// ACEInfo 是 DACL 里的一条访问控制项。
type ACEInfo struct {
	Index     int        `json:"index"` // 在 DACL 里的位置（从 0 起，即求值顺序）
	Type      string     `json:"type"`
	Allow     bool       `json:"allow"`
	Principal Principal  `json:"principal"`
	Mask      uint32     `json:"mask"`
	Rights    []RightBit `json:"rights"`
	// ObjectType 是对象型 ACE 限定的属性/属性集/扩展权限/验证写入/子对象类；InheritedObjectType 限定继承到哪个对象类。
	ObjectType          *GUIDRef `json:"objectType,omitempty"`
	InheritedObjectType *GUIDRef `json:"inheritedObjectType,omitempty"`
	Flags               []string `json:"flags"`
	// AppliesTo：this_only | this_containers | this_objects | this_all | children_containers | children_objects | children_all。
	AppliesTo   string `json:"appliesTo"`
	NoPropagate bool   `json:"noPropagate,omitempty"`
	Inherited   bool   `json:"inherited"`
	InheritOnly bool   `json:"inheritOnly,omitempty"`
	Callback    bool   `json:"callback,omitempty"` // 条件 ACE：本程序不求值条件表达式
	SDDL        string `json:"sddl"`
}

// ACLResult 是一个对象的安全描述符（所有者、主组、DACL；不含 SACL）。
type ACLResult struct {
	DN            string     `json:"dn"`
	Owner         *Principal `json:"owner,omitempty"`
	Group         *Principal `json:"group,omitempty"`
	DACLPresent   bool       `json:"daclPresent"`
	NullDACL      bool       `json:"nullDacl,omitempty"` // NULL DACL：任何人完全访问，与空 DACL（拒绝所有人）不同
	Protected     bool       `json:"protected"`          // 阻止继承父对象权限
	AutoInherited bool       `json:"autoInherited"`
	ACEs          []ACEInfo  `json:"aces"`
	ACETotal      int        `json:"aceTotal"`
	Truncated     bool       `json:"truncated,omitempty"`
	SDDL          string     `json:"sddl"`
	// Unresolved 是没能解析出名称的 SID 个数（含查询失败）；Warnings 是可读的原因。
	Unresolved int      `json:"unresolved"`
	Warnings   []string `json:"warnings,omitempty"`
}

// Trust 是一个 trustedDomain 对象。不读取也不返回 trustAuthIncoming/Outgoing（信任口令）。
type Trust struct {
	DN        string `json:"dn"`
	Partner   string `json:"partner"` // trustPartner（DNS 名）
	FlatName  string `json:"flatName,omitempty"`
	SID       string `json:"sid,omitempty"`
	Direction int    `json:"direction"`
	// DirectionName：disabled | inbound | outbound | bidirectional。inbound = 对方域信任本域（本域用户可访问对方资源方向相反，见界面文案）。
	DirectionName  string   `json:"directionName"`
	Type           int      `json:"type"`
	TypeName       string   `json:"typeName"` // downlevel | uplevel | mit | dce | aad | unknown
	Attributes     uint32   `json:"attributes"`
	AttributeFlags []string `json:"attributeFlags"`
	// Kind：forest | within_forest | external | realm | aad | unknown。
	Kind       string `json:"kind"`
	Transitive bool   `json:"transitive"`
	// SIDFilter：on | off | n/a。外部信任看 QUARANTINED_DOMAIN 位；林信任在林边界默认筛选（TREAT_AS_EXTERNAL 时按外部规则）；其余类型不适用。
	SIDFilter               string `json:"sidFilter"`
	SelectiveAuth           bool   `json:"selectiveAuth"`
	AuthTargetValidationOff bool   `json:"authTargetValidationOff,omitempty"` // DISABLE_AUTH_TARGET_VALIDATION（0x1000）
	Created                 string `json:"created,omitempty"`
	Changed                 string `json:"changed,omitempty"`
}

// TrustResult 是信任关系列表。
type TrustResult struct {
	Domain string  `json:"domain"` // 本域的默认命名上下文
	Trusts []Trust `json:"trusts"`
}

// WMIFilter 是 GPO 引用的 WMI 过滤器。
type WMIFilter struct {
	ID          string `json:"id"` // {GUID}
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Query       string `json:"query,omitempty"` // msWMI-Parm2 原文（WQL），纯文本
	Found       bool   `json:"found"`
}

// GPOLinkRef 是某个 GPO 的一处链接（从 GPO 角度看）。
type GPOLinkRef struct {
	TargetDN   string `json:"targetDn"`
	TargetKind string `json:"targetKind"` // domain | ou | site | other
	TargetName string `json:"targetName,omitempty"`
	Disabled   bool   `json:"disabled"`
	Enforced   bool   `json:"enforced"`
	// Order 是链接顺序（1 = 优先级最高，与组策略管理控制台一致）；Index 是该链接在 gPLink 字符串里的位置（从 0 起）。
	Order int `json:"order"`
	Index int `json:"index"`
}

// GPO 是一个 groupPolicyContainer。不读 SYSVOL：版本号取自目录里的 versionNumber（SYSVOL 里的 GPT.INI 可能与之不一致，本视图不比较）。
type GPO struct {
	DN                   string       `json:"dn"`
	ID                   string       `json:"id"` // {GUID}
	DisplayName          string       `json:"displayName"`
	FileSysPath          string       `json:"fileSysPath,omitempty"`
	VersionNumber        int64        `json:"versionNumber"`
	UserVersion          int          `json:"userVersion"`
	ComputerVersion      int          `json:"computerVersion"`
	Flags                int          `json:"flags"`
	UserEnabled          bool         `json:"userEnabled"`
	ComputerEnabled      bool         `json:"computerEnabled"`
	FunctionalityVersion int          `json:"functionalityVersion,omitempty"`
	WMIFilter            *WMIFilter   `json:"wmiFilter,omitempty"`
	Created              string       `json:"created,omitempty"`
	Changed              string       `json:"changed,omitempty"`
	Links                []GPOLinkRef `json:"links"`
}

// GPOLink 是链接容器上的一项（从容器角度看）。GPOID 对应不到本域任何 GPO 时 Dangling 为 true（指向其他域的见 OtherDomain）。
type GPOLink struct {
	GPOID    string `json:"gpoId"`
	GPOName  string `json:"gpoName,omitempty"`
	Disabled bool   `json:"disabled"`
	Enforced bool   `json:"enforced"`
	Order    int    `json:"order"`
	Index    int    `json:"index"`
	Dangling bool   `json:"dangling,omitempty"`
	// OtherDomain：链接指向其他域的策略容器（GPO 不在本域，读不到其内容）。此时不按 GUID 与本域 GPO 匹配，也不算悬空。
	OtherDomain bool   `json:"otherDomain,omitempty"`
	DomainDN    string `json:"domainDn,omitempty"`
}

// GPOTarget 是带 gPLink 的容器（域根、OU、站点）。
type GPOTarget struct {
	DN               string    `json:"dn"`
	Name             string    `json:"name"`
	Kind             string    `json:"kind"`
	BlockInheritance bool      `json:"blockInheritance"` // gPOptions 的 GPO_BLOCK_INHERITANCE 位
	Links            []GPOLink `json:"links"`
}

// GPOResult 是组策略的只读视图。
type GPOResult struct {
	GPOs      []GPO       `json:"gpos"`
	Targets   []GPOTarget `json:"targets"`
	Truncated bool        `json:"truncated,omitempty"`
	Warnings  []string    `json:"warnings,omitempty"`
}
