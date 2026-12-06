package access

// Risk 是动作风险等级。
type Risk string

// 风险等级。
const (
	// RiskLow 是普通动作（含普通写）：经 Guard 判定与审计，但不弹确认框。
	RiskLow Risk = "low"
	// RiskHigh 是高风险动作：须 Go 侧原生确认框确认（负责人决定：风险只分这两级，没有「中」；
	// 每个动作属于哪一级由注册表的 MinRisk 或调用方按内容升级决定）。
	RiskHigh Risk = "high"
)

func (r Risk) rank() int {
	if r == RiskHigh {
		return 2
	}
	return 1
}

func maxRisk(a, b Risk) Risk {
	if b.rank() > a.rank() {
		return b
	}
	if a == "" {
		return RiskLow
	}
	return a
}

// ActionSpec 描述一个已注册动作。未注册的动作一律拒绝（fail closed）。
type ActionSpec struct {
	Write bool // 写类：受只读模式约束
	// Target 为 true 表示改变目标环境（目录、远程设备）；域级只读只约束 Target 动作，
	// 否则「关闭某域的只读」这类配置操作自己会被自己锁死。
	Target bool
	// ExemptGlobalReadOnly 不受全局只读约束：开关只读自身（否则一旦开启就无法关闭），
	// 以及只改本机界面偏好的 settings.update（切换语言/主题不应要求先开写模式；照样写审计）。
	// 资产台账本地写入（asset.write/sync/import：标签、备注、收藏、手工设备、目录同步结果）同属此类：
	// 只改本机数据库、不改目标环境，仍受 RBAC 并写两段式审计（ARCHITECTURE §3.1）。
	ExemptGlobalReadOnly bool
	MinRisk              Risk
	// AuditAllowed：允许时是否写审计。纯读取（列表/查询）为 false 以免淹没审计；拒绝一律写审计。
	AuditAllowed bool
	// Dial 表示该动作由 Guard 放行目录拨号：地址与名字只能经 Grant 的 AuthorizeDomainDial 取得（§3.3）。
	// 只有目录连接与域测试设置它；业务代码不得自行解析主机名或拨号。
	Dial bool
	// Remote 表示该动作是对资产的远程操作：会向目标设备发包。Guard 要求 TargetType 为 TargetAsset 且资产在授权清单内
	// （范围检查，§3.2）；AuthorizeDomainDial 拒绝它。逐动作显式声明，不按动作名推断。
	// 漏标的后果是拨不出去（§3.1）：拨号地址只能经 AuthorizeDial 取得，而它只接受 Remote 动作的 Grant。
	Remote bool
}

// Phase 1 的动作（后续 Phase 在各自的 issue 里注册新动作）。
const (
	ActDomainRead   = "domain.read"
	ActDomainCreate = "domain.create"
	ActDomainUpdate = "domain.update"
	ActDomainDelete = "domain.delete"
	ActDomainTest   = "domain.test"
	// 固定/替换/移除域控证书公钥（ARCHITECTURE.md §6.1）：高风险，原生确认，两段式审计（含新旧指纹）。
	ActDomainTLSPin = "domain.tls_pin"
	// 同一把密钥换发新证书后自动刷新已记录的证书信息：不改变信任（公钥未变），只写审计；不受全局只读约束。
	ActDomainTLSPinRefresh = "domain.tls_pin_refresh"
	ActCredentialRead      = "credential.read"
	ActCredentialCreate    = "credential.create"
	ActCredentialUpdate    = "credential.update"
	ActCredentialDelete    = "credential.delete"
	ActSettingsRead        = "settings.read"
	ActSettingsUpdate      = "settings.update"
	ActAuditRead           = "audit.read"
	ActAuditVerify         = "audit.verify"
	// 只读开关拆成两个动作，风险等级由注册表决定，而不是由调用方传入（调用方漏传就会绕过原生确认）。
	ActEnableReadOnly  = "access.enable_read_only"  // 收紧：低风险
	ActDisableReadOnly = "access.disable_read_only" // 放开：高风险，须原生确认
	// 「审批人须不同于发起人」同理（不复用只读动作名，审计里要能区分）。
	ActEnableDistinctApprover  = "access.enable_distinct_approver"
	ActDisableDistinctApprover = "access.disable_distinct_approver"
	// 「以只读启动」（默认开）：开启=收紧（低风险），关闭=放松（高风险，须原生确认）。
	ActEnableStartReadOnly  = "access.enable_start_read_only"
	ActDisableStartReadOnly = "access.disable_start_read_only"
	// ActSystemOpenExternal 在系统浏览器中打开 http(s) 外部链接（如终端输出里的 OSC 8 超链接）：
	// 链接可能来自目标设备、不可信，因此属于高风险动作，须由 Go 侧原生确认框展示完整地址后确认，并写入审计。
	// 打开浏览器不修改目录或远程设备，故不设 Write（只读模式下也可打开经操作员确认的链接）。
	ActSystemOpenExternal = "system.open_external"
)

// Phase 2 的动作：目录读取（#15）。
const (
	// ActDirectoryConnect 建立（或重建）到目录的连接：拨号并绑定，记审计。
	ActDirectoryConnect = "directory.connect"
	// ActDirectoryRead 目录读取（树、条目、搜索、架构）：低风险，允许时不逐条审计（以免淹没审计），拒绝一律审计。
	// 读到的敏感属性值一律被屏蔽，不经此动作返回。
	ActDirectoryRead = "directory.read"
	// ActDirectoryReadSensitive 显式请求或过滤敏感属性的读取：低风险但允许时也写审计（只记属性名；值一律被屏蔽）。
	ActDirectoryReadSensitive = "directory.read_sensitive"
	// ActDirectoryReadSecret 读取一个敏感属性（LAPS/BitLocker/gMSA 等）的明文值：高风险，须 Go 侧原生确认，审计只记 DN 与属性名。
	ActDirectoryReadSecret = "directory.read_secret"
	// ActDirectoryReadACL 读取对象的安全描述符（所有者、主组、DACL；不含 SACL）：低风险但属敏感读取，允许时写审计（只记 DN 与 ACE 数，不记描述符内容）。
	ActDirectoryReadACL = "directory.read_acl"
	// 保存查询（#16）：只改本机数据库里的查询定义（不含结果），不改目标环境，故不受全局只读约束；写操作照样审计。
	ActDirectoryQueryRead = "directory.query_read"
	ActDirectoryQuerySave = "directory.query_save"
	ActDirectoryQueryDrop = "directory.query_delete"

	// 目录写操作（#17）：均为写类且改变目标环境，受全局只读、域只读约束；默认低风险（普通写，不弹框），
	// 由调用方按内容升级为高风险（删除含子树、移动 OU、改 userAccountControl、改特权组成员、adminCount、安全描述符、
	// 写敏感属性等）后走 Go 侧原生确认。MCP 来源的高风险写一律拒绝，不弹框。
	ActDirectoryAdd    = "directory.add"
	ActDirectoryModify = "directory.modify"
	ActDirectoryDelete = "directory.delete"
	ActDirectoryMove   = "directory.move"
	ActDirectoryRename = "directory.rename"

	// 口令类写入（#18）：只能经专门流程（unicodePwd，仅 LDAPS/StartTLS 等已加密连接），永远是高风险并走原生确认；
	// 通用属性写入不接受口令类属性。重置 = 管理员 Replace；修改 = 已知旧口令的 Delete+Add。审计与确认框里不含口令。
	ActDirectoryResetPassword  = "directory.reset_password"
	ActDirectoryChangePassword = "directory.change_password"
)

// 资产台账（#24）：台账只存在本机数据库里，同步只读目录，导入导出只读写本地文件，都不改变目标环境，
// 故写类动作不受全局只读约束（与保存查询同理），但一律审计。探测（#25）有自己的动作，不在这里。
const (
	ActAssetRead   = "asset.read"   // 列表、详情、分组、范围预览
	ActAssetWrite  = "asset.write"  // 手工录入/编辑/删除设备，标签、备注、收藏
	ActAssetSync   = "asset.sync"   // 从目录同步计算机对象（读目录 + 写台账）
	ActAssetImport = "asset.import" // CSV 导入（预览不写库，只提交时审计）
	ActAssetExport = "asset.export" // 导出 CSV/JSON
)

// 授权清单（#26）。放宽与收紧分开：放宽（把设备放进远程管理范围）是高风险且受只读约束；
// 收紧（撤销授权、关闭域闸门）不受只读约束、不弹原生框，但照样写审计（设计 P3-4 §4.1、T4）。
const (
	ActAssetAuthorize   = "asset.authorize"   // 放宽：授权设备、新增允许规则、删除排除规则、打开域闸门
	ActAssetDeauthorize = "asset.deauthorize" // 收紧：撤销授权、新增排除规则、删除允许规则、关闭域闸门
)

// 在线探测（#25）。探测只拨号到 AuthorizeDial 放行的地址、做握手识别、不发送凭据，因此不改变目标，
// 不受全局只读约束（与 remote.connect 同理）。定时与手动是两个动作，记录量不同（见 ActAssetProbeScheduled）。
const (
	ActAssetProbe          = "asset.probe"           // 手工探测一台或多台授权设备：允许与拒绝都写审计
	ActAssetProbeScheduled = "asset.probe_scheduled" // 定时探测：允许时不写审计（每轮几十台设备会淹没审计）；拒绝仍然必记
	ActAssetProbeConfig    = "asset.probe_config"    // 修改探测开关与间隔：只改本机数据库，豁免全局只读
)

// 设备远程连接配置（#26 PR-A3）：按资产保存协议、端口、WinRM 传输与证书校验选项、默认凭据。只改本机数据库，
// 不改目标环境，但保存/删除是写操作，只读模式下拒绝（不豁免全局只读）。读取不写审计；拒绝与放行都写审计。
const (
	ActDeviceConnRead   = "device.conn_read"
	ActDeviceConnWrite  = "device.conn_write"
	ActDeviceConnDelete = "device.conn_delete"
)

// TargetAsset 是远程动作与授权管理共用的 TargetType：TargetID 是资产 ID（设备 ID 即资产 ID）。
const TargetAsset = "asset"

// LDIF 导入导出（#19）。
const (
	// ActDirectoryImport 是一次 LDIF 导入批次的整体请求：写类、改变目标环境，注册表最低风险即高风险——
	// 须 Go 侧原生确认（显示记录数、操作分布、内容摘要与按风险项汇总的清单）。批次内每条记录仍各自经 Guard
	// 并写两段式审计；其中本应单独弹框的高风险记录由本批次的确认覆盖（Request.Covered）。
	ActDirectoryImport = "directory.import"
	// ActDirectoryExport 把目录内容导出到本机文件：读取类，允许时写审计（范围、条数、被排除的敏感属性名）。
	// 导出内容包含敏感属性值时由调用方升级为高风险（原生确认）。
	ActDirectoryExport = "directory.export"
)

// 远程管理（SSH，#28）。
const (
	// ActRemoteSSHConnect 建立一条 SSH 连接：拨号与认证但不改目标，不受只读模式约束；允许时写审计（目标、指纹、凭据 ID，无口令）。
	ActRemoteSSHConnect = "remote.ssh_connect"
	// ActRemoteSSHHostKeyTrust 首次连接时信任（固定）服务器主机密钥（TOFU）：高风险，原生确认框展示 SHA256 指纹，审计记录指纹。
	ActRemoteSSHHostKeyTrust = "remote.ssh_hostkey_trust"
	// ActRemoteSSHHostKeyReplace 显式替换已固定的主机密钥（服务器重装/换钥后的处置路径）：高风险，确认框同时展示新旧指纹。
	ActRemoteSSHHostKeyReplace = "remote.ssh_hostkey_replace"
	// ActRemoteSSHHostKeyForget 移除已固定的主机密钥（下次连接重新 TOFU）：高风险。
	ActRemoteSSHHostKeyForget = "remote.ssh_hostkey_forget"
	// ActRemoteExec 在远程设备上执行一次性命令；ActRemoteShell 打开交互式终端。二者对目标环境没有「只读」保证
	// （命令本身可以做任何事），故一律按写类、改变目标环境处理：受全局只读与写模式时限约束，经审计。
	ActRemoteExec  = "remote.exec"
	ActRemoteShell = "remote.shell"
)

// 远程管理（#27，WinRM）。连接/只读查询专用；命令执行复用上面的 ActRemoteExec，由服务层把请求风险提到高风险。
const (
	// ActRemoteConnect 建立（或重建）到设备的远程会话：拨号并认证，不执行命令，记审计。
	ActRemoteConnect = "remote.connect"
	// ActRemoteQuery 由 Go 侧内置功能发起的只读远程查询（如读取进程/服务列表）：低风险，每次都写审计（远程操作不省略）。
	ActRemoteQuery = "remote.query"
	// ActRemoteProcessKill 结束远端进程（#31）：高风险，原生确认框展示进程名、PID 与启动时间；受保护进程在确认框前拒绝。
	ActRemoteProcessKill = "remote.process_kill"
	// ActRemoteServiceControl 启动、停止或重启远端服务（#31）：高风险，启动也需确认；受保护服务的停止与重启在确认框前拒绝。
	ActRemoteServiceControl = "remote.service_control"
	// ActRemoteServiceStartType 修改远端服务的启动类型（automatic、manual、disabled，#31）：高风险。
	ActRemoteServiceStartType = "remote.service_start_type"
)

// DefaultActions 是 P1 的动作注册表。
func DefaultActions() map[string]ActionSpec {
	return map[string]ActionSpec{
		ActDomainRead:          {MinRisk: RiskLow},
		ActDomainCreate:        {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDomainUpdate:        {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDomainDelete:        {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDomainTest:          {MinRisk: RiskLow, AuditAllowed: true, Dial: true}, // 连接测试：拨号但不改目标，记审计
		ActDomainTLSPin:        {Write: true, MinRisk: RiskHigh, AuditAllowed: true},
		ActDomainTLSPinRefresh: {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		// SSH 远程（#28）：连接不改目标；主机密钥的固定/替换/移除是高风险。exec/shell 是写类，受全局只读与写模式时限约束，
		// 但不受域级只读约束（T11）：域级只读只管目录写入，远程执行的范围由授权清单决定，不设 Target。
		ActRemoteSSHConnect:        {MinRisk: RiskLow, AuditAllowed: true, Remote: true},
		ActRemoteSSHHostKeyTrust:   {Write: true, MinRisk: RiskHigh, AuditAllowed: true},
		ActRemoteSSHHostKeyReplace: {Write: true, MinRisk: RiskHigh, AuditAllowed: true},
		ActRemoteSSHHostKeyForget:  {Write: true, MinRisk: RiskHigh, AuditAllowed: true},
		ActRemoteExec:              {Write: true, MinRisk: RiskLow, AuditAllowed: true, Remote: true},
		ActRemoteShell:             {Write: true, MinRisk: RiskLow, AuditAllowed: true, Remote: true},
		ActCredentialRead:          {MinRisk: RiskLow},
		ActCredentialCreate:        {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActCredentialUpdate:        {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActCredentialDelete:        {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActSettingsRead:            {MinRisk: RiskLow},
		// 白名单只含界面偏好（internal/service/settings），不含任何安全开关，故不受全局只读约束。
		ActSettingsUpdate:  {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		ActAuditRead:       {MinRisk: RiskLow},
		ActAuditVerify:     {MinRisk: RiskLow, AuditAllowed: true},
		ActEnableReadOnly:  {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDisableReadOnly: {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskHigh, AuditAllowed: true},
		// 审批约束的开关：收紧低风险，放松高风险；不受全局只读约束（否则只读下无法收紧）。
		ActEnableDistinctApprover:  {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDisableDistinctApprover: {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskHigh, AuditAllowed: true},
		ActEnableStartReadOnly:     {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDisableStartReadOnly:    {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskHigh, AuditAllowed: true},
		ActSystemOpenExternal:      {MinRisk: RiskHigh, AuditAllowed: true},
		// 目录读取：只读，不受只读模式约束，不改目标环境。
		ActDirectoryConnect:       {MinRisk: RiskLow, AuditAllowed: true, Dial: true},
		ActDirectoryRead:          {MinRisk: RiskLow},
		ActDirectoryReadSensitive: {MinRisk: RiskLow, AuditAllowed: true},
		ActDirectoryReadSecret:    {MinRisk: RiskHigh, AuditAllowed: true},
		ActDirectoryReadACL:       {MinRisk: RiskLow, AuditAllowed: true},
		ActDirectoryQueryRead:     {MinRisk: RiskLow},
		ActDirectoryQuerySave:     {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDirectoryQueryDrop:     {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		// 资产台账：只改本机数据库。
		ActAssetRead:   {MinRisk: RiskLow},
		ActAssetWrite:  {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		ActAssetSync:   {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		ActAssetImport: {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		ActAssetExport: {MinRisk: RiskLow, AuditAllowed: true},
		// 授权清单：放宽受只读约束且高风险（两级原生确认）；收紧豁免只读、低风险（页面内确认）。
		ActAssetAuthorize:   {Write: true, MinRisk: RiskHigh, AuditAllowed: true},
		ActAssetDeauthorize: {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		// 在线探测（#25）：拨号但不改目标，见上方常量的说明。
		ActAssetProbe:          {MinRisk: RiskLow, AuditAllowed: true, Remote: true},
		ActAssetProbeScheduled: {MinRisk: RiskLow, AuditAllowed: false, Remote: true},
		ActAssetProbeConfig:    {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
		// 设备远程连接配置：保存里「跳过证书校验」由服务层按内容提为高风险（原生确认）。
		ActDeviceConnRead:   {MinRisk: RiskLow},
		ActDeviceConnWrite:  {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDeviceConnDelete: {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		// 目录写：写类 + 改变目标；风险由调用方按内容升级。
		ActDirectoryAdd:    {Write: true, Target: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDirectoryModify: {Write: true, Target: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDirectoryDelete: {Write: true, Target: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDirectoryMove:   {Write: true, Target: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDirectoryRename: {Write: true, Target: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDirectoryImport: {Write: true, Target: true, MinRisk: RiskHigh, AuditAllowed: true},
		ActDirectoryExport: {MinRisk: RiskLow, AuditAllowed: true},
		// 远程管理（WinRM）：连接与只读查询不受只读模式约束；remote.exec 的注册在上面（与 SSH 共用，MinRisk 低），WinRM 服务层对每条命令把请求风险提到高风险。
		ActRemoteConnect: {MinRisk: RiskLow, AuditAllowed: true, Remote: true},
		ActRemoteQuery:   {MinRisk: RiskLow, AuditAllowed: true, Remote: true},
		// 远程写操作（#31）：恒为高风险；只读模式在 Guard 上先拒绝（readOnlyDenial），零远程连接。
		ActRemoteProcessKill:      {Write: true, MinRisk: RiskHigh, AuditAllowed: true, Remote: true},
		ActRemoteServiceControl:   {Write: true, MinRisk: RiskHigh, AuditAllowed: true, Remote: true},
		ActRemoteServiceStartType: {Write: true, MinRisk: RiskHigh, AuditAllowed: true, Remote: true},
		// 口令：写类 + 改变目标 + 恒为高风险。
		ActDirectoryResetPassword:  {Write: true, Target: true, MinRisk: RiskHigh, AuditAllowed: true},
		ActDirectoryChangePassword: {Write: true, Target: true, MinRisk: RiskHigh, AuditAllowed: true},
	}
}
