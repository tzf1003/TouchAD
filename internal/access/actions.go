package access

// Risk 是动作风险等级。
type Risk string

// 风险等级。
const (
	RiskLow    Risk = "low"
	RiskMedium Risk = "medium"
	RiskHigh   Risk = "high"
)

func (r Risk) rank() int {
	switch r {
	case RiskHigh:
		return 3
	case RiskMedium:
		return 2
	default:
		return 1
	}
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
	// ExemptGlobalReadOnly 不受全局只读约束（仅 access.set_read_only：否则一旦开启就无法关闭）。
	ExemptGlobalReadOnly bool
	MinRisk              Risk
	// AuditAllowed：允许时是否写审计。纯读取（列表/查询）为 false 以免淹没审计；拒绝一律写审计。
	AuditAllowed bool
}

// Phase 1 的动作（后续 Phase 在各自的 issue 里注册新动作）。
const (
	ActDomainRead       = "domain.read"
	ActDomainCreate     = "domain.create"
	ActDomainUpdate     = "domain.update"
	ActDomainDelete     = "domain.delete"
	ActDomainTest       = "domain.test"
	ActCredentialRead   = "credential.read"
	ActCredentialCreate = "credential.create"
	ActCredentialUpdate = "credential.update"
	ActCredentialDelete = "credential.delete"
	ActSettingsRead     = "settings.read"
	ActSettingsUpdate   = "settings.update"
	ActAuditRead        = "audit.read"
	ActAuditVerify      = "audit.verify"
	ActSetReadOnly      = "access.set_read_only"
)

// DefaultActions 是 P1 的动作注册表。
func DefaultActions() map[string]ActionSpec {
	return map[string]ActionSpec{
		ActDomainRead:       {MinRisk: RiskLow},
		ActDomainCreate:     {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDomainUpdate:     {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActDomainDelete:     {Write: true, MinRisk: RiskMedium, AuditAllowed: true},
		ActDomainTest:       {MinRisk: RiskLow, AuditAllowed: true}, // 连接测试：拨号但不改目标，记审计
		ActCredentialRead:   {MinRisk: RiskLow},
		ActCredentialCreate: {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActCredentialUpdate: {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActCredentialDelete: {Write: true, MinRisk: RiskMedium, AuditAllowed: true},
		ActSettingsRead:     {MinRisk: RiskLow},
		ActSettingsUpdate:   {Write: true, MinRisk: RiskLow, AuditAllowed: true},
		ActAuditRead:        {MinRisk: RiskLow},
		ActAuditVerify:      {MinRisk: RiskLow, AuditAllowed: true},
		// 关闭只读由调用方把 Risk 设为 high（开启只读是收紧，低风险）。
		ActSetReadOnly: {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true},
	}
}
