package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/store"
)

// SettingReadOnly 是全局只读开关的键（保留前缀，通用设置接口读写不了）。
// 只能由 Guard.SetReadOnly 写入；通用 SettingsService 的键白名单不含它（防止绕过 Guard 关闭只读）。
const SettingReadOnly = "sec.read_only"

// 写模式限时（负责人决定）：默认只读；开启写模式后到期自动回只读，不依赖定时器——
// 每次判定都按 SettingWriteUntil 与当前时间计算，定时器（ExpireWriteMode）只负责补写一条审计。
const (
	SettingWriteUntil       = "sec.write_until"       // RFC3339：写模式截止时间
	SettingDistinctApprover = "sec.distinct_approver" // 审批人须不同于发起人（单人模式默认关）
	// SettingStartReadOnly：启动时丢弃尚未到期的写模式、一律以只读启动（负责人决定：默认开）。
	// 只能经 Guard.SetStartReadOnly 修改（关闭它是高风险动作）；缺失或损坏一律按「开」处理（fail closed）。
	SettingStartReadOnly = "sec.start_read_only"

	DefaultWriteWindow = 45 * time.Minute
	MinWriteWindow     = time.Minute
	MaxWriteWindow     = 8 * time.Hour
)

// Request 是一次授权请求（最终形态，见 ARCHITECTURE.md §3.1）。
type Request struct {
	Actor      Actor
	Action     string
	ProjectID  string // 空取默认项目
	DomainID   string
	TargetType string
	TargetID   string
	TargetHost string
	TargetDN   string
	Risk       Risk // 调用方声明的风险；与注册表的最低风险取较高者
	// Summary 展示在确认对话框里的一行说明（须自带上下文，如「删除域 lab」）。
	// 高风险确认由 Guard 自己通过 Confirmer（Go 侧原生对话框）完成，不签发任何可由页面持有的凭证（§3.1）。
	Summary string
	// SummaryEN 是 Summary 的英文版，供英文界面的原生确认框使用；为空则回退到 Summary。审计仍记录中文 Summary。
	SummaryEN string
	// Risks / RisksEN 是这次动作带来的安全降级或风险项（逐条一句话，中英各一份，条数一致）。
	// 确认框把它们逐条完整列在正文里，不与 Summary 一起截断：操作员必须看到自己确认的每一个风险项。
	// RisksEN 缺失或条数不一致时，英文界面回退显示中文 Risks（宁可语言不对，也不少一条）。
	Risks   []string
	RisksEN []string
	// Targets 是受影响目标的清单（对话框显示数量与前若干项）；Digest 是内容摘要（如变更内容的 SHA-256），
	// 供操作员与页面里显示的摘要核对。二者由 Go 侧业务代码生成，不来自页面。
	Targets []string
	// TargetsTotal 是目标总数（>= len(Targets)）；批量动作只列出一部分 DN 时用它在确认框里写明真实总数。0 表示等于 len(Targets)。
	TargetsTotal int
	Digest       string
	// Plaintext 表示这次请求会在未加密的连接上发送凭据（简单绑定口令，或 Kerberos 取票）。
	// PlaintextAllowed 是该域的「允许明文绑定」开关。Plaintext 且未允许 → Guard 直接拒绝；
	// 允许时风险一律提升为 high（须原生确认，且审计 risk=high）。ldapx 在协议层还会再拒绝一次（纵深防御）。
	Plaintext        bool
	PlaintextAllowed bool
	// Covered 让一个高风险请求由「已经过原生确认的批次请求」覆盖：不再单独弹框，但仍照常判定只读、策略与审计，
	// 并在判定记录里写明所属批次。只有 Go 侧业务代码能构造（Grant 不可由页面持有）；要求被覆盖的批次是
	// ActDirectoryImport、已确认、尚未结束，且发起者与域相同——否则拒绝（fail closed）。
	Covered *Grant
	// Reconfirm 非空表示这个高风险动作须经「两级」原生确认：第一级是常规确认框（Summary/Risks/Targets），
	// 第一级通过后再弹第二级（用 Reconfirm 里的文案），两级都通过才继续。#87：LDIF 导入写口令的批次用它，
	// 第二级专门提示「不可撤销」。只对没有 Covered 的请求生效；任一级被取消即拒绝。
	Reconfirm *Reconfirm
	// DialDraft 是尚未保存的域配置（域测试草稿）。仅在 DomainID 为空时用于拨号判定：Guard 在 Check 时固定它的服务器与
	// KDC 名字并写入判定记录。已保存的域（DomainID 非空）一律读存储，忽略此字段（§3.3）。
	DialDraft *store.Domain
	// Detail 写入审计（会脱敏）。
	Detail any
}

// Reconfirm 是第二级确认框的内容（字段含义同 Request 的同名字段）。
type Reconfirm struct {
	Summary, SummaryEN string
	Risks, RisksEN     []string
	Targets            []string
	TargetsTotal       int
}

// CodePlaintextRefused 是明文绑定被拒绝的错误码（与 ldapx 的诊断码一致，页面可用同一份文案）。
const CodePlaintextRefused = "ldap.bind.plaintext_refused"

// ConfirmRequest 是交给 Confirmer 的确认请求。
type ConfirmRequest struct {
	Actor   Actor
	Action  string
	Risk    Risk
	Summary string
	// SummaryEN 为空表示调用方没有提供英文版，确认框回退显示 Summary。
	SummaryEN string
	// Risks / RisksEN 见 Request：确认框必须完整列出，不得截断。
	Risks   []string
	RisksEN []string
	Targets []string
	// TargetsTotal 见 Request：0 表示等于 len(Targets)。
	TargetsTotal int
	Digest       string
	// Stage / Stages 表示两级确认里的第几级（0/0 或 1/1 是普通的单级确认）。
	Stage, Stages int
}

// Confirmer 在 Go 侧向操作员确认高风险动作（实现：原生对话框）。
// 返回 (false, nil) 表示操作员拒绝。
type Confirmer interface {
	Confirm(ctx context.Context, req ConfirmRequest) (bool, error)
}

// DeniedError 是拒绝错误：Reason 可直接展示给用户。
type DeniedError struct {
	Action string
	Code   string // access.read_only | access.write_expired | access.domain_read_only | access.unknown_action | access.confirm_required | access.confirm_declined | access.confirm_busy | access.confirm_rate_limited | access.actor | access.policy
	Reason string
}

func (e *DeniedError) Error() string   { return "access: " + e.Reason }
func (e *DeniedError) Is(t error) bool { return t == ErrDenied }

// ErrorCode / UserMessage 供 ipc 统一编码为 AppError。
func (e *DeniedError) ErrorCode() string   { return e.Code }
func (e *DeniedError) UserMessage() string { return e.Reason }
func (e *DeniedError) ErrorStage() string  { return "access" }
func (e *DeniedError) ErrorHint() string   { return "" }
func (e *DeniedError) IsRetryable() bool   { return false }

// Policy 是范围与 RBAC 的判定点。P1 只有「默认项目内全部允许」的显式实现；
// P3（#26）加授权白名单，P5 加 RBAC 与项目隔离。
type Policy interface {
	Allow(req Request, spec ActionSpec) (ok bool, reason string)
}

// AllowDefaultProject 是 P1 的显式策略：仅默认项目内的请求被允许。
type AllowDefaultProject struct{}

// Allow 实现 Policy。
func (AllowDefaultProject) Allow(req Request, _ ActionSpec) (bool, string) {
	if req.ProjectID != store.DefaultProjectID {
		return false, "Phase 1 只支持默认项目"
	}
	return true, ""
}

// Guard 是统一授权入口。业务代码不得绕过。
type Guard struct {
	st        store.Store
	rec       *audit.Recorder
	actions   map[string]ActionSpec
	policy    Policy
	confirmer Confirmer
	resolver  Resolver // 名字解析器（SetResolver 注入；nil 时用 net.DefaultResolver）

	mu sync.RWMutex // 保护 confirmer 与 resolver（启动后由 platform 注入）

	// 同一 Action 的原生确认框同时只允许一个，被拒绝后有冷却期：
	// 防止被注入的页面反复调用高风险方法，用连环弹窗刷屏、磨掉操作员的警惕（#50 复审）。
	cmu      sync.Mutex
	pending  map[string]bool
	cooldown map[string]time.Time
	now      func() time.Time
}

// DeclineCooldown 是操作员取消某个高风险动作后，同一动作再次弹出确认框前必须等待的时间。
const DeclineCooldown = 3 * time.Second

type confirmSlot struct {
	g      *Guard
	action string
}

// acquireConfirm 占用 action 的确认框名额；已有框在显示或处于冷却期时返回拒绝原因。
func (g *Guard) acquireConfirm(action string) (*confirmSlot, string, string) {
	g.cmu.Lock()
	defer g.cmu.Unlock()
	if g.pending[action] {
		return nil, "access.confirm_busy", "已有一个相同操作的确认框正在等待操作员处理"
	}
	if until, ok := g.cooldown[action]; ok && g.now().Before(until) {
		return nil, "access.confirm_rate_limited", "操作员刚刚取消了该操作，请稍后再试"
	}
	g.pending[action] = true
	return &confirmSlot{g: g, action: action}, "", ""
}

// release 归还名额；操作员取消（或出错）后进入冷却。
func (s *confirmSlot) release(approved bool, err error) {
	s.g.cmu.Lock()
	defer s.g.cmu.Unlock()
	delete(s.g.pending, s.action)
	if err != nil || !approved {
		s.g.cooldown[s.action] = s.g.now().Add(DeclineCooldown)
	} else {
		delete(s.g.cooldown, s.action)
	}
}

// NewGuard 构造 Guard。policy 为空时用 AllowDefaultProject；actions 为空时用 DefaultActions。
func NewGuard(st store.Store, rec *audit.Recorder, policy Policy, actions map[string]ActionSpec) *Guard {
	if policy == nil {
		policy = AllowDefaultProject{}
	}
	if actions == nil {
		actions = DefaultActions()
	}
	return &Guard{st: st, rec: rec, actions: actions, policy: policy, pending: map[string]bool{}, cooldown: map[string]time.Time{}, now: time.Now}
}

// SetConfirmer 注入确认器。未注入时所有高风险动作被拒绝（fail closed）。
// SetClock 替换 Guard 的时钟（仅供测试推进「取消冷却」，生产代码不要调用）。
func (g *Guard) SetClock(now func() time.Time) { g.now = now }

func (g *Guard) SetConfirmer(c Confirmer) {
	g.mu.Lock()
	g.confirmer = c
	g.mu.Unlock()
}

func (g *Guard) getConfirmer() Confirmer {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.confirmer
}

// Grant 是一次被允许的请求。动作执行完成后必须调用 Done，写入结果记录。
type Grant struct {
	g         *Guard
	req       Request
	requestID string
	started   time.Time
	risk      Risk
	audited   bool
	once      sync.Once
	confirmed bool          // 已经过原生确认（只在 check 里、返回前写入）
	finished  atomic.Bool   // Done 已调用
	dial      *dialSnapshot // 拨号输入快照（仅 Dial 动作；check 中固定，AuthorizeDomainDial 只读它）
	// 远程动作（Remote）的范围判定结果：拨号名字与命中的规则只在 check 与确认后的再判定里写入。
	dialHost  string
	scopeRule *store.HostScope
}

// DialHost 返回远程 Grant 的拨号名字（FQDN、或域内短名 + 域 DNS 名、或 IP；非远程动作为空）。
// 它由台账现状在 Check 里决定，调用方不能改写；连接器用它作 SSH/WinRM 的主机名与 SPN 来源。
func (gr *Grant) DialHost() string { return gr.dialHost }

// RequestID 返回关联判定与结果记录的请求 ID。
func (gr *Grant) RequestID() string { return gr.requestID }

// Finish 是 Done 的返回值版本：动作本身失败时原样返回 opErr；动作已成功但结果记录写不进审计时，
// 返回带说明的错误（动作已生效，调用方不应回滚，但不能把「审计缺口」静默吞掉）。
func (gr *Grant) Finish(ctx context.Context, opErr error, detail any) error {
	derr := gr.Done(ctx, opErr, detail)
	if opErr != nil {
		return opErr
	}
	if derr != nil {
		return &AuditOutcomeError{Cause: derr}
	}
	return nil
}

// CodeAuditOutcomeFailed：动作已经执行成功，但结果审计没能写入。调用方应把它当作「已生效 + 审计不完整」处理，
// 而不是「失败」：界面须明确告诉用户写入已执行，避免重复提交。
const CodeAuditOutcomeFailed = "access.audit_outcome_failed"

// AuditOutcomeError 是 Finish 在动作成功、结果审计写失败时返回的结构化错误。
type AuditOutcomeError struct{ Cause error }

func (e *AuditOutcomeError) Error() string {
	return fmt.Sprintf("access: 操作已生效，但结果记录写入审计失败: %v", e.Cause)
}
func (e *AuditOutcomeError) Unwrap() error     { return e.Cause }
func (e *AuditOutcomeError) ErrorCode() string { return CodeAuditOutcomeFailed }

// 以下方法让 *AuditOutcomeError 满足 ipc.Coded：其他直接返回 Finish 错误的调用路径也会被编码成
// access.audit_outcome_failed 而不是 internal。用户文案是固定句子，不带底层错误文本（可能含路径等细节）。
func (e *AuditOutcomeError) UserMessage() string {
	return "操作已执行，但结果审计没能写入（审计记录不完整）。请勿重复提交，并请管理员检查审计存储。"
}
func (e *AuditOutcomeError) ErrorStage() string { return "access" }
func (e *AuditOutcomeError) ErrorHint() string {
	return "重新载入核对结果，不要重复执行"
}
func (e *AuditOutcomeError) IsRetryable() bool { return false }

// Done 写结果记录（phase=outcome）：err==nil 记 ok，否则记 error（错误文本脱敏）。可多次调用，只记一次。
// 返回审计写入错误（调用方应记录日志，但不应因此回滚已完成的动作）。
func (gr *Grant) Done(ctx context.Context, err error, detail any) error {
	var werr error
	gr.finished.Store(true)
	gr.once.Do(func() {
		if !gr.audited {
			return
		}
		result := store.ResultOK
		d := map[string]any{}
		if m, ok := detail.(map[string]any); ok {
			for k, v := range m {
				d[k] = v
			}
		} else if detail != nil {
			d["detail"] = detail
		}
		if err != nil {
			result = store.ResultError
			if errors.Is(err, context.Canceled) {
				result = store.ResultCancelled
			}
			d["error"] = err.Error()
			var coded interface{ ErrorCode() string }
			if errors.As(err, &coded) {
				d["error_code"] = coded.ErrorCode()
			}
		}
		d["duration_ms"] = gr.g.now().Sub(gr.started).Milliseconds()
		_, werr = gr.g.rec.Append(ctx, gr.entry(store.PhaseOutcome, result, d))
	})
	return werr
}

func (gr *Grant) entry(phase, result string, detail any) audit.Entry {
	return audit.Entry{
		RequestID: gr.requestID, Phase: phase, Actor: string(gr.req.Actor), ProjectID: gr.req.ProjectID, Action: gr.req.Action,
		TargetType: gr.req.TargetType, TargetID: gr.req.TargetID, DomainID: gr.req.DomainID, Result: result, Risk: string(gr.risk), Detail: detail,
	}
}

// Check 执行 §3.1 的判定序列并写「判定记录」。允许时返回 Grant，拒绝时返回 *DeniedError（审计写入失败时也拒绝，fail closed）。
func (g *Guard) Check(ctx context.Context, req Request) (*Grant, error) {
	return g.check(ctx, req, false)
}

// Reject 由业务层在 Guard 之外发现「请求本身不应被执行」时调用（如 MCP 来源的搜索过滤器引用了敏感属性）：
// 写一条拒绝判定记录并返回 *DeniedError，与 Check 内部的拒绝同形。req.Action 必须是已注册动作。
func (g *Guard) Reject(ctx context.Context, req Request, code, reason string) error {
	if req.ProjectID == "" {
		req.ProjectID = store.DefaultProjectID
	}
	if !req.Actor.Valid() {
		req.Actor = "system"
	}
	spec := g.actions[req.Action]
	gr := &Grant{g: g, req: req, requestID: store.NewID(), started: g.now(), audited: true, risk: maxRisk(spec.MinRisk, req.Risk)}
	d := map[string]any{"code": code, "reason": reason}
	if req.Detail != nil {
		d["request"] = req.Detail
	}
	if _, err := g.rec.Append(ctx, gr.entry(store.PhaseDecision, store.ResultDenied, d)); err != nil {
		return fmt.Errorf("access: 拒绝记录写入审计失败: %w", err)
	}
	return &DeniedError{Action: req.Action, Code: code, Reason: reason}
}

// Refuse 与 Reject 相同，但把调用方已有的错误 cause 原样返回（保留它的 errs 码与文案），用于「请求在 Check 之前就
// 不成立，仍须留下拒绝记录」的场景。拒绝记录写不进审计时仍返回 cause，并附注审计缺口：调用方拿到的一定是错误。
func (g *Guard) Refuse(ctx context.Context, req Request, code string, cause error) error {
	var denied *DeniedError
	if err := g.Reject(ctx, req, code, cause.Error()); errors.As(err, &denied) {
		return cause
	}
	return fmt.Errorf("%w（另：拒绝记录写入审计失败）", cause)
}

// checkAllowingSelfApproval 仅用于「取消审批人约束」本身：要放松这条约束，只能由本人经原生确认框确认，
// 否则一旦开启就再也关不掉。
func (g *Guard) checkAllowingSelfApproval(ctx context.Context, req Request) (*Grant, error) {
	return g.check(ctx, req, true)
}

func (g *Guard) check(ctx context.Context, req Request, selfApprovalOK bool) (*Grant, error) {
	if req.ProjectID == "" {
		req.ProjectID = store.DefaultProjectID
	}
	gr := &Grant{g: g, req: req, requestID: store.NewID(), started: g.now()}
	spec, known := g.actions[req.Action]
	gr.risk = maxRisk(spec.MinRisk, req.Risk)
	gr.audited = spec.AuditAllowed

	deny := func(code, reason string) (*Grant, error) {
		gr.audited = true // 拒绝一律审计
		d := map[string]any{"code": code, "reason": reason}
		if req.Detail != nil {
			d["request"] = req.Detail
		}
		if _, err := g.rec.Append(ctx, gr.entry(store.PhaseDecision, store.ResultDenied, d)); err != nil {
			return nil, fmt.Errorf("access: 拒绝记录写入审计失败: %w", err)
		}
		return nil, &DeniedError{Action: req.Action, Code: code, Reason: reason}
	}

	if !req.Actor.Valid() {
		// Actor 非法时审计里不信任其内容。
		req.Actor = "system"
		gr.req.Actor = "system"
		return deny("access.actor", "调用者身份无效")
	}
	if !known {
		return deny("access.unknown_action", "未注册的操作："+req.Action)
	}

	// 1. 只读模式（确认框之后还会再判一次：确认框没有超时，挂着期间写模式可能已到期或被切回只读）
	readOnlyCode := func() (string, string, error) { return g.readOnlyDenial(ctx, spec, req.DomainID) }
	if code, reason, err := readOnlyCode(); err != nil {
		return nil, err
	} else if code != "" {
		return deny(code, reason)
	}
	// 1'. 授权范围（§3.2）：远程动作只能作用于授权清单内的资产；读取失败同样拒绝（fail closed）。
	// 目标主机名由台账现状决定，调用方传的 TargetHost 被覆盖。
	if spec.Remote {
		if req.TargetType != TargetAsset || req.TargetID == "" {
			return deny(CodeOutOfScope, "远程操作必须指定资产")
		}
		v, _, host, err := g.judgeAsset(ctx, req.ProjectID, req.TargetID)
		if err != nil {
			return deny(CodeOutOfScope, "读取授权清单失败，操作未执行")
		}
		if !v.Authorized {
			return deny(CodeOutOfScope, v.Reason)
		}
		req.TargetHost, gr.req.TargetHost = host, host
		gr.dialHost, gr.scopeRule = host, v.Rule
	}
	// 2、3. 范围与 RBAC
	if ok, reason := g.policy.Allow(req, spec); !ok {
		return deny("access.policy", reason)
	}
	if req.Plaintext {
		if !req.PlaintextAllowed {
			return deny(CodePlaintextRefused, "明文 LDAP 连接上默认不发送凭据：请改用 LDAPS 或 StartTLS（或在域设置里开启「允许明文绑定」，高风险）")
		}
		gr.risk = RiskHigh
	}
	// 3'. 拨号输入在确认框之前固定（§3.3）：名字与端口只由存储记录或请求草稿决定，之后只用这份快照解析。
	if spec.Dial {
		snap, reason := g.dialSnapshotFor(ctx, req)
		if snap == nil {
			return deny(CodeDialUnavailable, reason)
		}
		gr.dial = snap
	}
	// 4. 风险：高风险须 Go 侧确认；MCP 永不能确认（只能走提案/审批，P6）。
	coveredBy := ""
	confirmLevels := 0
	if gr.risk == RiskHigh {
		if req.Actor.Kind() == "mcp" {
			return deny("access.confirm_required", "高风险操作不能由 MCP 直接发起，请提交提案由操作员审批")
		}
		if req.Actor == System {
			// 后台作业没有操作员可以确认；系统自动发起的高风险动作一律拒绝，不弹框（plan §9.1 Guard）。
			return deny("access.confirm_required", "高风险操作不能由后台作业发起，须由操作员确认")
		}
		if d, _ := g.DistinctApprover(ctx); d && !selfApprovalOK {
			// 已要求审批人不同于发起人，但 Phase 1 只有本机单操作者，没有第二个审批通道（Phase 5/6）。fail closed。
			return deny("access.approver_required", "已配置「审批人须不同于发起人」，当前没有可用的审批通道；单人使用请在设置里关闭该约束")
		}
		if cov := req.Covered; cov != nil {
			if cov.g != g || !cov.confirmed || cov.finished.Load() || cov.req.Action != ActDirectoryImport || req.Action == ActDirectoryImport ||
				cov.req.Actor != req.Actor || cov.req.DomainID != req.DomainID {
				return deny("access.policy", "高风险操作声明由批次确认覆盖，但批次无效、未确认或已结束")
			}
			coveredBy = cov.requestID
		} else {
			c := g.getConfirmer()
			if c == nil {
				return deny("access.confirm_required", "高风险操作需要操作员确认，但当前环境无法弹出确认框")
			}
			slot, code, reason := g.acquireConfirm(req.Action)
			if slot == nil {
				return deny(code, reason)
			}
			stages := 1
			if req.Reconfirm != nil {
				stages = 2
			}
			ok, err := c.Confirm(ctx, ConfirmRequest{Actor: req.Actor, Action: req.Action, Risk: gr.risk, Summary: req.Summary, SummaryEN: req.SummaryEN, Risks: req.Risks, RisksEN: req.RisksEN, Targets: req.Targets, TargetsTotal: req.TargetsTotal, Digest: req.Digest, Stage: 1, Stages: stages})
			slot.release(ok, err)
			if err != nil {
				return deny("access.confirm_required", "无法获得操作员确认")
			}
			if !ok {
				return deny("access.confirm_declined", "操作员取消了高风险操作")
			}
			if rc := req.Reconfirm; rc != nil {
				// 第二级：同一个 Go 侧确认器再弹一次（第一级通过后清了冷却，名额可再占用）。
				slot2, code2, reason2 := g.acquireConfirm(req.Action)
				if slot2 == nil {
					return deny(code2, reason2)
				}
				ok, err = c.Confirm(ctx, ConfirmRequest{Actor: req.Actor, Action: req.Action, Risk: gr.risk, Summary: rc.Summary, SummaryEN: rc.SummaryEN, Risks: rc.Risks, RisksEN: rc.RisksEN, Targets: rc.Targets, TargetsTotal: rc.TargetsTotal, Digest: req.Digest, Stage: 2, Stages: 2})
				slot2.release(ok, err)
				if err != nil {
					return deny("access.confirm_required", "无法获得操作员确认")
				}
				if !ok {
					return deny("access.confirm_declined", "操作员在第二级确认里取消了高风险操作")
				}
				confirmLevels = 2
			}
		}
		// 确认之后、判定审计与实际执行之前再判一次只读：确认框期间写模式到期（或被手动切回只读）不得被绕过。
		if code, reason, err := readOnlyCode(); err != nil {
			return nil, err
		} else if code != "" {
			return deny(code, reason+"（确认期间状态已变化，操作未执行）")
		}
		// 确认期间授权清单可能已变（同步、其他操作员的撤销）：远程动作再判一次范围，且以变化后的台账为准（§3.2）。
		if spec.Remote {
			v, _, host, err := g.judgeAsset(ctx, req.ProjectID, req.TargetID)
			if err != nil {
				return deny(CodeOutOfScope, "读取授权清单失败，操作未执行")
			}
			if !v.Authorized {
				return deny(CodeOutOfScope, ReasonChanged)
			}
			req.TargetHost, gr.req.TargetHost = host, host
			gr.dialHost, gr.scopeRule = host, v.Rule
		}
	}
	// 5. 审计（判定记录）
	if gr.audited {
		d := map[string]any{}
		if req.Detail != nil {
			d["request"] = req.Detail
		}
		if gr.risk == RiskHigh {
			d["confirmed"] = true
			if confirmLevels > 1 {
				d["confirm_levels"] = confirmLevels
			}
			if coveredBy != "" {
				d["covered_by"] = coveredBy
			}
		}
		if gr.dial != nil {
			d["dial"] = gr.dial
		}
		if _, err := g.rec.Append(ctx, gr.entry(store.PhaseDecision, store.ResultAllowed, d)); err != nil {
			return nil, fmt.Errorf("access: 判定记录写入审计失败，操作未执行: %w", err)
		}
	}
	gr.confirmed = gr.risk == RiskHigh
	return gr, nil
}

// readOnlyDenial 判定全局只读与域只读：返回非空 code 表示应拒绝。
func (g *Guard) readOnlyDenial(ctx context.Context, spec ActionSpec, domainID string) (code, reason string, err error) {
	if spec.Write && !spec.ExemptGlobalReadOnly {
		ro, _, expired, err := g.writeStateX(ctx)
		if err != nil {
			return "", "", fmt.Errorf("access: 读取只读模式失败: %w", err)
		}
		if expired {
			// 写模式曾开启但已到期：自动回只读，文案不能说成「全局只读已开启」（#93）。
			return "access.write_expired", "写模式已到期，已自动回到只读，写类操作被拒绝", nil
		}
		if ro {
			return "access.read_only", "当前为只读模式（未开启写模式），写类操作被拒绝", nil
		}
	}
	if spec.Write && spec.Target && domainID != "" {
		d, err := g.st.Domains().Get(ctx, domainID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", "", fmt.Errorf("access: 读取域只读标记失败: %w", err)
		}
		if err == nil && d.ReadOnly {
			return "access.domain_read_only", "该域为只读，写类操作被拒绝", nil
		}
	}
	return "", "", nil
}

// WriteGate 只判定只读状态（全局只读与域只读），不写审计。被拒时返回 *DeniedError，码与 Check 的只读拒绝相同。
// 用于「请求在 Check 之前就不能写」的场景（如保存配置须先于参数校验判只读，与 Delete 的顺序对称）。
func (g *Guard) WriteGate(ctx context.Context, action, domainID string) error {
	spec, ok := g.actions[action]
	if !ok {
		return &DeniedError{Action: action, Code: "access.unknown_action", Reason: "未注册的操作：" + action}
	}
	code, reason, err := g.readOnlyDenial(ctx, spec, domainID)
	if err != nil {
		return err
	}
	if code != "" {
		return &DeniedError{Action: action, Code: code, Reason: reason}
	}
	return nil
}

// StillWritable 在实际执行写入前最后一次复核只读状态（Check 之后可能经过确认框、建连等耗时步骤）。
// 不写审计：调用方把错误交给 Grant.Finish，记入结果审计。
func (g *Guard) StillWritable(ctx context.Context, action, domainID string) error {
	err := g.WriteGate(ctx, action, domainID)
	var denied *DeniedError
	if errors.As(err, &denied) && denied.Code != "access.unknown_action" {
		return &DeniedError{Action: denied.Action, Code: denied.Code, Reason: denied.Reason + "（执行前复核，操作未执行）"}
	}
	return err
}

// GlobalReadOnly 报告当前是否处于只读：默认只读（fail closed）；写模式到期即视为只读。
func (g *Guard) GlobalReadOnly(ctx context.Context) (bool, error) {
	ro, _, err := g.writeState(ctx)
	return ro, err
}

// WriteUntil 返回写模式的截止时间；当前为只读时 ok=false。
func (g *Guard) WriteUntil(ctx context.Context) (until time.Time, ok bool, err error) {
	ro, until, err := g.writeState(ctx)
	if err != nil || ro {
		return time.Time{}, false, err
	}
	return until, true, nil
}

func (g *Guard) writeState(ctx context.Context) (readOnly bool, until time.Time, err error) {
	readOnly, until, _, err = g.writeStateX(ctx)
	return readOnly, until, err
}

// writeStateX 同 writeState，并报告「写模式曾开启、截止时间已过」（expired），用于给出准确的拒绝文案。
func (g *Guard) writeStateX(ctx context.Context) (readOnly bool, until time.Time, expired bool, err error) {
	raw, err := g.st.Security().Get(ctx, SettingReadOnly)
	if errors.Is(err, store.ErrNotFound) {
		return true, time.Time{}, false, nil // 从未开启过写模式：默认只读
	}
	if err != nil {
		return true, time.Time{}, false, err
	}
	var ro bool
	if json.Unmarshal(raw, &ro) != nil || ro {
		return true, time.Time{}, false, nil // 值损坏或已只读（fail closed）
	}
	rawU, err := g.st.Security().Get(ctx, SettingWriteUntil)
	if errors.Is(err, store.ErrNotFound) {
		return true, time.Time{}, false, nil // 写模式必须带截止时间
	}
	if err != nil {
		return true, time.Time{}, false, err
	}
	var us string
	t, perr := time.Time{}, error(nil)
	if json.Unmarshal(rawU, &us) != nil {
		return true, time.Time{}, false, nil
	}
	if t, perr = time.Parse(time.RFC3339, us); perr != nil {
		return true, time.Time{}, false, nil
	}
	if !g.now().Before(t) {
		return true, time.Time{}, true, nil
	}
	return false, t, false, nil
}

// SetReadOnly 开启只读（收紧，低风险，立即生效）；关闭只读 = 开启默认时长的写模式（高风险，须原生确认）。
func (g *Guard) SetReadOnly(ctx context.Context, actor Actor, enabled bool) error {
	if enabled {
		return g.setReadOnly(ctx, actor)
	}
	return g.EnableWriteMode(ctx, actor, DefaultWriteWindow)
}

func (g *Guard) setReadOnly(ctx context.Context, actor Actor) error {
	gr, err := g.Check(ctx, Request{Actor: actor, Action: ActEnableReadOnly, Summary: "开启全局只读模式", SummaryEN: "Turn on global read-only mode",
		TargetType: "setting", TargetID: SettingReadOnly, Detail: map[string]any{"enabled": true}})
	if err != nil {
		return err
	}
	werr := g.persistWriteMode(ctx, false, time.Time{})
	if derr := gr.Done(ctx, werr, map[string]any{"enabled": true}); derr != nil && werr == nil {
		return fmt.Errorf("access: 已生效，但结果记录写入审计失败: %w", derr)
	}
	return werr
}

// EnableWriteMode 开启限时写模式：d 截断到 [MinWriteWindow, MaxWriteWindow]，0 取默认 45 分钟。
// 高风险：经 Guard、原生确认（确认框里写明时长）并审计；到期自动回只读。
func (g *Guard) EnableWriteMode(ctx context.Context, actor Actor, d time.Duration) error {
	if d <= 0 {
		d = DefaultWriteWindow
	}
	d = min(max(d, MinWriteWindow), MaxWriteWindow)
	until := g.now().Add(d).UTC()
	summary := fmt.Sprintf("开启写模式 %d 分钟（到期自动回到只读）", int(d.Minutes()))
	summaryEN := fmt.Sprintf("Enable write mode for %d minutes (returns to read-only automatically)", int(d.Minutes()))
	// 风险等级（high）由注册表决定。
	gr, err := g.Check(ctx, Request{Actor: actor, Action: ActDisableReadOnly, Summary: summary, SummaryEN: summaryEN,
		TargetType: "setting", TargetID: SettingReadOnly, Detail: map[string]any{"enabled": false, "minutes": int(d.Minutes())}})
	if err != nil {
		return err
	}
	werr := g.persistWriteMode(ctx, true, until)
	if derr := gr.Done(ctx, werr, map[string]any{"enabled": false, "until": until.Format(time.RFC3339)}); derr != nil && werr == nil {
		return fmt.Errorf("access: 已生效，但结果记录写入审计失败: %w", derr)
	}
	return werr
}

func (g *Guard) persistWriteMode(ctx context.Context, write bool, until time.Time) error {
	ro, _ := json.Marshal(!write)
	us := ""
	if write {
		us = until.UTC().Format(time.RFC3339)
	}
	b, _ := json.Marshal(us)
	// 先写截止时间再放开只读：中途失败时停在只读（fail closed）。
	if err := g.st.Security().Set(ctx, SettingWriteUntil, b); err != nil {
		return err
	}
	return g.st.Security().Set(ctx, SettingReadOnly, ro)
}

// ExpireWriteMode 在写模式已到期时把持久化状态落回只读并补写一条系统审计；未到期或本就只读则什么也不做。
// 判定本身不依赖它（writeState 按时间计算），所以定时器偶尔漏跑不影响安全。
func (g *Guard) ExpireWriteMode(ctx context.Context) (expired bool, err error) {
	raw, err := g.st.Security().Get(ctx, SettingReadOnly)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	var persistedRO bool
	if json.Unmarshal(raw, &persistedRO) != nil || persistedRO {
		return false, nil
	}
	ro, _, err := g.writeState(ctx)
	if err != nil || !ro {
		return false, err
	}
	gr, err := g.Check(ctx, Request{Actor: System, Action: ActEnableReadOnly, Summary: "写模式到期，自动回到只读", SummaryEN: "Write mode expired; back to read-only",
		TargetType: "setting", TargetID: SettingReadOnly, Detail: map[string]any{"enabled": true, "reason": "write_mode_expired"}})
	if err != nil {
		return false, err
	}
	werr := g.persistWriteMode(ctx, false, time.Time{})
	_ = gr.Done(ctx, werr, map[string]any{"enabled": true, "reason": "write_mode_expired"})
	return werr == nil, werr
}

// DistinctApprover 报告是否要求审批人不同于发起人（默认否：单人模式允许本人经原生确认框确认）。
func (g *Guard) DistinctApprover(ctx context.Context) (bool, error) {
	raw, err := g.st.Security().Get(ctx, SettingDistinctApprover)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	var b bool
	if json.Unmarshal(raw, &b) != nil {
		return true, nil
	}
	return b, nil
}

// SetDistinctApprover 设置「审批人须不同于发起人」。开启（收紧）低风险；关闭（放松）高风险。
// Phase 1 没有第二个审批通道，开启后高风险动作会被拒绝（access.approver_required）——这是配置项的预留，不是功能。
func (g *Guard) SetDistinctApprover(ctx context.Context, actor Actor, on bool) error {
	action, summary, summaryEN := ActEnableDistinctApprover, "要求审批人不同于发起人", "Require the approver to differ from the requester"
	if !on {
		action, summary = ActDisableDistinctApprover, "取消「审批人须不同于发起人」（之后本人可经原生确认框确认高风险操作）"
		summaryEN = "Drop the “approver must differ from requester” rule (you will then confirm high-risk actions yourself in the system dialog)"
	}
	// 关闭这一约束本身要确认，所以此处不受 distinct 自身的拒绝影响：用一次性 bypass。
	gr, err := g.checkAllowingSelfApproval(ctx, Request{Actor: actor, Action: action, Summary: summary, SummaryEN: summaryEN,
		TargetType: "setting", TargetID: SettingDistinctApprover, Detail: map[string]any{"distinct_approver": on}})
	if err != nil {
		return err
	}
	b, _ := json.Marshal(on)
	werr := g.st.Security().Set(ctx, SettingDistinctApprover, b)
	if derr := gr.Done(ctx, werr, map[string]any{"distinct_approver": on}); derr != nil && werr == nil {
		return fmt.Errorf("access: 已生效，但结果记录写入审计失败: %w", derr)
	}
	return werr
}

// StartReadOnly 报告是否「以只读启动」：默认开；值损坏按开处理。
func (g *Guard) StartReadOnly(ctx context.Context) (bool, error) {
	raw, err := g.st.Security().Get(ctx, SettingStartReadOnly)
	if errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	var b bool
	if json.Unmarshal(raw, &b) != nil {
		return true, nil
	}
	return b, nil
}

// SetStartReadOnly 设置「以只读启动」。开启（收紧）低风险；关闭（放松）高风险，须原生确认。
func (g *Guard) SetStartReadOnly(ctx context.Context, actor Actor, on bool) error {
	action, summary, summaryEN := ActEnableStartReadOnly, "开启「以只读启动」（每次启动都回到只读，不沿用上次未到期的写模式）", "Turn on “start read-only” (always start read-only; an unexpired write window is not carried over)"
	var risks, risksEN []string
	if !on {
		action, summary = ActDisableStartReadOnly, "关闭「以只读启动」（应用重启后，未到期的写模式会继续有效）"
		summaryEN = "Turn off “start read-only” (after a restart an unexpired write window stays in effect)"
		risks = []string{"重启或崩溃恢复后不会自动回到只读，写模式截止前目录写操作仍会被允许"}
		risksEN = []string{"After a restart or crash recovery the app will not fall back to read-only; directory writes stay allowed until the write window ends"}
	}
	gr, err := g.Check(ctx, Request{Actor: actor, Action: action, Summary: summary, SummaryEN: summaryEN, Risks: risks, RisksEN: risksEN,
		TargetType: "setting", TargetID: SettingStartReadOnly, Detail: map[string]any{"start_read_only": on}})
	if err != nil {
		return err
	}
	b, _ := json.Marshal(on)
	werr := g.st.Security().Set(ctx, SettingStartReadOnly, b)
	if derr := gr.Done(ctx, werr, map[string]any{"start_read_only": on}); derr != nil && werr == nil {
		return fmt.Errorf("access: 已生效，但结果记录写入审计失败: %w", derr)
	}
	return werr
}

// ApplyStartupPolicy 在应用启动时（App.WhenReady 之后）调用：若开启「以只读启动」且持久化的写模式尚未到期，
// 则丢弃它、回到只读并以 system 身份写一条审计。返回是否发生了回落。
func (g *Guard) ApplyStartupPolicy(ctx context.Context) (reverted bool, err error) {
	on, err := g.StartReadOnly(ctx)
	if err != nil {
		return false, err
	}
	if !on {
		return false, nil
	}
	ro, _, err := g.writeState(ctx)
	if err != nil {
		return false, err
	}
	if ro {
		// 已是只读（含已到期）：把持久化状态对齐，不写审计噪声。
		raw, gerr := g.st.Security().Get(ctx, SettingReadOnly)
		var persistedRO bool
		if gerr == nil && json.Unmarshal(raw, &persistedRO) == nil && !persistedRO {
			return g.ExpireWriteMode(ctx)
		}
		return false, nil
	}
	gr, err := g.Check(ctx, Request{Actor: System, Action: ActEnableReadOnly, Summary: "启动时丢弃未到期的写模式，以只读启动", SummaryEN: "Discard the unexpired write window at startup; start read-only",
		TargetType: "setting", TargetID: SettingReadOnly, Detail: map[string]any{"enabled": true, "reason": "start_read_only"}})
	if err != nil {
		// fail-closed：意图审计写不进去也不能让未到期的写窗口留下来。先落只读，再把审计失败报告出去。
		if perr := g.persistWriteMode(ctx, false, time.Time{}); perr != nil {
			return false, fmt.Errorf("%w（并且回到只读也失败: %v）", err, perr)
		}
		return true, err
	}
	werr := g.persistWriteMode(ctx, false, time.Time{})
	if derr := gr.Done(ctx, werr, map[string]any{"enabled": true, "reason": "start_read_only"}); derr != nil && werr == nil {
		return true, fmt.Errorf("access: 已回到只读，但结果记录写入审计失败: %w", derr)
	}
	return werr == nil, werr
}
