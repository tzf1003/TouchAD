package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/store"
)

// SettingReadOnly 是全局只读开关的键（保留前缀，通用设置接口读写不了）。
// 只能由 Guard.SetReadOnly 写入；通用 SettingsService 的键白名单不含它（防止绕过 Guard 关闭只读）。
const SettingReadOnly = "sec.read_only"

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
	// Targets 是受影响目标的清单（对话框显示数量与前若干项）；Digest 是内容摘要（如变更内容的 SHA-256），
	// 供操作员与页面里显示的摘要核对。二者由 Go 侧业务代码生成，不来自页面。
	Targets []string
	Digest  string
	// Detail 写入审计（会脱敏）。
	Detail any
}

// ConfirmRequest 是交给 Confirmer 的确认请求。
type ConfirmRequest struct {
	Actor   Actor
	Action  string
	Risk    Risk
	Summary string
	Targets []string
	Digest  string
}

// Confirmer 在 Go 侧向操作员确认高风险动作（实现：原生对话框）。
// 返回 (false, nil) 表示操作员拒绝。
type Confirmer interface {
	Confirm(ctx context.Context, req ConfirmRequest) (bool, error)
}

// DeniedError 是拒绝错误：Reason 可直接展示给用户。
type DeniedError struct {
	Action string
	Code   string // access.read_only | access.domain_read_only | access.unknown_action | access.confirm_required | access.confirm_declined | access.confirm_busy | access.confirm_rate_limited | access.actor | access.policy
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

	mu sync.RWMutex // 保护 confirmer（启动后由 platform 注入）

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
}

// RequestID 返回关联判定与结果记录的请求 ID。
func (gr *Grant) RequestID() string { return gr.requestID }

// Done 写结果记录（phase=outcome）：err==nil 记 ok，否则记 error（错误文本脱敏）。可多次调用，只记一次。
// 返回审计写入错误（调用方应记录日志，但不应因此回滚已完成的动作）。
func (gr *Grant) Done(ctx context.Context, err error, detail any) error {
	var werr error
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

	// 1. 只读模式
	if spec.Write && !spec.ExemptGlobalReadOnly {
		ro, err := g.GlobalReadOnly(ctx)
		if err != nil {
			return nil, fmt.Errorf("access: 读取只读模式失败: %w", err)
		}
		if ro {
			return deny("access.read_only", "全局只读模式已开启，写类操作被拒绝")
		}
	}
	if spec.Write && spec.Target && req.DomainID != "" {
		d, err := g.st.Domains().Get(ctx, req.DomainID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("access: 读取域只读标记失败: %w", err)
		}
		if err == nil && d.ReadOnly {
			return deny("access.domain_read_only", "该域为只读，写类操作被拒绝")
		}
	}
	// 2、3. 范围与 RBAC
	if ok, reason := g.policy.Allow(req, spec); !ok {
		return deny("access.policy", reason)
	}
	// 4. 风险：高风险须 Go 侧确认；MCP 永不能确认（只能走提案/审批，P6）。
	if gr.risk == RiskHigh {
		if req.Actor.Kind() == "mcp" {
			return deny("access.confirm_required", "高风险操作不能由 MCP 直接发起，请提交提案由操作员审批")
		}
		c := g.getConfirmer()
		if c == nil {
			return deny("access.confirm_required", "高风险操作需要操作员确认，但当前环境无法弹出确认框")
		}
		slot, code, reason := g.acquireConfirm(req.Action)
		if slot == nil {
			return deny(code, reason)
		}
		ok, err := c.Confirm(ctx, ConfirmRequest{Actor: req.Actor, Action: req.Action, Risk: gr.risk, Summary: req.Summary, Targets: req.Targets, Digest: req.Digest})
		slot.release(ok, err)
		if err != nil {
			return deny("access.confirm_required", "无法获得操作员确认")
		}
		if !ok {
			return deny("access.confirm_declined", "操作员取消了高风险操作")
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
		}
		if _, err := g.rec.Append(ctx, gr.entry(store.PhaseDecision, store.ResultAllowed, d)); err != nil {
			return nil, fmt.Errorf("access: 判定记录写入审计失败，操作未执行: %w", err)
		}
	}
	return gr, nil
}

// GlobalReadOnly 读取全局只读开关。
func (g *Guard) GlobalReadOnly(ctx context.Context) (bool, error) {
	raw, err := g.st.Security().Get(ctx, SettingReadOnly)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return true, nil // 值损坏时按只读处理（fail closed）
	}
	return b, nil
}

// SetReadOnly 设置全局只读。开启（收紧）为低风险；关闭为高风险，须经 Guard、原生确认并写审计。
func (g *Guard) SetReadOnly(ctx context.Context, actor Actor, enabled bool) error {
	action, summary := ActEnableReadOnly, "开启全局只读模式"
	if !enabled {
		action, summary = ActDisableReadOnly, "关闭全局只读模式（之后写类操作将被允许）"
	}
	// 风险等级由动作注册表决定（关闭 = high），不依赖调用方传入。
	gr, err := g.Check(ctx, Request{Actor: actor, Action: action, Summary: summary,
		TargetType: "setting", TargetID: SettingReadOnly, Detail: map[string]any{"enabled": enabled}})
	if err != nil {
		return err
	}
	b, _ := json.Marshal(enabled)
	werr := g.st.Security().Set(ctx, SettingReadOnly, b)
	if derr := gr.Done(ctx, werr, map[string]any{"enabled": enabled}); derr != nil && werr == nil {
		return fmt.Errorf("access: 已生效，但结果记录写入审计失败: %w", derr)
	}
	return werr
}
