package remote

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// 远程写操作（#31，PR-2：结束进程、服务启停与启动类型）。每次写固定走两段，且只有通过判定的才会弹确认框、发写脚本：
//  1. 只读预检（remote.query，每次写审计）：读取目标当前身份、状态与依赖；预检结束即释放会话租约（run 内部 release），
//     之后等待人工确认的时间里不占着连接池里的会话；
//  2. Plan 判定（受保护、身份不符、有运行中依赖、禁用服务启动等）：不通过则经 Guard.Refuse 写审计并返回，不弹框、不发写脚本；
//     通过则以高风险动作经 Guard.Check 弹原生确认框，确认后取会话，发送固定写脚本，结果经 Grant.Finish 写结果审计。
//
// 同一设备同时只允许一个写操作（fail-fast 返回 remote.target_busy，不排队）；查询不占用这个互斥。
// 只读模式（WriteGate）先于一切：互斥、预检与拨号都不发生，零远程连接到达目标机。
const (
	// CodeTargetBusy 同一设备上已有写操作在执行。
	CodeTargetBusy = "remote.target_busy"
	// CodeStateUnknown 写脚本返回前出错（超时、连接中断等）：远端可能已执行，调用方不得当作失败重试。
	CodeStateUnknown = "remote.state_unknown"

	writePrecheckTimeout = 60 * time.Second
	// writeTimeout 包住写脚本的整个执行：服务状态迁移各自最多等 30 秒，两次迁移（重启）仍在此之内。
	writeTimeout = 90 * time.Second
	// writeDepth 是预检输出的 ConvertTo-Json 深度（数组 → 对象 → 字符串数组）。
	writeDepth = 4
)

// WriteSpec 描述一次远程写操作。Precheck 与 Plan 返回的脚本都是 Go 常量加 ParamsScript 生成的参数前导，不拼接任何外部输入。
type WriteSpec struct {
	Action       string // 写动作（access.ActRemote…），注册为高风险
	AssetID      string
	CredentialID string
	Intent       string // 预检在审计里的摘要
	IntentEN     string
	Precheck     string // 只读预检脚本，输出 JSON 数组（QueryJSONArray 包装）
	// Plan 依据预检结果判定。返回错误即拒绝：经 Guard.Refuse 写审计，不弹框、不发写脚本。
	Plan func(pre json.RawMessage) (WritePlan, error)
}

// WritePlan 是通过判定的写计划。Script 输出单个 JSON 对象（脚本尾部为 | ConvertTo-Json -Compress）。
// Interpret 把写脚本输出解释为结果：返回的错误即操作失败（写入结果审计）；返回的 detail 并入审计。
// Detail 只放对象标识与前后状态，不放命令行或脚本原始输出。
type WritePlan struct {
	Script             string
	Summary, SummaryEN string
	Risks, RisksEN     []string
	Targets            []string
	Detail             map[string]any
	Interpret          func(out json.RawMessage) (map[string]any, error)
}

// MaxParamsJSON 是参数 JSON 的字节上限。参数经 Base64 放进脚本后，整段脚本还要经 -EncodedCommand（UTF-16LE + Base64）
// 再编码一次，长度膨胀约 3.6 倍；超过上限的参数在发送前拒绝（ErrParamsTooLong），不触达目标。
// remoteops/write_budget_test.go 用真实编码器校验：满额参数时每个预检脚本与写脚本都能进入 winrm 的命令行上限。
const MaxParamsJSON = 880

// ErrParamsTooLong 表示参数 JSON 超过 MaxParamsJSON。
var ErrParamsTooLong = errors.New("remote: write parameters exceed MaxParamsJSON")

// ParamsScript 把参数编码为 Base64 字面量，返回把它解回 $p（ConvertFrom-Json 的结果）的脚本前导。
// 参数只以纯 ASCII 数据进入脚本：Base64 字母表里没有会被 PowerShell 当作代码解析的字符，注入面为零。
func ParamsScript(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	if len(b) > MaxParamsJSON {
		return "", ErrParamsTooLong
	}
	return "$p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" +
		base64.StdEncoding.EncodeToString(b) + "')) | ConvertFrom-Json\n", nil
}

// Mutate 执行一次远程写操作（见文件头的流程）。返回的错误是结构化错误；操作已执行但结果没能写入审计时返回
// *access.AuditOutcomeError，调用方应告知「已执行」而不是失败。
func (s *Service) Mutate(ctx context.Context, actor access.Actor, ws WriteSpec) error {
	if err := s.guard.WriteGate(ctx, ws.Action, ""); err != nil {
		return s.refuse(ctx, actor, ws.Action, ws.AssetID, err)
	}
	if err := s.scopePrecheck(ctx, actor, ws.Action, ws.AssetID); err != nil {
		return err
	}
	d, err := s.device(ctx, ws.AssetID)
	if err != nil {
		return s.refuse(ctx, actor, ws.Action, ws.AssetID, err)
	}
	if ws.CredentialID, err = withCredential(d, ws.CredentialID); err != nil {
		return s.refuse(ctx, actor, ws.Action, d.ID, err)
	}
	// 写互斥从预检起一直持有到返回，包括确认框：确认期间同设备的另一写请求直接 fail-fast，不会等确认后并发执行。
	key := projectOf(d) + "|" + d.ID
	if !s.lockWrite(key) {
		return s.refuse(ctx, actor, ws.Action, d.ID, errs.New(CodeTargetBusy, "该设备上已有写操作在执行，请等待完成后再试"))
	}
	defer s.unlockWrite(key)

	// 预检是只读查询：run 内部取会话、执行、释放，返回时已不持有租约。
	var pre json.RawMessage
	pq := ExecRequest{AssetID: d.ID, CredentialID: ws.CredentialID, Spec: remote.Command{Line: ws.Precheck, PowerShell: true},
		Timeout: writePrecheckTimeout, Intent: ws.Intent, IntentEN: ws.IntentEN}
	if err := s.QueryArray(ctx, actor, pq, writeDepth, &pre); err != nil {
		return err
	}
	plan, err := ws.Plan(pre)
	if err != nil {
		return s.refuse(ctx, actor, ws.Action, d.ID, err)
	}

	sum := sha256.Sum256([]byte(plan.Script))
	detail := map[string]any{"asset": d.Name, "protocol": d.Protocol, "credential_id": ws.CredentialID,
		"script_sha256": hex.EncodeToString(sum[:]), "timeout_ms": writeTimeout.Milliseconds()}
	for k, v := range plan.Detail {
		detail[k] = v
	}
	summary, summaryEN, targets := deviceConfirmText(d, plan)
	rr := access.Request{Actor: actor, Action: ws.Action, ProjectID: projectOf(d), TargetType: access.TargetAsset, TargetID: d.ID,
		Summary: summary, SummaryEN: summaryEN, Risk: access.RiskHigh, Risks: plan.Risks, RisksEN: plan.RisksEN,
		Targets: targets, Digest: hex.EncodeToString(sum[:]), Detail: detail}
	// 此处不持有会话租约：确认框可能等待很久，连接池里的会话不能被它占住。
	gr, err := s.guard.Check(ctx, rr)
	if err != nil {
		return err
	}
	// 结果审计不随调用方取消：写脚本可能已经发出，结果必须记下来。
	auditCtx := context.WithoutCancel(ctx)
	// 确认框可能等待很久，期间可能切换为只读：复核后再决定要不要建连。
	if err := s.guard.StillWritable(ctx, ws.Action, ""); err != nil {
		return gr.Finish(auditCtx, err, detail)
	}
	info, err := s.credentialInfo(ctx, ws.CredentialID)
	if err != nil {
		return gr.Finish(auditCtx, err, map[string]any{"ok": false, "stage": "connect"})
	}
	lo, release, err := s.acquire(ctx, gr, d, info, ws.CredentialID, nil)
	if err != nil {
		return gr.Finish(auditCtx, err, map[string]any{"ok": false, "stage": "connect"})
	}

	q, ok := lo.lease.Conn.(remote.JSONQuerier)
	if !ok {
		release()
		return gr.Finish(auditCtx, errs.New(CodeUnsupported, "该协议不支持结构化查询"), detail)
	}
	// 建连期间也可能切换为只读：发出写脚本前最后复核一次，只读时写脚本绝不发出。
	if err := s.guard.StillWritable(ctx, ws.Action, ""); err != nil {
		release()
		return gr.Finish(auditCtx, err, detail)
	}
	runCtx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	var out json.RawMessage
	err = q.QueryJSON(runCtx, plan.Script, &out)
	release()
	if err != nil && !remote.IsAlive(lo.lease.Conn) {
		s.pool.Invalidate(keyOf(d, ws.CredentialID).String(), lo.lease.Generation, err)
	}
	detail["ok"] = err == nil
	detail["dialed"] = lo.dialed
	detail["generation"] = lo.lease.Generation
	if errors.Is(err, remote.ErrCancelUnverified) {
		detail["cancel_unverified"] = true
	}
	if err != nil {
		// 写脚本返回前出错即按未知处理（偏保守）：远端可能已经执行，不能报告为失败，也不能让调用方自动重试。
		return gr.Finish(auditCtx, errs.Wrap(CodeStateUnknown, "操作结果未知：远端可能已经执行，请重新载入核对目标状态，不要重复提交", err).
			WithHint("重新载入后核对状态"), detail)
	}
	var opErr error
	if plan.Interpret != nil {
		var extra map[string]any
		extra, opErr = plan.Interpret(out)
		for k, v := range extra {
			detail[k] = v
		}
	}
	return gr.Finish(auditCtx, opErr, detail)
}

func (s *Service) lockWrite(key string) bool {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.writing[key] {
		return false
	}
	s.writing[key] = true
	return true
}

func (s *Service) unlockWrite(key string) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	delete(s.writing, key)
}

// deviceConfirmText 把目标设备名放进确认框的摘要与目标列表。确认框只显示 Summary 与 Targets，
// 不显示审计 detail，所以设备名只留在 detail 里时，两台设备上的同名进程或服务的确认框无法区分。
// 与 execRequest 的做法一致：设备名同时出现在摘要与 Targets 中。
func deviceConfirmText(d Device, plan WritePlan) (summary, summaryEN string, targets []string) {
	name := d.Name
	if name == "" {
		name = d.ID
	}
	summary = "设备 " + name + "：" + plan.Summary
	summaryEN = "Device " + name + ": " + plan.SummaryEN
	if len(plan.Targets) == 0 {
		return summary, summaryEN, []string{name}
	}
	targets = make([]string, 0, len(plan.Targets))
	for _, t := range plan.Targets {
		targets = append(targets, name+": "+t)
	}
	return summary, summaryEN, targets
}
