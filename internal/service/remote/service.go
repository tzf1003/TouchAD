package remote

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/redact"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/session"
	"github.com/tzf1003/touchad/internal/store"
)

// 执行超时：默认与上限。
const (
	defaultExecTimeout = 2 * time.Minute
	maxExecTimeout     = time.Hour
	sweepEvery         = 30 * time.Second
)

// CodeFailed 是没有更具体结构化错误时的兜底码。
const CodeFailed = "remote.failed"

// CodeAuditIncomplete：动作已执行，但结果审计没能写入。
const CodeAuditIncomplete = "remote.audit_incomplete"

// Deps 是服务的外部依赖。Pins 可为空（没有任何固定）。拨号地址与 KDC 不在依赖里：它们只经 Guard 的 Route 取得（#26）。
type Deps struct {
	Devices     Devices
	Credentials Credentials
	Pins        Pins
	Dialer      Dialer
}

// Service 是远程会话服务。每次连接与命令执行都先过 access.Guard（含 #26 范围检查）。
type Service struct {
	guard *access.Guard
	deps  Deps
	pool  *session.Manager[remote.Session]

	mu     sync.Mutex
	status map[string]Status // 池键 → 最近一次状态
	dialed map[string]string // 池键 → 建立该会话时的拨号名（忘记已知主机密钥时据此找资产，见 DialedAssets）
	notify func(Status)

	wmu     sync.Mutex
	writing map[string]bool // 设备键（项目|资产）→ 该设备上正在执行的写操作（#31，见 write.go）
}

// New 构造。idle 为空闲回收时间（0 取 5 分钟）。
func New(guard *access.Guard, deps Deps, idle time.Duration) *Service {
	s := &Service{guard: guard, deps: deps, status: map[string]Status{}, dialed: map[string]string{}, writing: map[string]bool{}}
	s.pool = session.New[remote.Session](session.Options{IdleTimeout: idle, Classify: classify, OnStatus: s.onStatus})
	return s
}

// SetNotify 注册状态变化回调（ipc 用来广播 remote:status）。回调同步执行，不得阻塞。
func (s *Service) SetNotify(fn func(Status)) {
	s.mu.Lock()
	s.notify = fn
	s.mu.Unlock()
}

// Run 周期性回收空闲会话，并断开已不在范围内的会话，直到 ctx 结束。
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pool.Sweep()
			s.SweepOutOfScope(ctx)
		}
	}
}

// SweepOutOfScope 是范围撤销通知之外的兜底：逐个会话重新确认范围，读取失败也按不在范围内处理（fail closed）。
func (s *Service) SweepOutOfScope(ctx context.Context) {
	for _, key := range s.pool.KeysWhere(func(string) bool { return true }) {
		k, _ := parseKey(key)
		if err := s.guard.StillInScope(ctx, k.ProjectID, k.AssetID); err != nil {
			s.pool.Recycle(key, "授权已变更，已断开远程会话")
		}
	}
}

// Close 关闭全部会话。
func (s *Service) Close() { s.pool.Close() }

// RecycleAll 回收全部会话（锁屏、会话超时、写模式回只读）。
func (s *Service) RecycleAll(reason string) { s.pool.RecycleAll(reason) }

// RevokeAssets 断开这些资产（项目内）的全部会话。资产的授权或范围变化后由资产服务的撤销通知调用；reason 写进状态事件。
func (s *Service) RevokeAssets(projectID string, assetIDs []string, reason string) int {
	return s.revoke(projectID, assetIDs, "", reason)
}

// CountByAssets 统计这些资产（项目内）当前的会话数，只读。授权预览用它给出「将断开 N 个会话」（§4.2）。
func (s *Service) CountByAssets(projectID string, assetIDs []string) int {
	want := make(map[string]bool, len(assetIDs))
	for _, id := range assetIDs {
		want[id] = true
	}
	return len(s.pool.KeysWhere(func(key string) bool {
		k, ok := parseKey(key)
		return ok && k.ProjectID == projectID && want[k.AssetID]
	}))
}

// Disconnect 断开资产上使用某凭据的会话（credentialID 为空则断开该资产的全部会话）。断开是收紧动作，不需要确认；
// 重新连接会再次经过 Guard（含范围检查）。
func (s *Service) Disconnect(assetID, credentialID string) int {
	return s.pool.RecycleWhere(func(key string) bool {
		k, ok := parseKey(key)
		return ok && k.AssetID == assetID && (credentialID == "" || k.CredentialID == credentialID)
	}, "已手动断开")
}

// Sessions 返回已知会话的最近状态，按资产与凭据排序。
func (s *Service) Sessions() []Info {
	s.mu.Lock()
	out := make([]Info, 0, len(s.status))
	for _, st := range s.status {
		if st.State == session.StateIdle {
			continue
		}
		out = append(out, Info{AssetID: st.AssetID, CredentialID: st.CredentialID, Protocol: st.Protocol,
			State: st.State, Code: st.Code, Generation: st.Generation, At: st.At})
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].AssetID != out[j].AssetID {
			return out[i].AssetID < out[j].AssetID
		}
		return out[i].CredentialID < out[j].CredentialID
	})
	return out
}

func projectOf(d Device) string {
	if d.ProjectID == "" {
		return store.DefaultProjectID
	}
	return d.ProjectID
}

func (s *Service) onStatus(st session.Status) {
	k, _ := parseKey(st.Key)
	out := Status{AssetID: k.AssetID, CredentialID: k.CredentialID, Protocol: k.Protocol, State: st.State,
		Reason: redact.String(st.Reason), Code: st.Code, Generation: st.Generation, At: st.At}
	s.mu.Lock()
	s.status[st.Key] = out
	fn := s.notify
	s.mu.Unlock()
	if fn != nil {
		fn(out)
	}
}

// classify 把拨号错误归入会话状态。
func classify(err error) (session.State, string) {
	var de *access.DeniedError
	if errors.As(err, &de) {
		return session.StateIdle, de.Code
	}
	if de, ok := diag.As(err); ok {
		switch de.Stage {
		case diag.StageAuth, diag.StageKerberos, diag.StageBind:
			return session.StateAuthFailed, de.Code
		case diag.StageTLS:
			return session.StateTLSError, de.Code
		}
		return session.StateUnreachable, de.Code
	}
	return session.StateUnreachable, errs.Code(err)
}

// device 读取资产的远程连接参数并检查它的协议受支持。
func (s *Service) device(ctx context.Context, assetID string) (Device, error) {
	if s.deps.Devices == nil {
		return Device{}, errs.New(CodeDeviceNotFound, "设备不存在").WithHint("设备台账尚未提供设备信息")
	}
	d, err := s.deps.Devices.Device(ctx, assetID)
	if err != nil {
		if errs.Code(err) != "" {
			return Device{}, err
		}
		return Device{}, errs.Wrap(CodeDeviceNotFound, "设备不存在", err)
	}
	if d.ID == "" {
		d.ID = assetID
	}
	if d.Protocol == "" {
		return Device{}, errs.New(CodeUnsupported, "设备没有可用的远程管理协议")
	}
	return d, nil
}

// refuse 在 Guard 检查之前就拒绝（范围外、设备未配置、没有可用凭据等）。这类请求还没进入 Check，原先不留审计；这里补一条拒绝记录（#26 PR-A3），
// 返回的仍是 cause 本身，保留它的错误码。
func (s *Service) refuse(ctx context.Context, actor access.Actor, action, assetID string, cause error) error {
	// errs.CodeOr 按接口取码：access.DeniedError 也经 ErrorCode() 暴露码（errs.Code 只认 *Error，会把范围拒绝记成 remote.failed）。
	return s.guard.Refuse(context.WithoutCancel(ctx), access.Request{Actor: actor, Action: action, TargetType: access.TargetAsset, TargetID: assetID}, errs.CodeOr(cause, CodeFailed), cause)
}

// scopePrecheck 在读取设备配置之前复核授权范围（#110 评审项）：资产未授权时，即使它也未配置，也先报 access.out_of_scope 并写拒绝记录。
func (s *Service) scopePrecheck(ctx context.Context, actor access.Actor, action, assetID string) error {
	if err := s.guard.StillInScope(ctx, store.DefaultProjectID, assetID); err != nil {
		return s.refuse(ctx, actor, action, assetID, err)
	}
	return nil
}

// withCredential 在请求没有指定凭据时使用设备保存的默认凭据；两者都没有时拒绝。
func withCredential(d Device, credentialID string) (string, error) {
	if credentialID == "" {
		credentialID = d.DefaultCredentialID
	}
	if credentialID == "" {
		return "", errs.New(CodeCredentialRequired, "未指定凭据，且设备没有默认凭据").WithHint("在设备的远程连接配置里设置默认凭据，或在请求里指定凭据")
	}
	return credentialID, nil
}

// credentialInfo 读取凭据信息（用户名与配置指纹）；远程管理未装配时拒绝。
func (s *Service) credentialInfo(ctx context.Context, credentialID string) (credential.Info, error) {
	if s.deps.Credentials == nil || s.deps.Dialer == nil {
		return credential.Info{}, errs.New(CodeUnsupported, "远程管理尚未装配")
	}
	info, err := s.deps.Credentials.Info(ctx, credentialID)
	if err != nil {
		return credential.Info{}, mapErr(err)
	}
	return info, nil
}

// fingerprint 是影响会话的配置指纹：设备连接参数、拨号名、凭据更新时间与 pin 集合，任一变化都意味着旧会话应丢弃。
// host 是 Guard 给出的拨号名（gr.DialHost()），与拨号时 TLS 校验用的名字是同一个。
func (s *Service) fingerprint(ctx context.Context, d Device, host string, info credential.Info) (string, []string, error) {
	var pins []string
	if d.HTTPS && s.deps.Pins != nil {
		p, err := s.deps.Pins.PinsFor(ctx, host)
		if err != nil {
			return "", nil, err
		}
		pins = p
		sort.Strings(pins)
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%#v|%s|%s|%s|%v", d, info.UpdatedAt.UTC().Format(time.RFC3339Nano), info.Username+"@"+info.Realm, host, pins)))
	return hex.EncodeToString(sum[:8]), pins, nil
}

// guardRoute 是一次拨号的 Route：地址与 KDC 全部经 Guard 在本次已通过检查的 Grant 上判定（#26）。
type guardRoute struct {
	g  *access.Guard
	gr *access.Grant
}

func (r guardRoute) Addrs(ctx context.Context) ([]dialaddr.Addr, error) {
	return r.g.AuthorizeDial(ctx, r.gr)
}

func (r guardRoute) KDCs(ctx context.Context, credentialRealm string) ([]access.KDCRealm, error) {
	return r.g.AuthorizeKDC(ctx, r.gr, credentialRealm)
}

// leased 是一次取得会话的结果。dialed 表示这次调用真的拨号了（复用已有会话为 false）；pinned 表示 TLS 按 pin 校验。
type leased struct {
	lease  session.Lease[remote.Session]
	dialed bool
	pinned bool
}

// lease 取得（必要时建立）会话。gr 必须是本次操作已通过 Guard 检查的 Grant：拨号地址只经它取得。
// 池命中时不拨号也不重新判定地址；但取得之后会再次确认范围（撤销可能发生在 Check 与 Get 之间）。
func (s *Service) lease(ctx context.Context, gr *access.Grant, d Device, info credential.Info, credentialID string, report diag.Reporter) (leased, error) {
	host := gr.DialHost()
	fp, pins, err := s.fingerprint(ctx, d, host, info)
	if err != nil {
		return leased{}, mapErr(err)
	}
	dial := func(ctx context.Context) (remote.Session, error) {
		return s.dial(ctx, gr, host, d, credentialID, pins, report)
	}
	l, dialed, err := s.borrow(ctx, keyOf(d, credentialID).String(), fp, host, s.scopeCheck(projectOf(d), d.ID), dial)
	if err != nil {
		return leased{}, mapErr(err)
	}
	return leased{lease: l, dialed: dialed, pinned: len(pins) > 0}, nil
}

// acquire 取得可用会话并钉住它（Hold），使命令运行期间不会被空闲回收。取到的会话已失效、或在取得之后被回收，
// 则重建一次（此时命令尚未开始，重试安全）。返回的 release 必须调用。
func (s *Service) acquire(ctx context.Context, gr *access.Grant, d Device, info credential.Info, credentialID string, report diag.Reporter) (leased, func(), error) {
	host := gr.DialHost()
	fp, pins, err := s.fingerprint(ctx, d, host, info)
	if err != nil {
		return leased{}, nil, mapErr(err)
	}
	dial := func(ctx context.Context) (remote.Session, error) {
		return s.dial(ctx, gr, host, d, credentialID, pins, report)
	}
	l, release, dialed, err := s.Acquire(ctx, keyOf(d, credentialID), fp, host, s.scopeCheck(projectOf(d), d.ID), dial)
	if err != nil {
		return leased{}, nil, mapErr(err)
	}
	return leased{lease: l, dialed: dialed, pinned: len(pins) > 0}, release, nil
}

// dial 是拨号闭包：只在 pool.Get 的调用方 goroutine 里同步执行；会话在拨号期间被回收时池会再调用它一次，
// 所以它必须幂等。凭据每次重新解析，用完即清零；地址与 KDC 经 guardRoute 从 Guard 取得。
func (s *Service) dial(ctx context.Context, gr *access.Grant, host string, d Device, credentialID string, pins []string, report diag.Reporter) (remote.Session, error) {
	res, err := s.deps.Credentials.Resolve(ctx, credentialID)
	if err != nil {
		return nil, err
	}
	defer res.Secret.Zero()
	spec := DialSpec{Device: d, Host: host, Username: res.Info.Username, CredentialRealm: res.Info.Realm, Secret: res.Secret, Pins: pins}
	return s.deps.Dialer.Dial(ctx, spec, guardRoute{g: s.guard, gr: gr}, report)
}

func withAuditGap(opErr, auditErr error, action string) error {
	if auditErr == nil {
		return opErr
	}
	slog.Warn("remote: 审计结果记录写入失败", "action", action, "err", redact.String(auditErr.Error()))
	if opErr == nil {
		return errs.New(CodeAuditIncomplete, "操作已执行，但结果记录没能写入审计日志；请检查本地数据库后再继续")
	}
	return fmt.Errorf("%w（另：结果记录写入审计失败）", opErr)
}

// connectRequest 构造「建立会话」的 Guard 请求。HTTPS 跳过证书校验时，口令可能发给冒充该地址的主机：
// 与 LDAP 同级，必须经原生确认。拨号名要 Guard 检查后才知道，所以这里不看 pin（有 pin 时 SkipVerify 实际不生效，§6.1），
// 一律按高风险确认——多一次确认无害。
func connectRequest(actor access.Actor, d Device, credentialID, username string) access.Request {
	req := access.Request{Actor: actor, Action: access.ActRemoteConnect, ProjectID: projectOf(d), TargetType: access.TargetAsset, TargetID: d.ID,
		Summary: "连接设备 " + d.Name, SummaryEN: "Connect to device " + d.Name,
		Detail: map[string]any{"asset": d.Name, "protocol": d.Protocol, "port": d.Port, "https": d.HTTPS, "auth": d.Auth,
			"credential_id": credentialID, "username": username, "tls_skip_verify": d.SkipVerify}}
	if d.HTTPS && d.SkipVerify {
		req.Risk = access.RiskHigh
		req.Risks = []string{"跳过证书校验并向未验证身份的主机发送已保存的凭据"}
		req.RisksEN = []string{"Skip certificate verification and send the saved credential to a host whose identity is not verified"}
		req.Targets = []string{d.Name}
	}
	return req
}

// Connect 建立（或复用）到资产的会话，并经 report 上报阶段（dns/tcp/tls/auth/shell；复用已有会话时不上报）。
// 先过 Guard（含范围检查）并写审计；拨号地址只经 Guard 给出的 Route 取得。
func (s *Service) Connect(ctx context.Context, actor access.Actor, assetID, credentialID string, report diag.Reporter) (Info, error) {
	if err := s.scopePrecheck(ctx, actor, access.ActRemoteConnect, assetID); err != nil {
		return Info{}, err
	}
	d, err := s.device(ctx, assetID)
	if err != nil {
		return Info{}, s.refuse(ctx, actor, access.ActRemoteConnect, assetID, err)
	}
	if credentialID, err = withCredential(d, credentialID); err != nil {
		return Info{}, s.refuse(ctx, actor, access.ActRemoteConnect, d.ID, err)
	}
	info, err := s.credentialInfo(ctx, credentialID)
	if err != nil {
		return Info{}, s.refuse(ctx, actor, access.ActRemoteConnect, d.ID, err)
	}
	gr, err := s.guard.Check(ctx, connectRequest(actor, d, credentialID, info.Username))
	if err != nil {
		return Info{}, err
	}
	lo, err := s.lease(ctx, gr, d, info, credentialID, report)
	if err != nil {
		return Info{}, withAuditGap(err, gr.Done(context.WithoutCancel(ctx), err, map[string]any{"ok": false, "stage": "connect"}), access.ActRemoteConnect)
	}
	detail := map[string]any{"ok": true, "dialed": lo.dialed, "generation": lo.lease.Generation, "tls_pinned": lo.pinned}
	if aerr := gr.Done(context.WithoutCancel(ctx), nil, detail); aerr != nil {
		// 连接已建立但没能留下审计结果：不使用这条连接（fail closed）
		s.pool.Recycle(keyOf(d, credentialID).String(), "结果记录写入失败")
		return Info{}, withAuditGap(nil, aerr, access.ActRemoteConnect)
	}
	return Info{AssetID: d.ID, CredentialID: credentialID, Protocol: d.Protocol, State: session.StateConnected, Generation: lo.lease.Generation, At: time.Now()}, nil
}

// countWriter 统计并转发写入。
type countWriter struct {
	w io.Writer
	n atomic.Int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	c.n.Add(int64(len(p)))
	if c.w == nil {
		return len(p), nil
	}
	return c.w.Write(p)
}

// execAction 是命令执行请求的 Guard 动作：只读查询走 remote.query，其余走 remote.exec。
func execAction(readOnly bool) string {
	if readOnly {
		return access.ActRemoteQuery
	}
	return access.ActRemoteExec
}

func execRequest(actor access.Actor, d Device, req ExecRequest, timeout time.Duration) access.Request {
	sum := sha256.Sum256([]byte(req.Spec.Line))
	digest := hex.EncodeToString(sum[:])
	preview := remote.Preview(req.Spec.Line, 200)
	action := execAction(req.ReadOnly)
	intent := req.Intent
	if intent == "" {
		intent = "在设备 " + d.Name + " 上执行：" + remote.Preview(req.Spec.Line, 80)
	}
	intentEN := req.IntentEN
	if intentEN == "" {
		intentEN = "Run on device " + d.Name + ": " + remote.Preview(req.Spec.Line, 80)
	}
	detail := map[string]any{"asset": d.Name, "protocol": d.Protocol, "credential_id": req.CredentialID, "powershell": req.Spec.PowerShell,
		"command_len": len(req.Spec.Line), "command_sha256": digest, "timeout_ms": timeout.Milliseconds(), "read_only": req.ReadOnly}
	// 审计里的命令预览：只读查询的命令由 Go 侧内置功能生成，可原样记录；操作员键入的任意命令可能内嵌口令/令牌
	// （如 net user x Pa55），无法可靠识别，审计只记哈希、长度与程序名，完整命令只显示在原生确认框里给操作员本人看。
	if req.ReadOnly {
		detail["command_preview"] = preview
	} else {
		detail["command_program"] = remote.Program(req.Spec.Line)
	}
	r := access.Request{Actor: actor, Action: action, ProjectID: projectOf(d), TargetType: access.TargetAsset, TargetID: d.ID,
		Summary: intent, SummaryEN: intentEN, Digest: digest, Detail: detail}
	if !req.ReadOnly {
		r.Risk = access.RiskHigh // remote.exec 的注册下限是低（SSH 共用）；WinRM 的任意命令每条都走高风险原生确认
		r.Risks = []string{"以所选凭据在远程设备上执行命令；命令可能改变设备状态，且无法撤销。命令摘要：" + preview}
		r.RisksEN = []string{"Run a command on the remote device with the selected credential; it may change device state and cannot be undone. Command: " + preview}
		r.Targets = []string{d.Name}
	}
	return r
}

// Exec 在资产上执行一条命令：Guard（含 #26 范围检查；remote.exec 高风险原生确认；ReadOnly 查询走 remote.query）→ 取会话并钉住 →
// 流式写入 stdout/stderr → 写结果审计。ctx 取消与超时会传到远端终止进程；无法确认远端进程退出时错误里带 winrm.cancel_unverified 之类的专用码。
// 命令不会在连接失败时自动重试（命令不一定幂等）；会话在命令开始前已失效则重建一次。
func (s *Service) Exec(ctx context.Context, actor access.Actor, req ExecRequest, stdout, stderr io.Writer) (ExecResult, error) {
	if strings.TrimSpace(req.Spec.Line) == "" {
		return ExecResult{}, errs.New(CodeInvalidRequest, "命令不能为空")
	}
	var res ExecResult
	err := s.run(ctx, actor, req, func(runCtx context.Context, conn remote.Session) (map[string]any, error) {
		so, se := &countWriter{w: stdout}, &countWriter{w: stderr}
		started := time.Now()
		er, err := conn.Exec(runCtx, req.Spec, remote.Streams{Stdout: so, Stderr: se})
		res = ExecResult{ExitCode: er.ExitCode, Duration: time.Since(started), StdoutBytes: so.n.Load(), StderrBytes: se.n.Load()}
		return map[string]any{"exit_code": res.ExitCode, "duration_ms": res.Duration.Milliseconds(),
			"stdout_bytes": res.StdoutBytes, "stderr_bytes": res.StderrBytes}, err
	})
	return res, err
}

// QueryArray 在资产上执行固定的只读查询脚本（req.Spec.Line 必须是 Go 常量脚本，不能拼接外部输入），把输出按数组解码进 out：
// 0 个、1 个或多个元素都是数组。depth 为 ConvertTo-Json 的深度。动作是 remote.query（低风险，无原生确认，每次都写审计）；
// 输出超过上限时整体失败，out 不会收到部分数据。会话不支持结构化查询（SSH）时返回 remote.unsupported_protocol。
func (s *Service) QueryArray(ctx context.Context, actor access.Actor, req ExecRequest, depth int, out any) error {
	req.ReadOnly = true
	return s.run(ctx, actor, req, func(runCtx context.Context, conn remote.Session) (map[string]any, error) {
		q, ok := conn.(remote.JSONQuerier)
		if !ok {
			return nil, errs.New(CodeUnsupported, "该协议不支持结构化查询")
		}
		started := time.Now()
		err := q.QueryJSONArray(runCtx, req.Spec.Line, depth, out)
		return map[string]any{"duration_ms": time.Since(started).Milliseconds()}, err
	})
}

// run 是 Exec 与结构化查询共用的流程：范围预检 → 设备与凭据 → Guard（判定审计）→ 取会话并钉住 → call → 释放 → 结果审计（outcome）。
// call 返回的细节并入结果审计；命令失败且会话已不可用时，会话从池里摘掉，下次重建。
func (s *Service) run(ctx context.Context, actor access.Actor, req ExecRequest, call func(context.Context, remote.Session) (map[string]any, error)) error {
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultExecTimeout
	}
	if timeout > maxExecTimeout {
		timeout = maxExecTimeout
	}
	action := execAction(req.ReadOnly)
	if err := s.scopePrecheck(ctx, actor, action, req.AssetID); err != nil {
		return err
	}
	d, err := s.device(ctx, req.AssetID)
	if err != nil {
		return s.refuse(ctx, actor, action, req.AssetID, err)
	}
	if req.CredentialID, err = withCredential(d, req.CredentialID); err != nil {
		return s.refuse(ctx, actor, action, d.ID, err)
	}
	rr := execRequest(actor, d, req, timeout)
	gr, err := s.guard.Check(ctx, rr)
	if err != nil {
		return err
	}
	info, err := s.credentialInfo(ctx, req.CredentialID)
	if err != nil {
		return withAuditGap(err, gr.Done(context.WithoutCancel(ctx), err, map[string]any{"ok": false, "stage": "connect"}), rr.Action)
	}
	lo, release, err := s.acquire(ctx, gr, d, info, req.CredentialID, nil)
	if err != nil {
		return withAuditGap(err, gr.Done(context.WithoutCancel(ctx), err, map[string]any{"ok": false, "stage": "connect"}), rr.Action)
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	detail, err := call(runCtx, lo.lease.Conn)
	release()
	if err != nil && !remote.IsAlive(lo.lease.Conn) {
		s.pool.Invalidate(keyOf(d, req.CredentialID).String(), lo.lease.Generation, err)
	}
	if detail == nil {
		detail = map[string]any{}
	}
	detail["ok"] = err == nil
	detail["dialed"] = lo.dialed
	detail["generation"] = lo.lease.Generation
	if errors.Is(err, remote.ErrCancelUnverified) {
		detail["cancel_unverified"] = true
	}
	aerr := gr.Done(context.WithoutCancel(ctx), err, detail)
	if err != nil {
		return withAuditGap(mapErr(err), aerr, rr.Action)
	}
	return withAuditGap(nil, aerr, rr.Action)
}

// mapErr 把底层错误转成对用户有意义的结构化错误；已是结构化错误（含 Guard 拒绝、协议诊断）的原样返回。
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	// 输出超限在协议无关的层面映射为 remote.output_too_large；若同时没能确认远端退出，保留协议层的未确认诊断（更需要操作员处理）。
	if errors.Is(err, remote.ErrOutputTooLarge) && !errors.Is(err, remote.ErrCancelUnverified) {
		return errs.New(CodeOutputTooLarge, "远端输出超过上限，已丢弃全部结果").WithHint("缩小查询范围")
	}
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		return err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, session.ErrClosed) {
		return errs.New(CodeFailed, "远程会话服务已关闭")
	}
	return errs.Wrap(CodeFailed, "远程操作失败", err)
}
