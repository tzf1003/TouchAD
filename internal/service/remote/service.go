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
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/redact"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/session"
	"github.com/tzf1003/touchad/internal/store"
)

// 执行超时：默认与上限。
const (
	defaultExecTimeout = 2 * time.Minute
	maxExecTimeout     = time.Hour
)

// touchEvery：命令运行期间刷新空闲计时的间隔（变量仅为测试可缩短）。
var touchEvery = 15 * time.Second

// CodeFailed 是没有更具体结构化错误时的兜底码。
const CodeFailed = "remote.failed"

// CodeAuditIncomplete：动作已执行，但结果审计没能写入。
const CodeAuditIncomplete = "remote.audit_incomplete"

// Deps 是服务的外部依赖。Authorizer 为空时取 DenyAll；Pins 可为空（没有任何固定）。
type Deps struct {
	Devices     Devices
	Authorizer  remote.DeviceAuthorizer
	Credentials Credentials
	Pins        Pins
	Dialer      Dialer
}

// Service 是远程会话服务。
type Service struct {
	guard *access.Guard
	deps  Deps
	pool  *session.Manager[remote.Session]

	mu     sync.Mutex
	status map[string]Status // key → 最近一次状态
	notify func(Status)
}

// New 构造。idle 为空闲回收时间（0 取 5 分钟）。
func New(guard *access.Guard, deps Deps, idle time.Duration) *Service {
	if deps.Authorizer == nil {
		deps.Authorizer = remote.DenyAll{}
	}
	s := &Service{guard: guard, deps: deps, status: map[string]Status{}}
	s.pool = session.New[remote.Session](session.Options{IdleTimeout: idle, Classify: classify, OnStatus: s.onStatus})
	return s
}

// SetNotify 注册状态变化回调（ipc 用来广播 remote:status）。回调同步执行，不得阻塞。
func (s *Service) SetNotify(fn func(Status)) {
	s.mu.Lock()
	s.notify = fn
	s.mu.Unlock()
}

// Run 周期性回收空闲会话，直到 ctx 结束。
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pool.Sweep()
		}
	}
}

// Close 关闭全部会话。
func (s *Service) Close() { s.pool.Close() }

// RecycleAll 回收全部会话（锁屏、会话超时、写模式回只读）。
func (s *Service) RecycleAll(reason string) { s.pool.RecycleAll(reason) }

// Forget 丢弃某台设备的全部会话（设备信息、授权或凭据变更时由装配层调用）。
func (s *Service) Forget(deviceID string) {
	s.pool.RecycleWhere(func(key string) bool { d, _, _ := splitKey(key); return d == deviceID }, "设备配置已变更，已断开远程会话")
}

// Disconnect 断开设备上使用某凭据的会话（credentialID 为空则断开该设备的全部会话）。断开是收紧动作，不需要确认；
// 重新连接会再次经过授权清单与 Guard。
func (s *Service) Disconnect(deviceID, credentialID string) int {
	return s.pool.RecycleWhere(func(key string) bool {
		d, _, c := splitKey(key)
		return d == deviceID && (credentialID == "" || c == credentialID)
	}, "已手动断开")
}

// Sessions 返回已知会话的最近状态，按设备与凭据排序。
func (s *Service) Sessions() []Info {
	s.mu.Lock()
	out := make([]Info, 0, len(s.status))
	for _, st := range s.status {
		if st.State == session.StateIdle {
			continue
		}
		out = append(out, Info{DeviceID: st.DeviceID, CredentialID: st.CredentialID, Protocol: st.Protocol,
			State: st.State, Code: st.Code, Generation: st.Generation, At: st.At})
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].DeviceID != out[j].DeviceID {
			return out[i].DeviceID < out[j].DeviceID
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

func poolKey(d Device, credentialID string) string {
	return strings.Join([]string{projectOf(d), d.ID, string(d.Protocol), credentialID}, "|")
}

// splitKey 返回 deviceID、protocol、credentialID（ID 不含 '|'）。
func splitKey(key string) (device string, protocol remote.Protocol, credential string) {
	p := strings.Split(key, "|")
	if len(p) != 4 {
		return "", "", ""
	}
	return p[1], remote.Protocol(p[2]), p[3]
}

func (s *Service) onStatus(st session.Status) {
	dev, proto, cred := splitKey(st.Key)
	out := Status{DeviceID: dev, CredentialID: cred, Protocol: proto, State: st.State,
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

// device 读取设备并检查它的协议受支持。
func (s *Service) device(ctx context.Context, id string) (Device, error) {
	if s.deps.Devices == nil {
		return Device{}, errs.New(CodeDeviceNotFound, "设备不存在").WithHint("设备台账尚未提供设备信息")
	}
	d, err := s.deps.Devices.Device(ctx, id)
	if err != nil {
		if errs.Code(err) != "" {
			return Device{}, err
		}
		return Device{}, errs.Wrap(CodeDeviceNotFound, "设备不存在", err)
	}
	if d.ID == "" {
		d.ID = id
	}
	if d.Protocol == "" {
		return Device{}, errs.New(CodeUnsupported, "设备没有可用的远程管理协议")
	}
	return d, nil
}

// authorize 检查设备是否在授权清单内（#26；默认 DenyAll）。未授权或检查失败一律拒绝，并写一条拒绝审计。
func (s *Service) authorize(ctx context.Context, actor access.Actor, action string, d Device, credentialID string) error {
	req := access.Request{Actor: actor, Action: action, ProjectID: projectOf(d), TargetType: "device", TargetID: d.ID, TargetHost: d.Host,
		Detail: map[string]any{"device": d.Name, "protocol": d.Protocol, "credential_id": credentialID}}
	ok, err := s.deps.Authorizer.Authorized(ctx, projectOf(d), remote.Device{AssetID: d.ID, Host: d.Host, Port: d.Port})
	if err != nil {
		slog.Warn("remote: 设备授权清单检查失败", "device", d.ID, "err", redact.String(err.Error()))
		return s.guard.Reject(ctx, req, CodeAuthorizerFailed, "设备授权清单检查失败，按未授权处理")
	}
	if !ok {
		return s.guard.Reject(ctx, req, CodeDeviceUnauthorized, "设备不在授权清单内")
	}
	return nil
}

// fingerprint 是影响会话的配置指纹：设备连接信息、凭据更新时间与 pin 集合，任一变化都意味着旧会话应丢弃。
func (s *Service) fingerprint(ctx context.Context, d Device, credentialID string) (string, []string, error) {
	info, err := s.deps.Credentials.Info(ctx, credentialID)
	if err != nil {
		return "", nil, err
	}
	var pins []string
	if d.HTTPS && s.deps.Pins != nil {
		if pins, err = s.deps.Pins.PinsFor(ctx, d.Host); err != nil {
			return "", nil, err
		}
		sort.Strings(pins)
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%#v|%s|%s|%v", d, info.UpdatedAt.UTC().Format(time.RFC3339Nano), info.Username+"@"+info.Realm, pins)))
	return hex.EncodeToString(sum[:8]), pins, nil
}

// lease 取得（必要时建立）会话。
func (s *Service) lease(ctx context.Context, actor access.Actor, d Device, credentialID string, report diag.Reporter) (session.Lease[remote.Session], error) {
	if s.deps.Credentials == nil || s.deps.Dialer == nil {
		return session.Lease[remote.Session]{}, errs.New(CodeUnsupported, "远程管理尚未装配")
	}
	fp, pins, err := s.fingerprint(ctx, d, credentialID)
	if err != nil {
		return session.Lease[remote.Session]{}, mapErr(err)
	}
	l, err := s.pool.Get(ctx, poolKey(d, credentialID), fp, func(ctx context.Context) (remote.Session, error) {
		return s.dial(ctx, actor, d, credentialID, pins, report)
	})
	if err != nil {
		return l, mapErr(err)
	}
	return l, nil
}

// connectRequest 构造「建立会话」的 Guard 请求。HTTPS 跳过证书校验且没有 pin 时，口令会发给任何能冒充该地址的主机：
// 与 LDAP 同级，必须经原生确认（有 pin 时只认 pin，不受跳过校验影响，§6.1）。
func connectRequest(actor access.Actor, d Device, credentialID, username string, pins []string) access.Request {
	req := access.Request{Actor: actor, Action: access.ActRemoteConnect, ProjectID: projectOf(d), TargetType: "device", TargetID: d.ID, TargetHost: d.Host,
		Summary: "连接设备 " + d.Name, SummaryEN: "Connect to device " + d.Name,
		Detail: map[string]any{"device": d.Name, "protocol": d.Protocol, "host": d.Host, "port": d.Port, "https": d.HTTPS, "auth": d.Auth,
			"credential_id": credentialID, "username": username, "tls_skip_verify": d.SkipVerify, "pinned": len(pins) > 0}}
	if d.HTTPS && d.SkipVerify && len(pins) == 0 {
		req.Risk = access.RiskHigh
		req.Risks = []string{"跳过证书校验并向未验证身份的主机发送已保存的凭据"}
		req.RisksEN = []string{"Skip certificate verification and send the saved credential to a host whose identity is not verified"}
		req.Targets = []string{d.Host}
	}
	return req
}

func (s *Service) dial(ctx context.Context, actor access.Actor, d Device, credentialID string, pins []string, report diag.Reporter) (remote.Session, error) {
	info, err := s.deps.Credentials.Info(ctx, credentialID)
	if err != nil {
		return nil, err
	}
	gr, err := s.guard.Check(ctx, connectRequest(actor, d, credentialID, info.Username, pins))
	if err != nil {
		return nil, err
	}
	res, err := s.deps.Credentials.Resolve(ctx, credentialID)
	if err != nil {
		return nil, withAuditGap(err, gr.Done(context.WithoutCancel(ctx), err, nil), access.ActRemoteConnect)
	}
	defer res.Secret.Zero()
	realm := d.Realm
	if realm == "" {
		realm = res.Info.Realm
	}
	sess, derr := s.deps.Dialer.Dial(ctx, DialSpec{Device: d, Username: res.Info.Username, Realm: realm, Secret: res.Secret, Pins: pins}, report)
	detail := map[string]any{"ok": derr == nil, "device": d.Name}
	if aerr := gr.Done(context.WithoutCancel(ctx), derr, detail); aerr != nil && derr == nil {
		_ = sess.Close() // 连接已建立但没能留下审计结果：不使用这条连接（fail closed）
		return nil, withAuditGap(nil, aerr, access.ActRemoteConnect)
	} else if aerr != nil {
		slog.Warn("remote: 审计结果记录写入失败", "action", access.ActRemoteConnect, "err", redact.String(aerr.Error()))
	}
	if derr != nil {
		return nil, derr
	}
	return sess, nil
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

// Connect 建立（或复用）到设备的会话，并经 report 上报阶段（dns/tcp/tls/auth/shell；复用已有会话时不上报）。
// 先检查设备授权清单，再过 Guard 并写审计。
func (s *Service) Connect(ctx context.Context, actor access.Actor, deviceID, credentialID string, report diag.Reporter) (Info, error) {
	d, err := s.device(ctx, deviceID)
	if err != nil {
		return Info{}, err
	}
	if err := s.authorize(ctx, actor, access.ActRemoteConnect, d, credentialID); err != nil {
		return Info{}, err
	}
	l, err := s.lease(ctx, actor, d, credentialID, report)
	if err != nil {
		return Info{}, err
	}
	return Info{DeviceID: d.ID, CredentialID: credentialID, Protocol: d.Protocol, State: session.StateConnected, Generation: l.Generation, At: time.Now()}, nil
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

// oneLine 压成单行并截断（用于确认框与审计预览；先脱敏）。
func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(redact.String(s)), " ")
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

func execRequest(actor access.Actor, d Device, req ExecRequest, timeout time.Duration) access.Request {
	sum := sha256.Sum256([]byte(req.Spec.Line))
	digest := hex.EncodeToString(sum[:])
	preview := oneLine(req.Spec.Line, 200)
	action := access.ActRemoteExec
	if req.ReadOnly {
		action = access.ActRemoteQuery
	}
	intent := req.Intent
	if intent == "" {
		intent = "在设备 " + d.Name + " 上执行：" + oneLine(req.Spec.Line, 80)
	}
	intentEN := req.IntentEN
	if intentEN == "" {
		intentEN = "Run on device " + d.Name + ": " + oneLine(req.Spec.Line, 80)
	}
	detail := map[string]any{"device": d.Name, "protocol": d.Protocol, "credential_id": req.CredentialID, "powershell": req.Spec.PowerShell,
		"command_len": len(req.Spec.Line), "command_sha256": digest, "timeout_ms": timeout.Milliseconds(), "read_only": req.ReadOnly}
	// 审计里的命令预览：只读查询的命令由 Go 侧内置功能生成，可原样记录；操作员键入的任意命令可能内嵌口令/令牌
	// （如 net user x Pa55），无法可靠识别，审计只记哈希、长度与程序名，完整命令只显示在原生确认框里给操作员本人看。
	if req.ReadOnly {
		detail["command_preview"] = preview
	} else if f := strings.Fields(req.Spec.Line); len(f) > 0 {
		detail["command_program"] = oneLine(f[0], 64)
	}
	r := access.Request{Actor: actor, Action: action, ProjectID: projectOf(d), TargetType: "device", TargetID: d.ID, TargetHost: d.Host,
		Summary: intent, SummaryEN: intentEN, Digest: digest, Detail: detail}
	if !req.ReadOnly {
		r.Risk = access.RiskHigh // remote.exec 的注册下限是低（SSH 共用）；WinRM 的任意命令每条都走高风险原生确认
		r.Risks = []string{"以所选凭据在远程设备上执行命令；命令可能改变设备状态，且无法撤销。命令摘要：" + preview}
		r.RisksEN = []string{"Run a command on the remote device with the selected credential; it may change device state and cannot be undone. Command: " + preview}
		r.Targets = []string{d.Name}
	}
	return r
}

// Exec 在设备上执行一条命令：设备授权清单 → Guard（remote.exec 高风险原生确认；ReadOnly 查询走 remote.query）→ 取会话 →
// 流式写入 stdout/stderr → 写结果审计。ctx 取消与超时会传到远端终止进程；无法确认远端进程退出时错误里带 winrm.cancel_unverified 之类的专用码。
// 命令不会在连接失败时自动重试（命令不一定幂等）；会话在命令开始前已失效则重建一次。
func (s *Service) Exec(ctx context.Context, actor access.Actor, req ExecRequest, stdout, stderr io.Writer) (ExecResult, error) {
	if strings.TrimSpace(req.Spec.Line) == "" {
		return ExecResult{}, errs.New(CodeInvalidRequest, "命令不能为空")
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultExecTimeout
	}
	if timeout > maxExecTimeout {
		timeout = maxExecTimeout
	}
	d, err := s.device(ctx, req.DeviceID)
	if err != nil {
		return ExecResult{}, err
	}
	rr := execRequest(actor, d, req, timeout)
	if err := s.authorize(ctx, actor, rr.Action, d, req.CredentialID); err != nil {
		return ExecResult{}, err
	}
	gr, err := s.guard.Check(ctx, rr)
	if err != nil {
		return ExecResult{}, err
	}
	var res ExecResult
	var lease session.Lease[remote.Session]
	var key = poolKey(d, req.CredentialID)
	for attempt := 0; ; attempt++ {
		lease, err = s.lease(ctx, actor, d, req.CredentialID, nil)
		if err != nil {
			return res, withAuditGap(err, gr.Done(context.WithoutCancel(ctx), err, map[string]any{"stage": "connect"}), rr.Action)
		}
		if remote.IsAlive(lease.Conn) {
			break
		}
		s.pool.Invalidate(key, lease.Generation, errors.New("会话已失效"))
		if attempt >= 1 {
			err = errs.New(CodeFailed, "远程会话已断开")
			return res, withAuditGap(err, gr.Done(context.WithoutCancel(ctx), err, map[string]any{"stage": "connect"}), rr.Action)
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stopTouch := s.keepAlive(runCtx, key)
	so, se := &countWriter{w: stdout}, &countWriter{w: stderr}
	started := time.Now()
	er, err := lease.Conn.Exec(runCtx, req.Spec, remote.Streams{Stdout: so, Stderr: se})
	code := er.ExitCode
	stopTouch()
	res = ExecResult{ExitCode: code, Duration: time.Since(started), StdoutBytes: so.n.Load(), StderrBytes: se.n.Load()}
	if err != nil && !remote.IsAlive(lease.Conn) {
		s.pool.Invalidate(key, lease.Generation, err)
	}
	detail := map[string]any{"ok": err == nil, "exit_code": code, "duration_ms": res.Duration.Milliseconds(), "stdout_bytes": res.StdoutBytes, "stderr_bytes": res.StderrBytes}
	if errors.Is(err, remote.ErrCancelUnverified) {
		detail["cancel_unverified"] = true
	}
	aerr := gr.Done(context.WithoutCancel(ctx), err, detail)
	if err != nil {
		return res, withAuditGap(mapErr(err), aerr, rr.Action)
	}
	return res, withAuditGap(nil, aerr, rr.Action)
}

// keepAlive 在命令运行期间定期刷新空闲计时，避免长命令被空闲回收误杀；返回停止函数。
func (s *Service) keepAlive(ctx context.Context, key string) (stop func()) {
	done := make(chan struct{})
	var once sync.Once
	go func() {
		t := time.NewTicker(touchEvery)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				s.pool.Touch(key)
			}
		}
	}()
	return func() { once.Do(func() { close(done) }) }
}

// mapErr 把底层错误转成对用户有意义的结构化错误；已是结构化错误（含 Guard 拒绝、协议诊断）的原样返回。
func mapErr(err error) error {
	if err == nil {
		return nil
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
