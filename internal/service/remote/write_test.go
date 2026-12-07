package remote

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/store"
)

// writeCanary 放在写脚本里：它不得出现在任何审计记录中（审计只记脚本哈希）。
const writeCanary = "CANARY-SCRIPT-31"

// writeSession 是写路径的会话替身：预检走 QueryJSONArray 返回 pre；写脚本走 QueryJSON，每次发出计数，返回 werr 或 out。
type writeSession struct {
	*fakeSession
	pre, out string
	werr     error
	writes   *atomic.Int32
}

func (w *writeSession) QueryJSONArray(_ context.Context, _ string, _ int, out any) error {
	return json.Unmarshal([]byte(w.pre), out)
}

func (w *writeSession) QueryJSON(_ context.Context, _ string, out any) error {
	w.writes.Add(1)
	if w.werr != nil {
		return w.werr
	}
	return json.Unmarshal([]byte(w.out), out)
}

// confirmFunc 让测试用函数充当确认框（挂起、切换只读等）。
type confirmFunc func(context.Context, access.ConfirmRequest) (bool, error)

func (f confirmFunc) Confirm(ctx context.Context, r access.ConfirmRequest) (bool, error) {
	return f(ctx, r)
}

// flakyAudit 让结果审计在 fail 置位后写入失败：模拟动作已执行、审计盘写满。
type flakyAudit struct {
	store.AuditRepo
	fail atomic.Bool
}

func (f *flakyAudit) AppendChained(ctx context.Context, build func(prev *store.AuditRecord) (store.AuditRecord, error)) (store.AuditRecord, error) {
	if f.fail.Load() {
		return store.AuditRecord{}, errors.New("audit disk full")
	}
	return f.AuditRepo.AppendChained(ctx, build)
}

// writeReady 返回已启用写模式的环境。
func writeReady(t *testing.T, idle time.Duration) *env {
	t.Helper()
	e := setupIdle(t, nil, idle)
	e.writeMode(t)
	return e
}

// useWriteSession 让之后拨出的会话同时支持预检与写脚本；返回的计数器统计发出的写脚本数。
func (e *env) useWriteSession(out string, werr error) *atomic.Int32 {
	writes := new(atomic.Int32)
	e.d.wrap = func(s *fakeSession) remote.Session {
		return &writeSession{fakeSession: s, pre: `[{"pid":4}]`, out: out, werr: werr, writes: writes}
	}
	return writes
}

func (d *fakeDialer) dialCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls
}

// writeSpec 构造针对 e.asset 的写动作：预检总是返回一行，Plan 发出 script；Interpret 为 nil 时结果视为成功。
func writeSpec(e *env, script string, interpret func(json.RawMessage) (map[string]any, error)) WriteSpec {
	return WriteSpec{
		Action: access.ActRemoteProcessKill, AssetID: e.asset, CredentialID: testCredID,
		Intent: "核对目标状态", IntentEN: "verify target state", Precheck: "Get-Thing",
		Plan: func(json.RawMessage) (WritePlan, error) {
			return WritePlan{Script: script, Summary: "写测试", SummaryEN: "write test",
				Risks: []string{"测试风险"}, RisksEN: []string{"test risk"}, Targets: []string{"wlws1"},
				Detail: map[string]any{"pid": 1234}, Interpret: interpret}, nil
		},
	}
}

// 只读模式：写请求在任何远程动作之前被拒绝（不预检、不拨号、不发写脚本）。
func TestWriteReadOnlyRefusesBeforeAnyContact(t *testing.T) {
	e := setup(t, nil)
	writes := e.useWriteSession("{}", nil)
	err := e.svc.Mutate(context.Background(), op, writeSpec(e, writeCanary, nil))
	if got := denyCode(err); got != "access.read_only" {
		t.Fatalf("只读模式下写请求应按 access.read_only 拒绝，got %q (%v)", got, err)
	}
	if n := e.d.dialCount(); n != 0 || writes.Load() != 0 {
		t.Fatalf("只读模式下不得拨号或发出写脚本：拨号 %d 次，写脚本 %d 次", n, writes.Load())
	}
}

// 不在授权范围内的资产：在拨号之前以 access.out_of_scope 拒绝。
func TestWriteOutOfScopeRefusedBeforeDial(t *testing.T) {
	e := writeReady(t, time.Minute)
	writes := e.useWriteSession("{}", nil)
	ws := writeSpec(e, writeCanary, nil)
	ws.AssetID = e.outside
	err := e.svc.Mutate(context.Background(), op, ws)
	if got := denyCode(err); got != access.CodeOutOfScope {
		t.Fatalf("越界资产应按 %s 拒绝，got %q (%v)", access.CodeOutOfScope, got, err)
	}
	if n := e.d.dialCount(); n != 0 || writes.Load() != 0 {
		t.Fatalf("越界资产不得拨号或发出写脚本：拨号 %d 次，写脚本 %d 次", n, writes.Load())
	}
}

// 会话不支持结构化查询（如 SSH）：在预检处停止，不弹确认框、不发写脚本。
func TestWriteWithoutJSONSessionStopsAtPrecheck(t *testing.T) {
	e := writeReady(t, time.Minute)
	err := e.svc.Mutate(context.Background(), op, writeSpec(e, writeCanary, nil))
	if codeOf(err) != CodeUnsupported {
		t.Fatalf("不支持结构化查询的会话应返回 %s，got %v", CodeUnsupported, err)
	}
	if len(e.conf.reqs) != 0 {
		t.Fatalf("预检失败时不应弹出确认框，实际弹出 %d 次", len(e.conf.reqs))
	}
}

// 取消确认：不发写脚本，判定为 access.confirm_declined。
func TestWriteDeclinedConfirmSendsNoWriteScript(t *testing.T) {
	e := writeReady(t, time.Minute)
	writes := e.useWriteSession("{}", nil)
	e.conf.answer = false
	err := e.svc.Mutate(context.Background(), op, writeSpec(e, writeCanary, nil))
	if got := denyCode(err); got != "access.confirm_declined" {
		t.Fatalf("取消确认应按 access.confirm_declined 拒绝，got %q (%v)", got, err)
	}
	if len(e.conf.reqs) != 1 {
		t.Fatalf("应弹出一次确认框，实际 %d 次", len(e.conf.reqs))
	}
	if writes.Load() != 0 {
		t.Fatalf("取消确认后不得发出写脚本，实际 %d 次", writes.Load())
	}
}

// 确认框必须能分辨目标机器：两台设备上的同名进程或服务执行同一写操作（计划文本完全相同），
// 每次弹框的中英文摘要与目标列表都要带上各自的设备名，且两台设备的文本互不相同。
func TestWriteConfirmTextNamesTheDevice(t *testing.T) {
	e := writeReady(t, time.Minute)
	e.useWriteSession("{}", nil)
	other, _ := e.seed(t, "win-b.lab.test", testIP, true)
	a := winrm(e.asset, false)
	a.Name = "win-a.lab.test"
	b := winrm(other, false)
	b.Name = "win-b.lab.test"
	e.devices[e.asset], e.devices[other] = a, b

	for _, id := range []string{e.asset, other} {
		ws := writeSpec(e, writeCanary, nil)
		ws.AssetID = id
		if err := e.svc.Mutate(context.Background(), op, ws); err != nil {
			t.Fatalf("设备 %s 的写操作失败: %v", id, err)
		}
	}
	if len(e.conf.reqs) != 2 {
		t.Fatalf("应弹出两次确认框，实际 %d 次", len(e.conf.reqs))
	}
	names := []string{"win-a.lab.test", "win-b.lab.test"}
	for i, r := range e.conf.reqs {
		if !strings.Contains(r.Summary, names[i]) || !strings.Contains(r.SummaryEN, names[i]) {
			t.Fatalf("第 %d 次确认框的摘要应包含设备名 %s: %q / %q", i, names[i], r.Summary, r.SummaryEN)
		}
		if !strings.Contains(r.Summary, "写测试") || !strings.Contains(r.SummaryEN, "write test") {
			t.Fatalf("第 %d 次确认框的摘要应保留操作内容: %q / %q", i, r.Summary, r.SummaryEN)
		}
		if len(r.Targets) == 0 || !strings.Contains(r.Targets[0], names[i]) {
			t.Fatalf("第 %d 次确认框的目标应包含设备名 %s: %v", i, names[i], r.Targets)
		}
	}
	first, second := e.conf.reqs[0], e.conf.reqs[1]
	if first.Summary == second.Summary || first.SummaryEN == second.SummaryEN || first.Targets[0] == second.Targets[0] {
		t.Fatalf("两台设备的确认框文本不应相同: %q / %q", first.Summary, second.Summary)
	}
}

// 通过确认：写脚本只发出一次；Interpret 的结果并入结果审计；审计只记脚本哈希，不记脚本本身。
func TestWriteAllowedRunsScriptOnceAndAuditsStateWithoutScript(t *testing.T) {
	e := writeReady(t, time.Minute)
	writes := e.useWriteSession(`{"state":"Stopped"}`, nil)
	ws := writeSpec(e, "Write-Output '"+writeCanary+"'", func(out json.RawMessage) (map[string]any, error) {
		var got struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(out, &got); err != nil {
			return nil, err
		}
		return map[string]any{"after": got.State}, nil
	})
	if err := e.svc.Mutate(context.Background(), op, ws); err != nil {
		t.Fatal(err)
	}
	if writes.Load() != 1 {
		t.Fatalf("写脚本应只发出一次，实际 %d 次", writes.Load())
	}
	if len(e.conf.reqs) != 1 || e.conf.reqs[0].Risk != access.RiskHigh {
		t.Fatalf("写动作应以高风险弹出一次确认框: %+v", e.conf.reqs)
	}
	got := outcomeOf(t, e)
	if got.Result != store.ResultOK {
		t.Fatalf("结果审计 = %s，想要 %s", got.Result, store.ResultOK)
	}
	var detail map[string]any
	if err := json.Unmarshal(got.Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["after"] != "Stopped" || detail["ok"] != true {
		t.Fatalf("结果审计缺少 Interpret 的结果或 ok 标记: %v", detail)
	}
	raw, err := json.Marshal(e.audits(t))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), writeCanary) {
		t.Fatal("写脚本内容不得进入审计记录")
	}
}

// Interpret 判定失败：原样返回该错误，结果审计记为 error。
func TestWriteInterpretFailureIsReturnedAndAudited(t *testing.T) {
	e := writeReady(t, time.Minute)
	e.useWriteSession("{}", nil)
	boom := errors.New("服务拒绝停止")
	err := e.svc.Mutate(context.Background(), op, writeSpec(e, writeCanary, func(json.RawMessage) (map[string]any, error) {
		return nil, boom
	}))
	if !errors.Is(err, boom) {
		t.Fatalf("应原样返回 Interpret 的错误，got %v", err)
	}
	if got := outcomeOf(t, e); got.Result != store.ResultError {
		t.Fatalf("结果审计 = %s，想要 %s", got.Result, store.ResultError)
	}
}

// 写脚本返回前出错（连接中断、取消后无法确认远端退出）：按 remote.state_unknown 处理，不当作失败，审计 ok=false。
func TestWriteTransportErrorIsStateUnknown(t *testing.T) {
	for _, tc := range []struct {
		name             string
		cause            error
		cancelUnverified bool
	}{
		{"连接中断", errors.New("connection reset by peer"), false},
		{"取消后无法确认远端退出", remote.ErrCancelUnverified, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := writeReady(t, time.Minute)
			writes := e.useWriteSession("{}", tc.cause)
			err := e.svc.Mutate(context.Background(), op, writeSpec(e, writeCanary, nil))
			if codeOf(err) != CodeStateUnknown {
				t.Fatalf("应返回 %s，got %v", CodeStateUnknown, err)
			}
			if writes.Load() != 1 {
				t.Fatalf("写脚本应发出一次，实际 %d 次", writes.Load())
			}
			got := outcomeOf(t, e)
			var detail map[string]any
			if err := json.Unmarshal(got.Detail, &detail); err != nil {
				t.Fatal(err)
			}
			if got.Result != store.ResultError || detail["ok"] != false {
				t.Fatalf("结果审计应为 error 且 ok=false: result=%s detail=%v", got.Result, detail)
			}
			if (detail["cancel_unverified"] == true) != tc.cancelUnverified {
				t.Fatalf("cancel_unverified 标记错误: %v", detail)
			}
		})
	}
}

// 同一设备上已有写操作（包括它等待确认的时间）时，另一写请求立即 fail-fast，不拨号、不排队；查询不占用写互斥。
func TestWriteBusyDeviceFailsFastAndQueriesStillRun(t *testing.T) {
	e := writeReady(t, time.Minute)
	writes := e.useWriteSession("{}", nil)
	entered, release := make(chan struct{}), make(chan struct{})
	e.g.SetConfirmer(confirmFunc(func(context.Context, access.ConfirmRequest) (bool, error) {
		close(entered)
		<-release
		return true, nil
	}))
	done := make(chan error, 1)
	go func() { done <- e.svc.Mutate(context.Background(), op, writeSpec(e, writeCanary, nil)) }()
	<-entered
	if got := codeOf(e.svc.Mutate(context.Background(), op, writeSpec(e, writeCanary, nil))); got != CodeTargetBusy {
		t.Fatalf("同设备第二个写请求应返回 %s，got %q", CodeTargetBusy, got)
	}
	var rows []json.RawMessage
	q := ExecRequest{AssetID: e.asset, CredentialID: testCredID, Spec: remote.Command{Line: "Get-Thing", PowerShell: true}}
	if err := e.svc.QueryArray(context.Background(), op, q, 2, &rows); err != nil {
		t.Fatalf("查询不应被写互斥挡住: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := e.d.dialCount(); n != 1 {
		t.Fatalf("拒绝的写请求不得拨号：预检 1 次，之后的查询与写路径复用同一会话，应共 1 次拨号；实际 %d 次", n)
	}
	if writes.Load() != 1 {
		t.Fatalf("写脚本应只发出一次，实际 %d 次", writes.Load())
	}
}

// 预检结束即释放会话租约：确认框挂着期间，空闲会话可以被清扫回收（不能占着连接池的会话等人工点确认）。
func TestWriteReleasesLeaseBeforeConfirm(t *testing.T) {
	e := writeReady(t, 5*time.Millisecond)
	e.useWriteSession("{}", nil)
	swept := -1
	e.g.SetConfirmer(confirmFunc(func(context.Context, access.ConfirmRequest) (bool, error) {
		time.Sleep(20 * time.Millisecond)
		swept = e.svc.pool.Sweep()
		return false, nil
	}))
	err := e.svc.Mutate(context.Background(), op, writeSpec(e, writeCanary, nil))
	if got := denyCode(err); got != "access.confirm_declined" {
		t.Fatalf("测试确认框应被取消，got %q (%v)", got, err)
	}
	if swept != 1 {
		t.Fatalf("确认框等待期间预检会话应已释放并可回收：清扫回收 %d 个，想要 1 个", swept)
	}
}

// 确认框挂着期间切回只读：确认后复核失败，写脚本不发出。
func TestWriteReadOnlyFlippedDuringConfirmSendsNoWriteScript(t *testing.T) {
	e := writeReady(t, time.Minute)
	writes := e.useWriteSession("{}", nil)
	e.g.SetConfirmer(confirmFunc(func(ctx context.Context, _ access.ConfirmRequest) (bool, error) {
		if err := e.g.SetReadOnly(ctx, op, true); err != nil {
			t.Error(err)
		}
		return true, nil
	}))
	err := e.svc.Mutate(context.Background(), op, writeSpec(e, writeCanary, nil))
	if got := denyCode(err); got != "access.read_only" {
		t.Fatalf("确认期间切回只读应按 access.read_only 拒绝，got %q (%v)", got, err)
	}
	if writes.Load() != 0 {
		t.Fatalf("只读复核失败后不得发出写脚本，实际 %d 次", writes.Load())
	}
	if n := e.d.dialCount(); n != 1 {
		t.Fatalf("只读复核失败后不得为写操作再次拨号：应只有预检的 1 次，实际 %d 次", n)
	}
}

// 确认后、拨号期间切回只读：会话建好后第二次复核失败，写脚本不发出。
func TestWriteReadOnlyFlippedDuringDialSendsNoWriteScript(t *testing.T) {
	e := writeReady(t, time.Minute)
	writes := e.useWriteSession("{}", nil)
	e.g.SetConfirmer(confirmFunc(func(ctx context.Context, _ access.ConfirmRequest) (bool, error) {
		// 回收预检留下的空闲会话，使写路径必须重新拨号；只在写路径的这次拨号中切回只读。
		e.svc.RecycleAll("测试：强制重拨")
		e.d.mu.Lock()
		e.d.during = func() {
			if err := e.g.SetReadOnly(ctx, op, true); err != nil {
				t.Error(err)
			}
		}
		e.d.mu.Unlock()
		return true, nil
	}))
	err := e.svc.Mutate(context.Background(), op, writeSpec(e, writeCanary, nil))
	if got := denyCode(err); got != "access.read_only" {
		t.Fatalf("拨号期间切回只读应按 access.read_only 拒绝，got %q (%v)", got, err)
	}
	if writes.Load() != 0 {
		t.Fatalf("拨号期间切回只读后不得发出写脚本，实际 %d 次", writes.Load())
	}
	if n := e.d.dialCount(); n != 2 {
		t.Fatalf("应为预检与写路径各拨号一次，实际 %d 次", n)
	}
}

// 动作已经成功、结果审计写不进去：返回 access.audit_outcome_failed，调用方据此告知「已生效、审计不完整」。
func TestWriteAuditFailureAfterSuccessIsOutcomeError(t *testing.T) {
	fa := &flakyAudit{}
	e := setupWith(t, nil, time.Minute, func(r store.AuditRepo) store.AuditRepo {
		fa.AuditRepo = r
		return fa
	})
	e.writeMode(t)
	writes := e.useWriteSession("{}", nil)
	ws := writeSpec(e, writeCanary, func(json.RawMessage) (map[string]any, error) {
		fa.fail.Store(true) // 写脚本已返回、结果审计写入前，审计盘写满
		return nil, nil
	})
	err := e.svc.Mutate(context.Background(), op, ws)
	if codeOf(err) != access.CodeAuditOutcomeFailed {
		t.Fatalf("动作成功而结果审计失败应返回 %s，got %v", access.CodeAuditOutcomeFailed, err)
	}
	if writes.Load() != 1 {
		t.Fatalf("写脚本应发出一次，实际 %d 次", writes.Load())
	}
}
