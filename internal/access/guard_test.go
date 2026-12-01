package access

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

type fakeConfirmer struct {
	answer bool
	err    error
	calls  []ConfirmRequest
}

func (f *fakeConfirmer) Confirm(_ context.Context, r ConfirmRequest) (bool, error) {
	f.calls = append(f.calls, r)
	return f.answer, f.err
}

// setup 返回已开启写模式的 Guard（绕过确认直接写存储；默认只读与到期行为由 TestDefaultIsReadOnly 等专测覆盖）。
func setup(t *testing.T) (*Guard, *audit.Recorder, store.Store) {
	t.Helper()
	g, rec, db := setupDefault(t)
	if err := g.persistWriteMode(context.Background(), true, time.Now().Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	return g, rec, db
}

// setupDefault 返回全新安装状态的 Guard（默认只读）。
func setupDefault(t *testing.T) (*Guard, *audit.Recorder, store.Store) {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	return NewGuard(db, rec, nil, nil), rec, db
}

func records(t *testing.T, rec *audit.Recorder) []store.AuditRecord {
	t.Helper()
	rs, _, err := rec.List(context.Background(), store.AuditFilter{}, store.Page{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestAllowedWriteIsAuditedInTwoPhases(t *testing.T) {
	g, rec, _ := setup(t)
	ctx := context.Background()
	gr, err := g.Check(ctx, Request{Actor: Local("alice"), Action: ActDomainCreate, TargetType: "domain", TargetID: "d1", Detail: map[string]any{"name": "lab"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := gr.Done(ctx, nil, map[string]any{"id": "d1"}); err != nil {
		t.Fatal(err)
	}
	_ = gr.Done(ctx, errors.New("ignored second call"), nil) // 只记一次

	rs := records(t, rec)
	if len(rs) != 2 {
		t.Fatalf("records = %d, want 2 (decision+outcome)", len(rs))
	}
	var dec, out store.AuditRecord
	for _, r := range rs {
		if r.Phase == store.PhaseDecision {
			dec = r
		} else {
			out = r
		}
	}
	if dec.RequestID == "" || dec.RequestID != out.RequestID || dec.RequestID != gr.RequestID() {
		t.Fatalf("request id 未关联: %q %q %q", dec.RequestID, out.RequestID, gr.RequestID())
	}
	if dec.Result != store.ResultAllowed || out.Result != store.ResultOK || dec.Actor != "local:alice" {
		t.Fatalf("unexpected: %+v %+v", dec, out)
	}
	if v, _ := rec.Verify(ctx); !v.OK || v.Checked != 2 {
		t.Fatalf("verify = %+v", v)
	}
}

func TestOutcomeRecordsError(t *testing.T) {
	g, rec, _ := setup(t)
	ctx := context.Background()
	gr, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActCredentialCreate})
	if err != nil {
		t.Fatal(err)
	}
	_ = gr.Done(ctx, errors.New("boom password=hunter2"), nil)
	for _, r := range records(t, rec) {
		if r.Phase == store.PhaseOutcome {
			if r.Result != store.ResultError {
				t.Fatalf("result = %s", r.Result)
			}
			if string(r.Detail) == "" || contains(string(r.Detail), "hunter2") {
				t.Fatalf("detail 未脱敏: %s", r.Detail)
			}
			return
		}
	}
	t.Fatal("没有 outcome 记录")
}

func contains(s, sub string) bool { return len(sub) > 0 && len(s) >= len(sub) && indexOf(s, sub) >= 0 }
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestReadsAreNotAuditedWhenAllowed(t *testing.T) {
	g, rec, _ := setup(t)
	if _, err := g.Check(context.Background(), Request{Actor: Local("a"), Action: ActDomainRead}); err != nil {
		t.Fatal(err)
	}
	if n := len(records(t, rec)); n != 0 {
		t.Fatalf("读取不应审计，got %d", n)
	}
}

func TestGlobalReadOnlyDeniesWritesAndAuditsDenial(t *testing.T) {
	g, rec, _ := setup(t)
	ctx := context.Background()
	if err := g.SetReadOnly(ctx, Local("a"), true); err != nil {
		t.Fatal(err)
	}
	_, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDomainCreate})
	var de *DeniedError
	if !errors.Is(err, ErrDenied) || !errors.As(err, &de) || de.Code != "access.read_only" {
		t.Fatalf("err = %v", err)
	}
	// 读仍可用
	if _, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDomainRead}); err != nil {
		t.Fatalf("只读模式下读取被拒绝: %v", err)
	}
	var denied int
	for _, r := range records(t, rec) {
		if r.Result == store.ResultDenied && r.Action == ActDomainCreate {
			denied++
		}
	}
	if denied != 1 {
		t.Fatalf("denied 审计 = %d", denied)
	}
}

func TestDisablingReadOnlyIsHighRiskAndNeedsConfirmation(t *testing.T) {
	g, rec, _ := setup(t)
	ctx := context.Background()
	if err := g.SetReadOnly(ctx, Local("a"), true); err != nil {
		t.Fatal(err)
	}
	// 没有确认器：fail closed
	if err := g.SetReadOnly(ctx, Local("a"), false); !errors.Is(err, ErrDenied) {
		t.Fatalf("无确认器时应拒绝，got %v", err)
	}
	if ro, _ := g.GlobalReadOnly(ctx); !ro {
		t.Fatal("只读被绕过")
	}
	// 操作员拒绝
	c := &fakeConfirmer{answer: false}
	g.SetConfirmer(c)
	clk := &fakeClock{t: time.Now()}
	g.now = clk.Now
	if err := g.SetReadOnly(ctx, Local("a"), false); !errors.Is(err, ErrDenied) {
		t.Fatalf("操作员拒绝后应被拒绝，got %v", err)
	}
	// 操作员同意（冷却期过后）
	c.answer = true
	clk.advance(DeclineCooldown + time.Second)
	if err := g.SetReadOnly(ctx, Local("a"), false); err != nil {
		t.Fatal(err)
	}
	if ro, _ := g.GlobalReadOnly(ctx); ro {
		t.Fatal("同意后只读应已关闭")
	}
	if len(c.calls) != 2 || c.calls[0].Risk != RiskHigh {
		t.Fatalf("confirm calls = %+v", c.calls)
	}
	if v, _ := rec.Verify(ctx); !v.OK {
		t.Fatalf("verify = %+v", v)
	}
}

func TestEnablingReadOnlyNeedsNoConfirmation(t *testing.T) {
	g, _, _ := setup(t)
	if err := g.SetReadOnly(context.Background(), Local("a"), true); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownActionAndBadActorDenied(t *testing.T) {
	g, rec, _ := setup(t)
	ctx := context.Background()
	if _, err := g.Check(ctx, Request{Actor: Local("a"), Action: "nope.nope"}); !errors.Is(err, ErrDenied) {
		t.Fatalf("未注册动作应拒绝: %v", err)
	}
	if _, err := g.Check(ctx, Request{Actor: "root", Action: ActDomainRead}); !errors.Is(err, ErrDenied) {
		t.Fatalf("非法 Actor 应拒绝: %v", err)
	}
	if n := len(records(t, rec)); n != 2 {
		t.Fatalf("两次拒绝都应审计, got %d", n)
	}
}

func TestMCPCannotRunHighRisk(t *testing.T) {
	g, _, _ := setup(t)
	c := &fakeConfirmer{answer: true}
	g.SetConfirmer(c)
	_, err := g.Check(context.Background(), Request{Actor: MCP("claude"), Action: ActDomainUpdate, Risk: RiskHigh})
	if !errors.Is(err, ErrDenied) || len(c.calls) != 0 {
		t.Fatalf("MCP 不能触发确认框: err=%v calls=%d", err, len(c.calls))
	}
}

func TestHighRiskConfirmFlow(t *testing.T) {
	g, _, _ := setup(t)
	ctx := context.Background()
	req := Request{Actor: Local("a"), Action: ActDomainUpdate, Risk: RiskHigh, Summary: "启用跳过 TLS 校验"}
	if _, err := g.Check(ctx, req); !errors.Is(err, ErrDenied) {
		t.Fatalf("无确认器应拒绝: %v", err)
	}
	g.SetConfirmer(&fakeConfirmer{err: errors.New("no window")})
	if _, err := g.Check(ctx, req); !errors.Is(err, ErrDenied) {
		t.Fatalf("确认出错应拒绝: %v", err)
	}
	clk := &fakeClock{t: time.Now()}
	g.now = clk.Now
	clk.advance(DeclineCooldown + time.Second) // 出错同样进入冷却
	c := &fakeConfirmer{answer: true}
	g.SetConfirmer(c)
	gr, err := g.Check(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	_ = gr.Done(ctx, nil, nil)
	if c.calls[0].Summary != "启用跳过 TLS 校验" {
		t.Fatalf("summary = %q", c.calls[0].Summary)
	}
}

func TestDomainReadOnlyOnlyBlocksTargetWrites(t *testing.T) {
	g, _, st := setup(t)
	ctx := context.Background()
	now := store.Now()
	created := store.Domain{ID: store.NewID(), ProjectID: store.DefaultProjectID, Name: "lab", DNSName: "lab.test", BaseDN: "DC=lab,DC=test",
		Servers: []store.Server{{Host: "dc1"}}, Port: 389, Transport: "ldap", AuthType: "simple", ReadOnly: true, TimeoutSec: 10, CreatedAt: now, UpdatedAt: now}
	if err := st.Domains().Create(ctx, created); err != nil {
		t.Fatal(err)
	}
	// 修改域配置本身（非 Target）不被域只读挡住，否则无法关闭域的只读。
	if _, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDomainUpdate, DomainID: created.ID}); err != nil {
		t.Fatalf("域配置更新被域只读挡住: %v", err)
	}
	// 注册一个改目标的动作，应被挡住。
	acts := DefaultActions()
	acts["directory.write"] = ActionSpec{Write: true, Target: true, AuditAllowed: true}
	g2 := NewGuard(st, audit.New(st.Audit()), nil, acts)
	_, err := g2.Check(ctx, Request{Actor: Local("a"), Action: "directory.write", DomainID: created.ID})
	var de *DeniedError
	if !errors.As(err, &de) || de.Code != "access.domain_read_only" {
		t.Fatalf("err = %v", err)
	}
}

func TestPolicyDeniesOtherProject(t *testing.T) {
	g, _, _ := setup(t)
	_, err := g.Check(context.Background(), Request{Actor: Local("a"), Action: ActDomainRead, ProjectID: "other"})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("P1 只允许默认项目: %v", err)
	}
}

func TestCorruptReadOnlyValueFailsClosed(t *testing.T) {
	g, _, st := setup(t)
	ctx := context.Background()
	if err := st.Security().Set(ctx, SettingReadOnly, []byte(`"garbage"`)); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDomainCreate}); !errors.Is(err, ErrDenied) {
		t.Fatalf("损坏的只读值应按只读处理: %v", err)
	}
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// 操作员取消后进入冷却：连环调用不会再弹框；冷却过后恢复。
func TestDeclineCooldownThrottlesDialogs(t *testing.T) {
	g, rec, _ := setup(t)
	clk := &fakeClock{t: time.Now()}
	g.now = clk.Now
	c := &fakeConfirmer{answer: false}
	g.SetConfirmer(c)
	ctx := context.Background()
	req := Request{Actor: Local("a"), Action: ActDomainUpdate, Risk: RiskHigh, Summary: "x"}
	for i := 0; i < 5; i++ {
		_, err := g.Check(ctx, req)
		var de *DeniedError
		if !errors.As(err, &de) {
			t.Fatalf("err = %v", err)
		}
		want := "access.confirm_rate_limited"
		if i == 0 {
			want = "access.confirm_declined"
		}
		if de.Code != want {
			t.Fatalf("第 %d 次: code = %s, want %s", i, de.Code, want)
		}
	}
	if len(c.calls) != 1 {
		t.Fatalf("5 次调用只应弹 1 次框，got %d", len(c.calls))
	}
	// 其他动作不受影响
	if _, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActCredentialDelete, Risk: RiskHigh}); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if len(c.calls) != 2 {
		t.Fatalf("不同动作应各自弹框，got %d", len(c.calls))
	}
	clk.advance(DeclineCooldown + time.Millisecond)
	c.answer = true
	if _, err := g.Check(ctx, req); err != nil {
		t.Fatalf("冷却结束后应可再次确认: %v", err)
	}
	// 所有拒绝都有审计。
	var rl int
	for _, r := range records(t, rec) {
		if strings.Contains(string(r.Detail), "access.confirm_rate_limited") {
			rl++
		}
	}
	if rl != 4 {
		t.Fatalf("rate_limited 审计 = %d", rl)
	}
}

// 同一动作的确认框同时只能有一个；并发请求被拒绝而不是叠出第二个框。
func TestConcurrentConfirmIsSerialized(t *testing.T) {
	g, _, _ := setup(t)
	started, release := make(chan struct{}), make(chan struct{})
	g.SetConfirmer(blockingConfirmer{started: started, release: release})
	ctx := context.Background()
	req := Request{Actor: Local("a"), Action: ActDomainUpdate, Risk: RiskHigh}
	done := make(chan error, 1)
	go func() { _, err := g.Check(ctx, req); done <- err }()
	<-started
	_, err := g.Check(ctx, req)
	var de *DeniedError
	if !errors.As(err, &de) || de.Code != "access.confirm_busy" {
		t.Fatalf("err = %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("第一个请求应通过: %v", err)
	}
}

type blockingConfirmer struct{ started, release chan struct{} }

func (b blockingConfirmer) Confirm(context.Context, ConfirmRequest) (bool, error) {
	close(b.started)
	<-b.release
	return true, nil
}

func TestCancelledOutcome(t *testing.T) {
	g, rec, _ := setup(t)
	ctx := context.Background()
	gr, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActCredentialCreate})
	if err != nil {
		t.Fatal(err)
	}
	_ = gr.Done(ctx, context.Canceled, nil)
	for _, r := range records(t, rec) {
		if r.Phase == store.PhaseOutcome && r.Result != store.ResultCancelled {
			t.Fatalf("result = %s", r.Result)
		}
	}
}

func TestConfirmRequestCarriesTargetsAndDigest(t *testing.T) {
	g, _, _ := setup(t)
	c := &fakeConfirmer{answer: true}
	g.SetConfirmer(c)
	_, err := g.Check(context.Background(), Request{Actor: Local("a"), Action: ActDomainUpdate, Risk: RiskHigh, Summary: "s", Targets: []string{"a", "b"}, Digest: "abc123"})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.calls[0]; len(got.Targets) != 2 || got.Digest != "abc123" {
		t.Fatalf("%+v", got)
	}
}

type codedErr struct{}

func (codedErr) Error() string     { return "boom" }
func (codedErr) ErrorCode() string { return "ldap.bind.failed" }

func TestOutcomeCarriesErrorCodeAndDuration(t *testing.T) {
	g, rec, _ := setup(t)
	ctx := context.Background()
	gr, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActCredentialCreate})
	if err != nil {
		t.Fatal(err)
	}
	_ = gr.Done(ctx, codedErr{}, nil)
	var found bool
	for _, r := range records(t, rec) {
		if r.Phase != store.PhaseOutcome {
			continue
		}
		found = true
		var d map[string]any
		if err := json.Unmarshal(r.Detail, &d); err != nil {
			t.Fatal(err)
		}
		if d["error_code"] != "ldap.bind.failed" {
			t.Fatalf("detail = %v", d)
		}
		if _, ok := d["duration_ms"]; !ok {
			t.Fatalf("缺少 duration_ms: %v", d)
		}
	}
	if !found {
		t.Fatal("没有结果记录")
	}
}

func TestDefaultIsReadOnly(t *testing.T) {
	g, _, _ := setupDefault(t)
	ctx := context.Background()
	if ro, err := g.GlobalReadOnly(ctx); err != nil || !ro {
		t.Fatalf("全新安装应为只读: ro=%v err=%v", ro, err)
	}
	_, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDomainCreate})
	var de *DeniedError
	if !errors.As(err, &de) || de.Code != "access.read_only" {
		t.Fatalf("err = %v", err)
	}
}

func TestWriteModeExpiresAutomatically(t *testing.T) {
	g, rec, _ := setupDefault(t)
	ctx := context.Background()
	c := &fakeConfirmer{answer: true}
	g.SetConfirmer(c)
	clk := &fakeClock{t: time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)}
	g.now = clk.Now
	if err := g.EnableWriteMode(ctx, Local("a"), 0); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.calls[0].Summary, "45 分钟") {
		t.Fatalf("确认框须写明时长，got %q", c.calls[0].Summary)
	}
	until, ok, _ := g.WriteUntil(ctx)
	if !ok || !until.Equal(clk.Now().Add(45*time.Minute)) {
		t.Fatalf("until = %v ok=%v", until, ok)
	}
	if _, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDomainCreate}); err != nil {
		t.Fatalf("写模式内应放行: %v", err)
	}
	// 未到期：ExpireWriteMode 什么也不做
	if exp, err := g.ExpireWriteMode(ctx); err != nil || exp {
		t.Fatalf("未到期不应落回只读: %v %v", exp, err)
	}
	clk.advance(45*time.Minute + time.Second)
	// 即使定时器没跑，判定也立即按只读处理
	_, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDomainCreate})
	var de *DeniedError
	if !errors.As(err, &de) || de.Code != "access.write_expired" {
		t.Fatalf("到期后应拒绝: %v", err)
	}
	if exp, err := g.ExpireWriteMode(ctx); err != nil || !exp {
		t.Fatalf("到期应落回只读并审计: %v %v", exp, err)
	}
	if exp, _ := g.ExpireWriteMode(ctx); exp {
		t.Fatal("重复调用不应再记审计")
	}
	var sys int
	for _, r := range records(t, rec) {
		if r.Actor == string(System) && r.Action == ActEnableReadOnly {
			sys++
		}
	}
	if sys != 2 { // 判定 + 结果
		t.Fatalf("系统审计记录数 = %d", sys)
	}
}

func TestWriteWindowIsClamped(t *testing.T) {
	g, _, _ := setupDefault(t)
	g.SetConfirmer(&fakeConfirmer{answer: true})
	clk := &fakeClock{t: time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)}
	g.now = clk.Now
	if err := g.EnableWriteMode(context.Background(), Local("a"), 1000*time.Hour); err != nil {
		t.Fatal(err)
	}
	until, _, _ := g.WriteUntil(context.Background())
	if !until.Equal(clk.Now().Add(MaxWriteWindow)) {
		t.Fatalf("until = %v", until)
	}
}

func TestDistinctApproverBlocksSelfConfirmButCanBeRelaxed(t *testing.T) {
	g, _, _ := setup(t)
	ctx := context.Background()
	c := &fakeConfirmer{answer: true}
	g.SetConfirmer(c)
	clk := &fakeClock{t: time.Now()}
	g.now = clk.Now
	if err := g.SetDistinctApprover(ctx, Local("a"), true); err != nil {
		t.Fatal(err) // 收紧：低风险，不弹框
	}
	if len(c.calls) != 0 {
		t.Fatalf("收紧不应弹框: %d", len(c.calls))
	}
	_, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDomainDelete, Risk: RiskHigh, Summary: "x"})
	var de *DeniedError
	if !errors.As(err, &de) || de.Code != "access.approver_required" || len(c.calls) != 0 {
		t.Fatalf("应在弹框前拒绝: %v calls=%d", err, len(c.calls))
	}
	// 放松：高风险，本人经原生确认框确认
	if err := g.SetDistinctApprover(ctx, Local("a"), false); err != nil {
		t.Fatal(err)
	}
	if len(c.calls) != 1 || c.calls[0].Risk != RiskHigh {
		t.Fatalf("放松应弹一次高风险确认: %+v", c.calls)
	}
	clk.advance(DeclineCooldown + time.Second)
	if _, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDomainDelete, Risk: RiskHigh, Summary: "x"}); err != nil {
		t.Fatalf("放松后本人确认应放行: %v", err)
	}
}

// Actor 名字部分须与 Local/MCP 构造函数的规则一致（无空白、无冒号）。
func TestActorKindValidatesName(t *testing.T) {
	for a, want := range map[Actor]string{
		Local("alice"): "local", MCP("claude"): "mcp", System: "system",
		"local:a b": "", "local:x:y": "", "local:": "", "mcp:a b": "", "mcp:": "", "other:x": "",
	} {
		if got := a.Kind(); got != want {
			t.Errorf("Actor(%q).Kind() = %q, want %q", string(a), got, want)
		}
	}
}

// 风险等级由动作注册表决定，而不是调用方：放开类动作在注册表里就是 high。
func TestRegistryDecidesLoosenRisk(t *testing.T) {
	reg := DefaultActions()
	for a, want := range map[string]Risk{
		ActEnableReadOnly: RiskLow, ActDisableReadOnly: RiskHigh,
		ActEnableDistinctApprover: RiskLow, ActDisableDistinctApprover: RiskHigh,
	} {
		if got := reg[a].MinRisk; got != want {
			t.Errorf("%s 的 MinRisk = %q, want %q", a, got, want)
		}
	}
}

// 确认框的英文摘要原样传给 Confirmer（原生确认框按界面语言选择）。
func TestConfirmRequestCarriesSummaryEN(t *testing.T) {
	g, _, _ := setup(t)
	c := &fakeConfirmer{answer: true}
	g.SetConfirmer(c)
	req := Request{Actor: Local("a"), Action: ActDomainUpdate, Risk: RiskHigh, Summary: "启用跳过 TLS 校验", SummaryEN: "Skip TLS verification"}
	if _, err := g.Check(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if len(c.calls) != 1 || c.calls[0].Summary != req.Summary || c.calls[0].SummaryEN != req.SummaryEN {
		t.Fatalf("calls = %+v", c.calls)
	}
}

// advancingConfirmer 在「确认框挂着」期间推进时钟或切回只读，然后才回答。
type advancingConfirmer struct {
	during func()
	answer bool
}

func (a *advancingConfirmer) Confirm(context.Context, ConfirmRequest) (bool, error) {
	a.during()
	return a.answer, nil
}

// 确认框没有超时：它挂着期间写模式到期，确认后不得再放行写入（只读闸门不能被绕过）。
func TestWriteModeExpiringDuringConfirmDeniesAfterConfirm(t *testing.T) {
	ctx := context.Background()
	g, rec, _ := setup(t)
	clk := &fakeClock{t: time.Now()}
	g.now = clk.Now
	g.SetConfirmer(&advancingConfirmer{answer: true, during: func() { clk.advance(25 * time.Hour) }})
	_, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDirectoryDelete, DomainID: "d1", Risk: RiskHigh})
	var de *DeniedError
	if !errors.As(err, &de) || de.Code != "access.write_expired" {
		t.Fatalf("确认期间写模式到期后应按 access.write_expired 拒绝，got %v", err)
	}
	var denied, allowed int
	for _, r := range records(t, rec) {
		if r.Action != ActDirectoryDelete {
			continue
		}
		switch r.Result {
		case store.ResultDenied:
			denied++
		case store.ResultAllowed:
			allowed++
		}
	}
	if denied != 1 || allowed != 0 {
		t.Fatalf("应只有一条拒绝判定、没有放行判定: denied=%d allowed=%d", denied, allowed)
	}
}

// 确认期间被手动切回只读，同样拒绝。
func TestSetReadOnlyDuringConfirmDeniesAfterConfirm(t *testing.T) {
	ctx := context.Background()
	g, _, _ := setup(t)
	g.SetConfirmer(&advancingConfirmer{answer: true, during: func() {
		if err := g.persistWriteMode(ctx, false, time.Time{}); err != nil {
			t.Error(err)
		}
	}})
	_, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDirectoryDelete, DomainID: "d1", Risk: RiskHigh})
	var de *DeniedError
	if !errors.As(err, &de) || de.Code != "access.read_only" {
		t.Fatalf("got %v", err)
	}
}

// Finish 在动作成功但结果审计写失败时返回带错误码的 AuditOutcomeError，且不吞掉动作自己的错误。
func TestFinishReportsOutcomeAuditFailureWithCode(t *testing.T) {
	ctx := context.Background()
	g, _, db := setup(t)
	flaky := &failOutcomeRepo{AuditRepo: db.Audit()}
	g.rec = audit.New(flaky)
	gr, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDirectoryModify, DomainID: "d1"})
	if err != nil {
		t.Fatal(err)
	}
	flaky.fail = true
	ferr := gr.Finish(ctx, nil, nil)
	var ao *AuditOutcomeError
	if !errors.As(ferr, &ao) || ao.ErrorCode() != CodeAuditOutcomeFailed {
		t.Fatalf("got %v", ferr)
	}
}

type failOutcomeRepo struct {
	store.AuditRepo
	fail bool
}

func (f *failOutcomeRepo) AppendChained(ctx context.Context, build func(prev *store.AuditRecord) (store.AuditRecord, error)) (store.AuditRecord, error) {
	if f.fail {
		return store.AuditRecord{}, errors.New("audit disk full")
	}
	return f.AuditRepo.AppendChained(ctx, build)
}

// 启动策略：开启「以只读启动」时，即使意图审计写不进去，未到期的写窗口也必须被丢弃（fail-closed）。
func TestApplyStartupPolicyFailsClosedWhenAuditFails(t *testing.T) {
	ctx := context.Background()
	g, _, db := setup(t) // 写模式开启 24h
	flaky := &failOutcomeRepo{AuditRepo: db.Audit(), fail: true}
	g.rec = audit.New(flaky)
	if ro, _, err := g.writeState(ctx); err != nil || ro {
		t.Fatalf("前置：应处于写模式 ro=%v err=%v", ro, err)
	}
	reverted, err := g.ApplyStartupPolicy(ctx)
	if err == nil {
		t.Fatal("审计失败应报告错误")
	}
	if !reverted {
		t.Fatal("审计失败时仍应回到只读")
	}
	if ro, _, werr := g.writeState(ctx); werr != nil || !ro {
		t.Fatalf("审计失败后必须是只读: ro=%v err=%v", ro, werr)
	}
}

// 批次确认覆盖：导入批次经原生确认一次，批次内的高风险单条请求不再弹框，但照常判定并在审计里标明所属批次。
func TestCoveredHighRiskRequestsSkipConfirmButStayAudited(t *testing.T) {
	g, rec, _ := setup(t)
	ctx := context.Background()
	c := &fakeConfirmer{answer: true}
	g.SetConfirmer(c)
	actor := Local("op")
	batch, err := g.Check(ctx, Request{Actor: actor, Action: ActDirectoryImport, Summary: "导入 LDIF"})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.calls) != 1 || c.calls[0].Risk != RiskHigh {
		t.Fatalf("批次应恰好确认一次: %+v", c.calls)
	}
	one := Request{Actor: actor, Action: ActDirectoryDelete, Risk: RiskHigh, Covered: batch}
	for i := 0; i < 3; i++ {
		gr, err := g.Check(ctx, one)
		if err != nil {
			t.Fatalf("第 %d 条: %v", i, err)
		}
		_ = gr.Done(ctx, nil, nil)
	}
	if len(c.calls) != 1 {
		t.Fatalf("批次内的单条不应再弹框: %d 次", len(c.calls))
	}
	found := 0
	for _, r := range records(t, rec) {
		if r.Action == ActDirectoryDelete && r.Phase == store.PhaseDecision && strings.Contains(string(r.Detail), batch.RequestID()) {
			found++
		}
	}
	if found != 3 {
		t.Fatalf("判定审计应写明所属批次 %s，得到 %d 条", batch.RequestID(), found)
	}

	// 不满足条件的覆盖一律拒绝，且不会因此弹框：其他发起者 / 其他域 / 非导入批次 / 已结束批次。
	bad := []Request{
		{Actor: Local("other"), Action: ActDirectoryDelete, Risk: RiskHigh, Covered: batch},
		{Actor: actor, Action: ActDirectoryDelete, Risk: RiskHigh, DomainID: "d2", Covered: batch},
	}
	for i, r := range bad {
		if _, err := g.Check(ctx, r); !errors.Is(err, ErrDenied) {
			t.Fatalf("案例 %d 应拒绝: %v", i, err)
		}
	}
	// 导入批次自己不能被另一个导入批次覆盖（否则可以绕过它自己的确认框）。
	if _, err := g.Check(ctx, Request{Actor: actor, Action: ActDirectoryImport, Covered: batch}); !errors.Is(err, ErrDenied) {
		t.Fatalf("导入不能被覆盖: %v", err)
	}
	notBatch, err := g.Check(ctx, Request{Actor: actor, Action: ActDirectoryModify})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Check(ctx, Request{Actor: actor, Action: ActDirectoryDelete, Risk: RiskHigh, Covered: notBatch}); !errors.Is(err, ErrDenied) {
		t.Fatalf("非导入批次不能作为覆盖: %v", err)
	}
	_ = batch.Done(ctx, nil, nil)
	if _, err := g.Check(ctx, one); !errors.Is(err, ErrDenied) {
		t.Fatalf("已结束的批次不能再覆盖: %v", err)
	}
	if len(c.calls) != 1 {
		t.Fatalf("拒绝路径不应弹框: %d", len(c.calls))
	}
}

func TestImportBatchRequiresConfirmationAndDeniesMCP(t *testing.T) {
	g, _, _ := setup(t)
	ctx := context.Background()
	c := &fakeConfirmer{answer: false}
	g.SetConfirmer(c)
	if _, err := g.Check(ctx, Request{Actor: Local("op"), Action: ActDirectoryImport}); !errors.Is(err, ErrDenied) {
		t.Fatalf("拒绝确认应被拒: %v", err)
	}
	if _, err := g.Check(ctx, Request{Actor: MCP("x"), Action: ActDirectoryImport}); !errors.Is(err, ErrDenied) {
		t.Fatalf("MCP 不能导入: %v", err)
	}
}

// 两级确认（#87）：Reconfirm 非空时先弹第一级（常规内容）再弹第二级（Reconfirm 内容），两级都同意才放行；
// 任一级拒绝都不放行；审计判定记录写明 confirm_levels=2。
func TestReconfirmTwoLevels(t *testing.T) {
	ctx := context.Background()
	g, rec, _ := setup(t)
	steps := &stepConfirmer{answers: []bool{true, true}}
	g.SetConfirmer(steps)
	req := Request{Actor: Local("a"), Action: ActDirectoryImport, Risk: RiskHigh, Summary: "一级", Targets: []string{"CN=a"},
		Reconfirm: &Reconfirm{Summary: "二级", SummaryEN: "level two", Risks: []string{"不可撤销"}, RisksEN: []string{"irreversible"}, Targets: []string{"CN=a（unicodePwd）"}}}
	gr, err := g.Check(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	_ = gr.Finish(ctx, nil, nil)
	if len(steps.calls) != 2 {
		t.Fatalf("应弹两级: %d", len(steps.calls))
	}
	c1, c2 := steps.calls[0], steps.calls[1]
	if c1.Stage != 1 || c1.Stages != 2 || c1.Summary != "一级" || c2.Stage != 2 || c2.Stages != 2 || c2.Summary != "二级" || c2.Risks[0] != "不可撤销" || c2.Targets[0] != "CN=a（unicodePwd）" {
		t.Fatalf("两级内容不对: %+v %+v", c1, c2)
	}
	b, _ := json.Marshal(records(t, rec))
	if !strings.Contains(string(b), `"confirm_levels":2`) {
		t.Fatalf("审计应记录 confirm_levels: %s", b)
	}

	// 第二级拒绝 → 拒绝。
	g2, _, _ := setup(t)
	g2.SetConfirmer(&stepConfirmer{answers: []bool{true, false}})
	if _, err := g2.Check(ctx, req); !errors.Is(err, ErrDenied) {
		t.Fatalf("第二级拒绝应被拒绝: %v", err)
	}
	// 第一级拒绝 → 不弹第二级。
	g3, _, _ := setup(t)
	s3 := &stepConfirmer{answers: []bool{false, true}}
	g3.SetConfirmer(s3)
	if _, err := g3.Check(ctx, req); !errors.Is(err, ErrDenied) || len(s3.calls) != 1 {
		t.Fatalf("第一级拒绝后不应再弹: err=%v calls=%d", err, len(s3.calls))
	}
	// 没有 Reconfirm → 单级（Stages=1）。
	g4, _, _ := setup(t)
	s4 := &stepConfirmer{answers: []bool{true}}
	g4.SetConfirmer(s4)
	one := req
	one.Reconfirm = nil
	if _, err := g4.Check(ctx, one); err != nil || len(s4.calls) != 1 || s4.calls[0].Stages != 1 {
		t.Fatalf("单级: err=%v calls=%+v", err, s4.calls)
	}
}

type stepConfirmer struct {
	answers []bool
	calls   []ConfirmRequest
}

func (s *stepConfirmer) Confirm(_ context.Context, r ConfirmRequest) (bool, error) {
	s.calls = append(s.calls, r)
	if len(s.calls) > len(s.answers) {
		return false, nil
	}
	return s.answers[len(s.calls)-1], nil
}
