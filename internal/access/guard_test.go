package access

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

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

func setup(t *testing.T) (*Guard, *audit.Recorder, store.Store) {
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
	if dec.Result != store.ResultOK || out.Result != store.ResultOK || dec.Actor != "local:alice" {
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
	if err := g.SetReadOnly(ctx, Local("a"), false); !errors.Is(err, ErrDenied) {
		t.Fatalf("操作员拒绝后应被拒绝，got %v", err)
	}
	// 操作员同意
	c.answer = true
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
	if err := st.Settings().Set(ctx, SettingReadOnly, []byte(`"garbage"`)); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Check(ctx, Request{Actor: Local("a"), Action: ActDomainCreate}); !errors.Is(err, ErrDenied) {
		t.Fatalf("损坏的只读值应按只读处理: %v", err)
	}
}
