package access

import (
	"context"
	"errors"
	"testing"

	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/store"
)

// scope_guard_test.go：远程动作的范围检查与资产授权动作在 Guard 里的行为（plan §9.1「Guard」）。

// scopeGuard 返回挂着测试动作的 Guard。writable 为真时写模式已开，否则是全新安装的只读状态。
func scopeGuard(t *testing.T, writable bool, extra map[string]ActionSpec) (*Guard, *audit.Recorder, store.Store) {
	t.Helper()
	var rec *audit.Recorder
	var db store.Store
	if writable {
		_, rec, db = setup(t)
	} else {
		_, rec, db = setupDefault(t)
	}
	acts := DefaultActions()
	for k, v := range extra {
		acts[k] = v
	}
	return NewGuard(db, rec, nil, acts), rec, db
}

// manualDevice 写入一台未授权的手工设备并返回资产 ID。
func manualDevice(t *testing.T, db store.Store, host string) string {
	t.Helper()
	id, now := store.NewID(), store.Now()
	if err := db.Assets().Create(context.Background(), store.Asset{ID: id, ProjectID: store.DefaultProjectID,
		Source: store.AssetSourceManual, Hostname: host, Authorization: store.AuthUnauthorized, DirState: store.DirStateNone,
		CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	return id
}

// allowAsset 为资产加一条显式允许规则并返回规则 ID。
func allowAsset(t *testing.T, db store.Store, assetID string) string {
	t.Helper()
	id := store.NewID()
	if err := db.Scopes().CreateHostScope(context.Background(), store.HostScope{ID: id, ProjectID: store.DefaultProjectID,
		Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, AssetID: assetID, CreatedAt: store.Now()}); err != nil {
		t.Fatal(err)
	}
	return id
}

// remoteSpec 是测试用的远程动作规格：写操作、带资产范围检查（与 remote.exec 的登记相同）。
func remoteSpec(risk Risk) ActionSpec {
	return ActionSpec{Write: true, Remote: true, MinRisk: risk, AuditAllowed: true}
}

// revokeOnConfirm 在确认回调里删除允许规则，模拟「确认期间被另一操作员撤销」。
type revokeOnConfirm struct {
	db   store.Store
	rule string
}

func (c revokeOnConfirm) Confirm(ctx context.Context, _ ConfirmRequest) (bool, error) {
	return true, c.db.Scopes().DeleteHostScope(ctx, store.DefaultProjectID, c.rule)
}

func deniedCode(err error) string {
	var de *DeniedError
	if errors.As(err, &de) {
		return de.Code
	}
	return ""
}

func TestRemoteActionNeedsAnAssetTarget(t *testing.T) {
	g, _, _ := scopeGuard(t, true, map[string]ActionSpec{"test.remote": remoteSpec(RiskLow)})
	ctx := context.Background()
	for _, req := range []Request{
		{Actor: Local("ops"), Action: "test.remote"},
		{Actor: Local("ops"), Action: "test.remote", TargetType: "domain", TargetID: "dom-1"},
		{Actor: Local("ops"), Action: "test.remote", TargetType: TargetAsset},
	} {
		if _, err := g.Check(ctx, req); deniedCode(err) != CodeOutOfScope {
			t.Fatalf("远程动作目标 %q/%q 应拒绝为 %s，得到 %v", req.TargetType, req.TargetID, CodeOutOfScope, err)
		}
	}
}

func TestUnauthorizedRemoteActionIsDeniedAndAudited(t *testing.T) {
	g, rec, db := scopeGuard(t, true, map[string]ActionSpec{"test.remote": remoteSpec(RiskLow)})
	dev := manualDevice(t, db, "lab01")
	_, err := g.Check(context.Background(), Request{Actor: Local("ops"), Action: "test.remote", TargetType: TargetAsset, TargetID: dev})
	if deniedCode(err) != CodeOutOfScope {
		t.Fatalf("未授权资产应拒绝为 %s，得到 %v", CodeOutOfScope, err)
	}
	found := false
	for _, rc := range records(t, rec) {
		if rc.Phase == store.PhaseDecision && rc.Result == store.ResultDenied && contains(string(rc.Detail), CodeOutOfScope) {
			found = true
		}
	}
	if !found {
		t.Fatalf("拒绝的判定记录应写入审计，code=%s", CodeOutOfScope)
	}
}

func TestAuthorizedRemoteActionDialsLedgerNameNotCallerHost(t *testing.T) {
	g, _, db := scopeGuard(t, true, map[string]ActionSpec{"test.remote": remoteSpec(RiskLow)})
	dev := manualDevice(t, db, "lab01")
	allowAsset(t, db, dev)
	gr, err := g.Check(context.Background(), Request{Actor: Local("ops"), Action: "test.remote", TargetType: TargetAsset, TargetID: dev,
		TargetHost: "caller-supplied.example"})
	if err != nil {
		t.Fatalf("已授权资产应放行: %v", err)
	}
	if gr.dialHost != "lab01" || gr.req.TargetHost != "lab01" {
		t.Fatalf("目标主机应是台账里的名字 lab01，得到 dialHost=%q TargetHost=%q", gr.dialHost, gr.req.TargetHost)
	}
	_ = gr.Finish(context.Background(), nil, nil)
}

func TestRevokedDuringConfirmDeniesRemoteRequest(t *testing.T) {
	ctx := context.Background()
	g, _, db := scopeGuard(t, true, map[string]ActionSpec{"test.remote.high": remoteSpec(RiskHigh)})
	dev := manualDevice(t, db, "lab01")
	rule := allowAsset(t, db, dev)
	req := Request{Actor: Local("ops"), Action: "test.remote.high", TargetType: TargetAsset, TargetID: dev, Risk: RiskHigh, Summary: "远程执行"}

	// 对照：确认期间授权不变，放行。
	g.SetConfirmer(&fakeConfirmer{answer: true})
	gr, err := g.Check(ctx, req)
	if err != nil {
		t.Fatalf("对照组应放行: %v", err)
	}
	_ = gr.Finish(ctx, nil, nil)

	// 确认框回调里撤销授权：确认后重判范围，拒绝执行。
	g.SetConfirmer(revokeOnConfirm{db: db, rule: rule})
	if _, err := g.Check(ctx, req); deniedCode(err) != CodeOutOfScope {
		t.Fatalf("确认期间撤销授权应拒绝为 %s，得到 %v", CodeOutOfScope, err)
	}
}

func TestAssetAuthorizeRefusedForMCPAndSystem(t *testing.T) {
	ctx := context.Background()
	g, _, _ := scopeGuard(t, true, nil)
	c := &fakeConfirmer{answer: true}
	g.SetConfirmer(c)
	for _, a := range []Actor{MCP("assistant"), System} {
		_, err := g.Check(ctx, Request{Actor: a, Action: ActAssetAuthorize, Risk: RiskHigh, Summary: "授权设备"})
		if !errors.Is(err, ErrDenied) || deniedCode(err) != "access.confirm_required" {
			t.Fatalf("%s 调用 asset.authorize 应拒绝为 access.confirm_required，得到 %v", a, err)
		}
	}
	if len(c.calls) != 0 {
		t.Fatalf("MCP 与后台作业不应弹出确认框: %d 次", len(c.calls))
	}
	// 对照：操作员本机发起时会弹框，确认后放行。
	gr, err := g.Check(ctx, Request{Actor: Local("ops"), Action: ActAssetAuthorize, Risk: RiskHigh, Summary: "授权设备"})
	if err != nil {
		t.Fatalf("操作员确认后应放行: %v", err)
	}
	_ = gr.Finish(ctx, nil, nil)
	if len(c.calls) != 1 {
		t.Fatalf("操作员应弹出一次确认框: %d", len(c.calls))
	}
}

// 不审计结果的动作（AuditAllowed:false，如定时探测）在拨号时被拒绝：拒绝仍须写一条判定记录，
// 且这次请求之后不再写结果记录（§3.1「拒绝一律写审计」）。解析结果与登记的 IP 不一致，所以在拨号时才被拒绝。
func TestDialDenialOfUnauditedActionIsAudited(t *testing.T) {
	ctx := context.Background()
	r := &fakeResolver{hosts: map[string][]string{"lab01": {"192.0.2.10"}}}
	g, rec, db := dialGuard(t, r, map[string]ActionSpec{
		"test.quiet": {Remote: true, MinRisk: RiskLow, AuditAllowed: false},
	})
	id, now := store.NewID(), store.Now()
	if err := db.Assets().Create(ctx, store.Asset{ID: id, ProjectID: store.DefaultProjectID, Source: store.AssetSourceManual,
		Hostname: "lab01", IP: "192.0.2.20", Authorization: store.AuthUnauthorized, DirState: store.DirStateNone,
		CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	allowAsset(t, db, id)
	gr, err := g.Check(ctx, Request{Actor: Local("ops"), Action: "test.quiet", TargetType: TargetAsset, TargetID: id})
	if err != nil {
		t.Fatalf("已授权资产的允许动作不应在 Check 被拒绝: %v", err)
	}
	if _, err := g.AuthorizeDial(ctx, gr); deniedCode(err) != CodeOutOfScope {
		t.Fatalf("解析结果与登记的 IP 不一致时应在拨号被拒绝为 %s，得到 %v", CodeOutOfScope, err)
	}
	decisions, outcomes := 0, 0
	for _, rc := range records(t, rec) {
		if rc.RequestID != gr.RequestID() {
			continue
		}
		switch {
		case rc.Phase == store.PhaseDecision && rc.Result == store.ResultDenied:
			decisions++
		case rc.Phase == store.PhaseOutcome:
			outcomes++
		}
	}
	if decisions != 1 || outcomes != 0 {
		t.Fatalf("拨号被拒绝的不审计结果动作应恰好写一条拒绝判定、没有结果记录：判定 %d 条，结果 %d 条", decisions, outcomes)
	}
}

func TestReadOnlyRefusesAuthorizeButAllowsDeauthorize(t *testing.T) {
	ctx := context.Background()
	g, _, _ := scopeGuard(t, false, nil) // 全新安装，默认只读
	g.SetConfirmer(&fakeConfirmer{answer: true})
	if _, err := g.Check(ctx, Request{Actor: Local("ops"), Action: ActAssetAuthorize, Risk: RiskHigh, Summary: "授权设备"}); deniedCode(err) != "access.read_only" {
		t.Fatalf("只读下 asset.authorize 应拒绝为 access.read_only，得到 %v", err)
	}
	gr, err := g.Check(ctx, Request{Actor: Local("ops"), Action: ActAssetDeauthorize, Summary: "撤销授权"})
	if err != nil {
		t.Fatalf("只读下 asset.deauthorize 应放行（收紧不受只读约束）: %v", err)
	}
	_ = gr.Finish(ctx, nil, nil)
}
