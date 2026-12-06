package asset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// scopeConfirm 是原生确认框的替身：answer 决定两级确认是确认还是取消；onConfirm 模拟确认等待期间别处发生的改动。
type scopeConfirm struct {
	answer    bool
	calls     int
	onConfirm func()
}

func (c *scopeConfirm) Confirm(_ context.Context, _ access.ConfirmRequest) (bool, error) {
	c.calls++
	if f := c.onConfirm; f != nil {
		c.onConfirm = nil
		f()
	}
	return c.answer, nil
}

// scopeEnv 造一个带确认框替身的环境；writable=false 时不开写模式（默认只读）；conf 为 nil 时不挂确认框（fail closed）。
func scopeEnv(t *testing.T, conf *scopeConfirm, writable bool) *env {
	t.Helper()
	e := newEnv(t)
	if writable {
		accesstest.EnableWrites(t, e.db)
	}
	g := access.NewGuard(e.db, e.rec, nil, nil)
	if conf != nil {
		g.SetConfirmer(conf)
	}
	e.svc = New(e.db, g, e.dir)
	e.svc.now = func() time.Time { e.now = e.now.Add(time.Minute); return e.now }
	return e
}

// codeOf 取守卫拒绝（access.DeniedError）或业务错误（errs）的错误码。
func codeOf(err error) string {
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		return coded.ErrorCode()
	}
	return errs.Code(err)
}

// seedWorkstations 放入两台工作站（OU=Workstations）并做一次全量同步。
func seedWorkstations(t *testing.T, e *env) {
	t.Helper()
	ou := "OU=Workstations,DC=corp,DC=example"
	e.dir.put(e.computer("WS01", "aaaaaaaa-0000-0000-0000-000000000011", ou))
	e.dir.put(e.computer("WS02", "aaaaaaaa-0000-0000-0000-000000000012", ou))
	mustSync(t, e, true)
}

func (e *env) previewScope(t *testing.T, in ScopeChange) ScopePlan {
	t.Helper()
	p, err := e.svc.PreviewScope(ctx(), local, in)
	if err != nil {
		t.Fatalf("PreviewScope(%s): %v", in.Op, err)
	}
	return p
}

func (e *env) applyScope(in ScopeChange, digest string) (ScopeResult, error) {
	return e.svc.ApplyScope(ctx(), local, in, digest)
}

func (e *env) openDomain(t *testing.T) {
	t.Helper()
	open := ScopeChange{Op: OpDomainOpen, DomainID: e.dom.ID}
	p := e.previewScope(t, open)
	if _, err := e.applyScope(open, p.Digest); err != nil {
		t.Fatalf("开域: %v", err)
	}
}

func ouAllow(e *env, pattern string) ScopeChange {
	return ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindOU, Effect: store.ScopeAllow, DomainID: e.dom.ID, Pattern: pattern}
}

func TestScopeOUAllowAuthorizesGatedDevicesByDigest(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e)

	// 只开域的闸门：没有放行规则时设备仍不在范围内，所以预览里没有新增设备。
	open := ScopeChange{Op: OpDomainOpen, DomainID: e.dom.ID}
	if p := e.previewScope(t, open); !p.Relax || len(p.Gained) != 0 {
		t.Fatalf("开域预览：relax=%v gained=%d，期望 relax 且 0 台", p.Relax, len(p.Gained))
	}
	e.openDomain(t)
	if conf.calls != 2 {
		t.Fatalf("开域是放宽动作，应走两级确认，实际确认 %d 次", conf.calls)
	}

	rule := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	p := e.previewScope(t, rule)
	if len(p.Gained) != 2 || p.Gained[0].Hostname != "WS01" || p.Gained[1].Hostname != "WS02" {
		t.Fatalf("放行规则预览：gained=%+v，期望 WS01、WS02", p.Gained)
	}
	if _, err := e.applyScope(rule, "stale"); codeOf(err) != CodeScopeStale {
		t.Fatalf("摘要过期应返回 %s，实际 %v", CodeScopeStale, err)
	}
	if conf.calls != 2 {
		t.Fatalf("摘要过期应在弹框前拦下，确认次数 %d", conf.calls)
	}

	if _, err := e.applyScope(rule, p.Digest); err != nil {
		t.Fatalf("放行规则提交: %v", err)
	}
	if conf.calls != 4 {
		t.Fatalf("放行规则应再走两级确认，累计 %d 次", conf.calls)
	}
	for _, host := range []string{"WS01", "WS02"} {
		if a := byHost(t, e, host); a.Authorization != store.AuthAuthorized {
			t.Fatalf("%s 应已授权，实际 %q", host, a.Authorization)
		}
	}
}

// T6：规则对同步来的设备自动生效，同步结果报告本轮因规则新获授权的台数；没有新设备时为 0。
func TestSyncReportsDevicesGrantedByRule(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e)
	e.openDomain(t)
	rule := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	if _, err := e.applyScope(rule, e.previewScope(t, rule).Digest); err != nil {
		t.Fatalf("放行规则提交: %v", err)
	}

	e.dir.put(e.computer("WS03", "aaaaaaaa-0000-0000-0000-000000000013", "OU=Workstations,DC=corp,DC=example"))
	if r := mustSync(t, e, false); r.AuthorizedByRule != 1 {
		t.Fatalf("同步来一台命中规则的设备，AuthorizedByRule=%d，期望 1", r.AuthorizedByRule)
	}
	if a := byHost(t, e, "WS03"); a.Authorization != store.AuthAuthorized {
		t.Fatalf("WS03 应因规则自动授权，实际 %q", a.Authorization)
	}
	if r := mustSync(t, e, false); r.AuthorizedByRule != 0 {
		t.Fatalf("没有新设备时 AuthorizedByRule=%d，期望 0", r.AuthorizedByRule)
	}
}

func TestScopeDigestRecheckInsideConfirmWritesNothing(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e)
	e.openDomain(t)

	rule := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	p := e.previewScope(t, rule)
	conf.onConfirm = func() {
		// 确认框等待期间，另一个会话加入了排除 WS01 的规则：事务里重算的摘要与预览不同。
		err := e.db.Scopes().CreateHostScope(ctx(), store.HostScope{ID: store.NewID(), ProjectID: store.DefaultProjectID,
			Kind: store.ScopeKindHostname, Effect: store.ScopeDeny, Pattern: "ws01", CreatedBy: "other", CreatedAt: store.Now()})
		if err != nil {
			t.Fatalf("插入排除规则: %v", err)
		}
	}
	if _, err := e.applyScope(rule, p.Digest); codeOf(err) != CodeScopeStale {
		t.Fatalf("确认期间范围变化应返回 %s，实际 %v", CodeScopeStale, err)
	}
	if a := byHost(t, e, "WS02"); a.Authorization == store.AuthAuthorized {
		t.Fatal("回滚后 WS02 不应被授权")
	}
	state, err := e.svc.ListScopes(ctx(), local)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range state.Rules {
		if r.Kind == store.ScopeKindOU {
			t.Fatalf("回滚后不应留下 OU 规则：%+v", r)
		}
	}
}

func TestAuthorizeWhileDomainClosedIsRefusedBeforeDialog(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e)

	ws := byHost(t, e, "WS01")
	set := ScopeChange{Op: OpAssetSet, AssetID: ws.ID, Authorized: true}
	p := e.previewScope(t, set)
	if p.Blocked == "" {
		t.Fatal("域未开放时显式授权应被标记为仍在范围外")
	}
	if _, err := e.applyScope(set, p.Digest); codeOf(err) != CodeStillOutOfScope {
		t.Fatalf("应返回 %s，实际 %v", CodeStillOutOfScope, err)
	}
	if conf.calls != 0 {
		t.Fatalf("被拦住的授权不应弹出确认框，实际 %d 次", conf.calls)
	}
}

func TestExclusionBeatsAllowAndTightenNeedsNoDialog(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e)
	e.openDomain(t)
	rule := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	if _, err := e.applyScope(rule, e.previewScope(t, rule).Digest); err != nil {
		t.Fatalf("放行规则: %v", err)
	}

	ws := byHost(t, e, "WS01")
	deny := ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindHostname, Effect: store.ScopeDeny, Pattern: "WS01"}
	p := e.previewScope(t, deny)
	if p.Relax || len(p.Lost) != 1 || p.Lost[0].ID != ws.ID {
		t.Fatalf("排除规则预览：relax=%v lost=%+v，期望收紧且只失去 WS01", p.Relax, p.Lost)
	}
	before := conf.calls
	if _, err := e.applyScope(deny, p.Digest); err != nil {
		t.Fatalf("排除规则: %v", err)
	}
	if conf.calls != before {
		t.Fatalf("收紧动作不应弹出原生确认框，确认次数从 %d 变为 %d", before, conf.calls)
	}
	v, err := e.svc.ScopeOf(ctx(), local, ws.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.Authorized || !v.Excluded {
		t.Fatalf("排除后 WS01 应不在范围内且标记为被排除：%+v", v)
	}
	if byHost(t, e, "WS02").Authorization != store.AuthAuthorized {
		t.Fatal("排除 WS01 不应影响 WS02")
	}
}

func TestReadOnlyRefusesRelaxButScopeReadsWork(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, false)
	seedWorkstations(t, e)

	open := ScopeChange{Op: OpDomainOpen, DomainID: e.dom.ID}
	p := e.previewScope(t, open)
	if _, err := e.applyScope(open, p.Digest); codeOf(err) != "access.read_only" {
		t.Fatalf("只读模式下开域应被拒绝为 access.read_only，实际 %v", err)
	}
	if conf.calls != 0 {
		t.Fatalf("只读拒绝应发生在确认框之前，实际确认 %d 次", conf.calls)
	}
	if _, err := e.svc.ListScopes(ctx(), local); err != nil {
		t.Fatalf("只读下查看范围应可用: %v", err)
	}
}

func TestDeclinedOrMissingConfirmerLeavesScopeUnchanged(t *testing.T) {
	t.Run("declined", func(t *testing.T) {
		conf := &scopeConfirm{answer: false}
		e := scopeEnv(t, conf, true)
		open := ScopeChange{Op: OpDomainOpen, DomainID: e.dom.ID}
		if _, err := e.applyScope(open, e.previewScope(t, open).Digest); codeOf(err) != "access.confirm_declined" {
			t.Fatalf("取消确认应返回 access.confirm_declined，实际 %v", err)
		}
		if state, _ := e.svc.ListScopes(ctx(), local); len(state.OpenDomainIDs) != 0 {
			t.Fatalf("取消后域不应打开：%v", state.OpenDomainIDs)
		}
	})
	t.Run("no confirmer", func(t *testing.T) {
		e := scopeEnv(t, nil, true)
		open := ScopeChange{Op: OpDomainOpen, DomainID: e.dom.ID}
		if _, err := e.applyScope(open, e.previewScope(t, open).Digest); codeOf(err) != "access.confirm_required" {
			t.Fatalf("没有确认框应失败关闭（access.confirm_required），实际 %v", err)
		}
	})
}

func TestScopeRuleValidation(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e)
	e.openDomain(t)

	cases := []struct {
		name string
		in   ScopeChange
		code string
	}{
		{"OU 不在 naming_contexts 内", ouAllow(e, "OU=X,DC=other,DC=example"), errs.CodeInvalidArgument},
		{"OU 规则缺少域", ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindOU, Effect: store.ScopeAllow, Pattern: "OU=Workstations,DC=corp,DC=example"}, errs.CodeInvalidArgument},
		{"主机名没有字面字符", ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindHostname, Effect: store.ScopeAllow, Pattern: "*"}, errs.CodeInvalidArgument},
		{"网段是 /0", ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindCIDR, Effect: store.ScopeAllow, Pattern: "0.0.0.0/0"}, errs.CodeInvalidArgument},
		{"设备显式授权不能当规则加", ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, Pattern: "x"}, errs.CodeInvalidArgument},
		{"域不存在", ScopeChange{Op: OpDomainOpen, DomainID: "no-such-domain"}, errs.CodeNotFound},
		{"重复打开域", ScopeChange{Op: OpDomainOpen, DomainID: e.dom.ID}, errs.CodeConflict},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := e.svc.PreviewScope(ctx(), local, c.in); codeOf(err) != c.code {
				t.Fatalf("期望错误码 %s，实际 %v", c.code, err)
			}
		})
	}

	rule := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	if _, err := e.applyScope(rule, e.previewScope(t, rule).Digest); err != nil {
		t.Fatalf("放行规则: %v", err)
	}
	if _, err := e.svc.PreviewScope(ctx(), local, rule); codeOf(err) != errs.CodeConflict {
		t.Fatalf("同样的规则再加一次应返回 %s，实际 %v", errs.CodeConflict, err)
	}
}

func TestListScopesReportsDomainStatsRuleHitsAndExplicitAssets(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e)
	e.openDomain(t)

	// 添加一条命中的 OU 允许规则与一条 0 命中的 OU 允许规则。
	hitRule := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	if _, err := e.applyScope(hitRule, e.previewScope(t, hitRule).Digest); err != nil {
		t.Fatalf("OU 允许规则: %v", err)
	}
	emptyRule := ouAllow(e, "OU=Kiosks,DC=corp,DC=example")
	if _, err := e.applyScope(emptyRule, e.previewScope(t, emptyRule).Digest); err != nil {
		t.Fatalf("0 命中 OU 规则: %v", err)
	}

	// 对 WS01 执行撤销授权：因仍被 OU 规则覆盖，预览应标出 WillDeny，并落成显式排除行。
	ws1 := byHost(t, e, "WS01")
	revoke := ScopeChange{Op: OpAssetSet, AssetID: ws1.ID, Authorized: false}
	rp := e.previewScope(t, revoke)
	if !rp.WillDeny || rp.Relax || len(rp.Lost) != 1 || rp.Lost[0].ID != ws1.ID {
		t.Fatalf("被规则覆盖的设备撤销预览：willDeny=%v relax=%v lost=%+v", rp.WillDeny, rp.Relax, rp.Lost)
	}
	if _, err := e.svc.SetAuthorized(ctx(), local, ws1.ID, false, rp.Digest); err != nil {
		t.Fatalf("撤销 WS01: %v", err)
	}

	// 再录入一台手工设备并显式授权。
	manual, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "jump-01", IP: "10.9.0.10"})
	if err != nil {
		t.Fatalf("新建手工设备: %v", err)
	}
	gp := e.previewScope(t, ScopeChange{Op: OpAssetSet, AssetID: manual.ID, Authorized: true})
	if _, err := e.svc.SetAuthorized(ctx(), local, manual.ID, true, gp.Digest); err != nil {
		t.Fatalf("授权手工设备: %v", err)
	}

	state, err := e.svc.ListScopes(ctx(), local)
	if err != nil {
		t.Fatalf("ListScopes: %v", err)
	}
	if len(state.Domains) != 1 {
		t.Fatalf("域统计条数 = %d，期望 1", len(state.Domains))
	}
	d := state.Domains[0]
	if d.DomainID != e.dom.ID || !d.Open || d.SyncedCount != 2 || d.AuthorizedCount != 1 {
		t.Fatalf("域统计不符：%+v（期望 open=true synced=2 authorized=1）", d)
	}
	hits := map[string]int{}
	for _, r := range state.Rules {
		hits[r.Pattern] = r.MatchedCount
	}
	if hits["ou=workstations,dc=corp,dc=example"] != 2 || hits["ou=kiosks,dc=corp,dc=example"] != 0 {
		t.Fatalf("规则命中数不符：%v", hits)
	}
	if len(state.ExplicitAssets) != 2 {
		t.Fatalf("按资产显式规则数 = %d，期望 2：%+v", len(state.ExplicitAssets), state.ExplicitAssets)
	}
	// allow 排在 deny 前面。
	if state.ExplicitAssets[0].AssetID != manual.ID || state.ExplicitAssets[0].Effect != store.ScopeAllow || !state.ExplicitAssets[0].Authorized {
		t.Fatalf("首条显式规则应为已授权的 manual：%+v", state.ExplicitAssets[0])
	}
	if state.ExplicitAssets[1].AssetID != ws1.ID || state.ExplicitAssets[1].Effect != store.ScopeDeny || state.ExplicitAssets[1].Authorized {
		t.Fatalf("次条显式规则应为已排除的 WS01：%+v", state.ExplicitAssets[1])
	}
}

type fakeRevoker struct {
	count   int
	revoked [][]string
}

func (r *fakeRevoker) RevokeAssets(_ context.Context, _ string, ids []string) int {
	r.revoked = append(r.revoked, append([]string(nil), ids...))
	return r.count
}

func (r *fakeRevoker) CountByAssets(_ string, ids []string) int {
	if len(ids) == 0 {
		return 0
	}
	return r.count
}

func TestSetAuthorizedBatchAuthorizeAndRevoke(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	rev := &fakeRevoker{count: 2}
	e.svc.SetRevoker(rev)
	seedWorkstations(t, e)

	ws1, ws2 := byHost(t, e, "WS01"), byHost(t, e, "WS02")

	// 域闸门尚未打开：批量授权预览标出 blocked，提交直接拒绝且不弹原生确认框。
	blockedPlan := e.previewScope(t, ScopeChange{Op: OpAssetBatchSet, AssetIDs: []string{ws1.ID, ws2.ID}, Authorized: true})
	if blockedPlan.Blocked == "" {
		t.Fatalf("域未开放时批量授权预览应返回 Blocked，实际为空")
	}
	if _, err := e.svc.SetAuthorizedBatch(ctx(), local, []string{ws1.ID, ws2.ID}, true, blockedPlan.Digest); codeOf(err) != CodeStillOutOfScope {
		t.Fatalf("域未开放时提交批量授权应返回 %s，实际 %v", CodeStillOutOfScope, err)
	}
	if conf.calls != 0 {
		t.Fatalf("被预检拦下不应弹出确认框，实际 %d 次", conf.calls)
	}

	// 打开域后，批量授权走一次两级原生确认、一次事务提交。
	e.openDomain(t)
	beforeCalls := conf.calls
	batchAuth := ScopeChange{Op: OpAssetBatchSet, AssetIDs: []string{ws2.ID, ws1.ID, ws1.ID}, Authorized: true}
	plan := e.previewScope(t, batchAuth)
	if !plan.Relax || plan.Blocked != "" || len(plan.Gained) != 2 {
		t.Fatalf("批量授权预览异常：relax=%v blocked=%q gained=%d", plan.Relax, plan.Blocked, len(plan.Gained))
	}
	if _, err := e.svc.SetAuthorizedBatch(ctx(), local, []string{ws1.ID, ws2.ID}, true, "wrong-digest"); codeOf(err) != CodeScopeStale {
		t.Fatalf("摘要过期应返回 %s，实际 %v", CodeScopeStale, err)
	}
	if conf.calls != beforeCalls {
		t.Fatalf("摘要过期不应弹框，确认次数 %d -> %d", beforeCalls, conf.calls)
	}
	if _, err := e.svc.SetAuthorizedBatch(ctx(), local, []string{ws1.ID, ws2.ID}, true, plan.Digest); err != nil {
		t.Fatalf("批量授权提交失败: %v", err)
	}
	if conf.calls != beforeCalls+2 {
		t.Fatalf("批量授权应走一次两级确认（+2），实际 %d -> %d", beforeCalls, conf.calls)
	}
	for _, host := range []string{"WS01", "WS02"} {
		if a := byHost(t, e, host); a.Authorization != store.AuthAuthorized {
			t.Fatalf("%s 应已授权，实际 %q", host, a.Authorization)
		}
	}

	// 叠加一条 OU 允许规则，再切回只读模式：批量撤销授权在只读下仍允许（T4）、不弹原生确认框、补显式排除行并断开会话。
	ouRule := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	if _, err := e.applyScope(ouRule, e.previewScope(t, ouRule).Digest); err != nil {
		t.Fatalf("加 OU 规则: %v", err)
	}
	if err := e.db.Security().Set(ctx(), access.SettingReadOnly, []byte("true")); err != nil {
		t.Fatal(err)
	}
	beforeRevoke := conf.calls
	revokePlan := e.previewScope(t, ScopeChange{Op: OpAssetBatchSet, AssetIDs: []string{ws1.ID, ws2.ID}, Authorized: false})
	if revokePlan.Relax || !revokePlan.WillDeny || len(revokePlan.Lost) != 2 || revokePlan.Sessions != 2 {
		t.Fatalf("批量撤销预览异常：%+v", revokePlan)
	}
	res, err := e.svc.SetAuthorizedBatch(ctx(), local, []string{ws1.ID, ws2.ID}, false, revokePlan.Digest)
	if err != nil {
		t.Fatalf("只读下批量撤销应允许: %v", err)
	}
	if conf.calls != beforeRevoke {
		t.Fatalf("批量撤销不弹原生确认框，确认次数 %d -> %d", beforeRevoke, conf.calls)
	}
	if res.Closed != 2 || len(rev.revoked) != 1 {
		t.Fatalf("批量撤销应断开 2 个会话：closed=%d calls=%v", res.Closed, rev.revoked)
	}
	for _, host := range []string{"WS01", "WS02"} {
		if a := byHost(t, e, host); a.Authorization != store.AuthUnauthorized {
			t.Fatalf("%s 应已撤销，实际 %q", host, a.Authorization)
		}
	}
}

// 批量授权里混有可放行设备与被排除设备：整批在写入前被拦下（不弹框、不留下部分授权），
// 可放行的那台单独授权仍然成功，说明拦截只针对被阻断的成员。
func TestBatchAuthorizeMixedAllowedAndBlockedRollsBack(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e)
	e.openDomain(t)
	deny := ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindHostname, Effect: store.ScopeDeny, Pattern: "WS02"}
	if _, err := e.applyScope(deny, e.previewScope(t, deny).Digest); err != nil {
		t.Fatalf("排除规则: %v", err)
	}

	ws1, ws2 := byHost(t, e, "WS01"), byHost(t, e, "WS02")
	batch := ScopeChange{Op: OpAssetBatchSet, AssetIDs: []string{ws1.ID, ws2.ID}, Authorized: true}
	p := e.previewScope(t, batch)
	if p.Blocked == "" || len(p.Gained) != 1 || p.Gained[0].ID != ws1.ID {
		t.Fatalf("混合批量预览异常：blocked=%q gained=%+v，期望只放行 WS01 且标记 WS02 被阻断", p.Blocked, p.Gained)
	}
	before := conf.calls
	if _, err := e.applyScope(batch, p.Digest); codeOf(err) != CodeStillOutOfScope {
		t.Fatalf("混合批量应整批拒绝并返回 %s，实际 %v", CodeStillOutOfScope, err)
	}
	if conf.calls != before {
		t.Fatalf("整批被拦下不应弹出确认框，确认次数 %d -> %d", before, conf.calls)
	}
	for _, host := range []string{"WS01", "WS02"} {
		if a := byHost(t, e, host); a.Authorization != store.AuthUnauthorized {
			t.Fatalf("整批回滚后 %s 应保持未授权，实际 %q", host, a.Authorization)
		}
	}

	single := ScopeChange{Op: OpAssetBatchSet, AssetIDs: []string{ws1.ID}, Authorized: true}
	if _, err := e.applyScope(single, e.previewScope(t, single).Digest); err != nil {
		t.Fatalf("单独授权可放行的 WS01 应成功: %v", err)
	}
	if a := byHost(t, e, "WS01"); a.Authorization != store.AuthAuthorized {
		t.Fatalf("WS01 应已授权，实际 %q", a.Authorization)
	}
	if a := byHost(t, e, "WS02"); a.Authorization != store.AuthUnauthorized {
		t.Fatalf("被排除的 WS02 不应被授权，实际 %q", a.Authorization)
	}
}
