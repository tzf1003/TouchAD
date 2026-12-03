package asset

import (
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/store"
)

// assertMaterializedMatchesLive 断言物化的 assets.authorization 与按当前规则实时判定的结果一致（§2.6 的不变量）。
func assertMaterializedMatchesLive(t *testing.T, e *env) {
	t.Helper()
	snap, err := e.svc.loadSnapshot(ctx())
	if err != nil {
		t.Fatal(err)
	}
	all, err := e.db.Assets().ListAfter(ctx(), store.DefaultProjectID, store.AssetFilter{}, nil, 10000)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		v := access.Decide(scopeFactOf(a), snap.Gate(), snap.Rules())
		if (a.Authorization == store.AuthAuthorized) != v.Authorized {
			t.Fatalf("%s 的物化授权 %s 与实时判定 authorized=%v 不一致", a.Hostname, a.Authorization, v.Authorized)
		}
	}
}

// 设备编辑把 IP 改到排除网段：收紧不需要确认框，授权立即取消，物化结果与实时判定一致。
func TestIPEditIntoDeniedCIDRUnauthorizesWithoutDialog(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e)
	e.openDomain(t)
	allow := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	if _, err := e.applyScope(allow, e.previewScope(t, allow).Digest); err != nil {
		t.Fatal(err)
	}
	if byHost(t, e, "WS01").Authorization != store.AuthAuthorized {
		t.Fatal("放行 OU 后 WS01 应已授权")
	}
	assertMaterializedMatchesLive(t, e)

	deny := ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindCIDR, Effect: store.ScopeDeny, Pattern: "10.9.0.0/16"}
	if _, err := e.applyScope(deny, e.previewScope(t, deny).Digest); err != nil {
		t.Fatal(err)
	}
	assertMaterializedMatchesLive(t, e)

	before := conf.calls
	ws1 := byHost(t, e, "WS01")
	edit := ManualInput{Hostname: ws1.Hostname, FQDN: ws1.FQDN, OS: ws1.OS, OSVersion: ws1.OSVersion,
		DomainName: ws1.DomainName, OU: ws1.OU, IP: "10.9.1.5"}
	if _, err := e.svc.Update(ctx(), local, ws1.ID, edit); err != nil {
		t.Fatal(err)
	}
	if conf.calls != before {
		t.Fatalf("收紧（IP 落入排除网段）不应弹确认框，实际弹了 %d 次", conf.calls-before)
	}
	if got := byHost(t, e, "WS01"); got.Authorization == store.AuthAuthorized {
		t.Fatal("IP 落入排除网段后 WS01 应被取消授权")
	}
	assertMaterializedMatchesLive(t, e)
}

// 预览之后范围又被别处改动：提交时摘要不符，在任何确认框与写入之前返回 asset.scope_stale。
func TestStalePreviewIsRejectedBeforeAnyDialog(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e)
	e.openDomain(t)
	allow := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	p := e.previewScope(t, allow)

	exclude := ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindHostname, Effect: store.ScopeDeny, Pattern: "ws01"}
	if _, err := e.applyScope(exclude, e.previewScope(t, exclude).Digest); err != nil {
		t.Fatal(err)
	}
	dialogs := conf.calls

	if _, err := e.applyScope(allow, p.Digest); codeOf(err) != CodeScopeStale {
		t.Fatalf("预览过期应返回 %s，实际 %v", CodeScopeStale, err)
	}
	if conf.calls != dialogs {
		t.Fatalf("摘要过期应在确认框之前返回，实际又弹了 %d 次", conf.calls-dialogs)
	}
	if byHost(t, e, "WS02").Authorization == store.AuthAuthorized {
		t.Fatal("摘要过期后不应写入任何授权")
	}
	assertMaterializedMatchesLive(t, e)
}

// 手工设备的写入使设备由未授权变为已授权时，按 asset.authorize 走两级原生确认（plan §3 表、withGrantReconfirm）；
// 写入后仍未授权的（IP 不在放行网段）只按 asset.write 过 Guard，不弹框。
func TestManualWriteGrantingAuthorizationNeedsTwoLevelConfirm(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	allow := ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindCIDR, Effect: store.ScopeAllow, Pattern: "10.9.0.0/16"}
	if _, err := e.applyScope(allow, e.previewScope(t, allow).Digest); err != nil {
		t.Fatal(err)
	}

	// 对照：IP 不在放行网段，新建后仍未授权，不弹框。
	before := conf.calls
	outside, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "LAB-OUT", IP: "10.8.1.5"})
	if err != nil {
		t.Fatal(err)
	}
	if conf.calls != before || outside.Authorization != store.AuthUnauthorized {
		t.Fatalf("网段外新建不应弹框且保持未授权: 弹框 %d 次, 授权=%s", conf.calls-before, outside.Authorization)
	}

	// 新建：IP 落入放行网段，设备变为已授权，两级确认各弹一次。
	before = conf.calls
	inside, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "LAB-IN", IP: "10.9.1.5"})
	if err != nil {
		t.Fatal(err)
	}
	if got := conf.calls - before; got != 2 {
		t.Fatalf("新建放行设备应弹两级确认，实际 %d 次", got)
	}
	if inside.Authorization != store.AuthAuthorized {
		t.Fatalf("IP 落入放行网段的新建设备应已授权，实际 %s", inside.Authorization)
	}

	// 编辑：网段外的设备改 IP 进入放行网段，同样两级确认。
	before = conf.calls
	edit := ManualInput{Hostname: outside.Hostname, IP: "10.9.2.7"}
	if _, err := e.svc.Update(ctx(), local, outside.ID, edit); err != nil {
		t.Fatal(err)
	}
	if got := conf.calls - before; got != 2 {
		t.Fatalf("编辑使设备获得授权应弹两级确认，实际 %d 次", got)
	}
	if got := byHost(t, e, "LAB-OUT"); got.Authorization != store.AuthAuthorized {
		t.Fatalf("编辑后 LAB-OUT 应已授权，实际 %s", got.Authorization)
	}
	assertMaterializedMatchesLive(t, e)
}
