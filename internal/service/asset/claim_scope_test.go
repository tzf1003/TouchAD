package asset

import (
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// allowRowsOf 数出某台资产现有的资产级放行规则（§2.3 kind=asset）。
func allowRowsOf(t *testing.T, e *env, assetID string) int {
	t.Helper()
	rules, err := e.db.Scopes().ListHostScopes(ctx(), store.DefaultProjectID)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rules {
		if r.Kind == store.ScopeKindAsset && r.AssetID == assetID && r.Effect == store.ScopeAllow {
			n++
		}
	}
	return n
}

// §9.1：手工设备被目录同名对象认领时，手工时代的资产级放行被清掉，授权按现有规则重新判定（域门未开 → 未授权），
// 原先的授权被撤销，会话随之断开。
func TestManualClaimVoidsExplicitAllowRow(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	rv := &recRevoker{}
	e.svc.SetRevoker(rv)
	m, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "ws01", IP: "10.1.1.1"})
	if err != nil {
		t.Fatal(err)
	}
	authorize := ScopeChange{Op: OpAssetSet, AssetID: m.ID, Authorized: true}
	if _, err := e.svc.SetAuthorized(ctx(), local, m.ID, true, e.previewScope(t, authorize).Digest); err != nil {
		t.Fatal(err)
	}
	if n := allowRowsOf(t, e, m.ID); n != 1 {
		t.Fatalf("手工放行后应有一条资产级放行规则，实际 %d 条", n)
	}

	e.dir.put(e.computer("WS01", "bbbbbbbb-0000-0000-0000-000000000001", "OU=A,DC=corp,DC=example"))
	if r := mustSync(t, e, false); r.Adopted != 1 {
		t.Fatalf("同名手工设备应被认领: %+v", r)
	}
	a := byHost(t, e, "WS01")
	if a.ID != m.ID || a.Source != "ldap" {
		t.Fatalf("认领后应是同一台设备且来源为目录: %+v", a)
	}
	if n := allowRowsOf(t, e, m.ID); n != 0 {
		t.Fatalf("认领应清掉手工放行规则，剩余 %d 条", n)
	}
	if a.Authorization == store.AuthAuthorized {
		t.Fatal("认领后没有规则放行，不应仍然授权")
	}
	if !rv.has(m.ID) {
		t.Fatal("原先授权的设备被认领后取消授权，应通知断开会话")
	}
	assertMaterializedMatchesLive(t, e)
}
