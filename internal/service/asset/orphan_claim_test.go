package asset

import (
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// §9.1：孤儿（域删除后留下的目录设备）被同 SID 的域重新认领时，认领会清掉它的资产级规则（claimOrphanTx 的 allowOnly=false）。
// 正常路径下域删除已先清掉这些规则，而孤儿也不能再经 SetAuthorized 放行，所以这里直接在存储层写入一条遗留规则，
// 验证的是认领这一步本身会清掉它。
func TestOrphanClaimClearsAssetRows(t *testing.T) {
	e := newEnv(t)
	seedThree(t, e)
	mustSync(t, e, false)
	a := byHost(t, e, "WS01")
	if err := e.db.Domains().Delete(ctx(), e.dom.ID); err != nil {
		t.Fatal(err)
	}
	if got := byHost(t, e, "WS01"); got.DomainID != "" {
		t.Fatalf("域删除后资产应成为孤儿: %+v", got)
	}
	if err := e.db.Scopes().CreateHostScope(ctx(), store.HostScope{ID: store.NewID(), ProjectID: store.DefaultProjectID,
		Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, AssetID: a.ID, CreatedAt: store.Now()}); err != nil {
		t.Fatal(err)
	}
	if n := allowRowsOf(t, e, a.ID); n != 1 {
		t.Fatalf("应有一条遗留的资产级放行规则，实际 %d 条", n)
	}

	dom := e.dom
	dom.ID, dom.Name = store.NewID(), "corp2"
	if err := e.db.Domains().Create(ctx(), dom); err != nil {
		t.Fatal(err)
	}
	e.dom = dom
	if r := mustSync(t, e, false); r.Added != 0 {
		t.Fatalf("重新添加域后应认领孤儿而不是新建: %+v", r)
	}
	got := byHost(t, e, "WS01")
	if got.ID != a.ID || got.DomainID != dom.ID {
		t.Fatalf("孤儿应改挂到新域: %+v", got)
	}
	if n := allowRowsOf(t, e, a.ID); n != 0 {
		t.Fatalf("认领应清掉资产级规则，剩余 %d 条", n)
	}
	if got.Authorization != string(store.AuthUnauthorized) {
		t.Fatalf("认领后授权应重置为未授权: %+v", got)
	}
	assertMaterializedMatchesLive(t, e)
}
