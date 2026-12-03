package access

import (
	"context"

	"github.com/tzf1003/touchad/internal/store"
)

// loadScopeState 读取判定需要的两张表：域门（domain_scopes）与主机规则（host_scopes）。
func loadScopeState(ctx context.Context, st store.Store, projectID string) (map[string]bool, []store.HostScope, error) {
	doms, err := st.Scopes().ListDomainScopes(ctx, projectID)
	if err != nil {
		return nil, nil, err
	}
	gate := make(map[string]bool, len(doms))
	for _, d := range doms {
		gate[d.DomainID] = true
	}
	rules, err := st.Scopes().ListHostScopes(ctx, projectID)
	if err != nil {
		return nil, nil, err
	}
	return gate, rules, nil
}

// Change 是一次重算中授权值发生变化的资产（§2.4）。
type Change struct {
	Granted []string
	Revoked []string
}

// Recompute 按当前台账与规则重算项目内所有资产的授权值，只写变化的行（§2.4）。
// 授权列是判定结果的物化：唯一写入者是这里，且只能在同一个事务里调用（asset 服务的 scopeTx）。
// Guard 从不读这一列，它每次现算（ScopeFactOf + Decide）。
func Recompute(ctx context.Context, tx store.Store, projectID string) (Change, error) {
	facts, err := tx.Assets().ScopeFacts(ctx, projectID)
	if err != nil {
		return Change{}, err
	}
	gate, rules, err := loadScopeState(ctx, tx, projectID)
	if err != nil {
		return Change{}, err
	}
	var c Change
	for _, f := range facts {
		want := store.AuthUnauthorized
		if Decide(f, gate, rules).Authorized {
			want = store.AuthAuthorized
		}
		if f.Authorization == want {
			continue
		}
		if err := tx.Assets().SetAuthorization(ctx, projectID, f.ID, want); err != nil {
			return Change{}, err
		}
		if want == store.AuthAuthorized {
			c.Granted = append(c.Granted, f.ID)
		} else {
			c.Revoked = append(c.Revoked, f.ID)
		}
	}
	return c, nil
}
