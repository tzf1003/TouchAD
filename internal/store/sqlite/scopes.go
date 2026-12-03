package sqlite

import (
	"context"

	"github.com/tzf1003/touchad/internal/store"
)

// scopeRepo 实现 store.ScopeRepo（设备授权清单 §2.1）。规则不可编辑，所以只有增删与查询。
type scopeRepo struct{ d *DB }

const (
	domainScopeCols = `project_id, domain_id, note, created_by, created_at`
	hostScopeCols   = `id, project_id, kind, effect, domain_id, asset_id, pattern, note, created_by, created_at`
)

// nullableText 把空字符串存为 NULL：host_scopes 的 domain_id、asset_id 在不适用时必须是 NULL（CHECK 约束依赖这一点）。
func nullableText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (r scopeRepo) ListDomainScopes(ctx context.Context, projectID string) ([]store.DomainScope, error) {
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+domainScopeCols+` FROM domain_scopes WHERE project_id = ? ORDER BY domain_id`, projectID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []store.DomainScope
	for rows.Next() {
		var s store.DomainScope
		var created string
		if err := rows.Scan(&s.ProjectID, &s.DomainID, &s.Note, &s.CreatedBy, &created); err != nil {
			return nil, mapErr(err)
		}
		if s.CreatedAt, err = store.ParseTime(created); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r scopeRepo) PutDomainScope(ctx context.Context, s store.DomainScope) error {
	_, err := r.d.q.ExecContext(ctx, `INSERT INTO domain_scopes (`+domainScopeCols+`) VALUES (?,?,?,?,?)`,
		s.ProjectID, s.DomainID, s.Note, s.CreatedBy, store.FormatTime(s.CreatedAt))
	return mapErr(err)
}

func (r scopeRepo) DeleteDomainScope(ctx context.Context, projectID, domainID string) error {
	res, err := r.d.q.ExecContext(ctx, `DELETE FROM domain_scopes WHERE project_id = ? AND domain_id = ?`, projectID, domainID)
	return affected(res, mapErr(err))
}

func (r scopeRepo) ListHostScopes(ctx context.Context, projectID string) ([]store.HostScope, error) {
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+hostScopeCols+` FROM host_scopes WHERE project_id = ? ORDER BY created_at, id`, projectID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []store.HostScope
	for rows.Next() {
		var s store.HostScope
		var dom, asset *string
		var created string
		if err := rows.Scan(&s.ID, &s.ProjectID, &s.Kind, &s.Effect, &dom, &asset, &s.Pattern, &s.Note, &s.CreatedBy, &created); err != nil {
			return nil, mapErr(err)
		}
		if dom != nil {
			s.DomainID = *dom
		}
		if asset != nil {
			s.AssetID = *asset
		}
		if s.CreatedAt, err = store.ParseTime(created); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r scopeRepo) CreateHostScope(ctx context.Context, s store.HostScope) error {
	_, err := r.d.q.ExecContext(ctx, `INSERT INTO host_scopes (`+hostScopeCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		s.ID, s.ProjectID, s.Kind, s.Effect, nullableText(s.DomainID), nullableText(s.AssetID), s.Pattern, s.Note, s.CreatedBy,
		store.FormatTime(s.CreatedAt))
	return mapErr(err)
}

func (r scopeRepo) DeleteHostScope(ctx context.Context, projectID, id string) error {
	res, err := r.d.q.ExecContext(ctx, `DELETE FROM host_scopes WHERE project_id = ? AND id = ?`, projectID, id)
	return affected(res, mapErr(err))
}
