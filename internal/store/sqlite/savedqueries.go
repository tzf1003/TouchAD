package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/tzf1003/touchad/internal/store"
)

type savedQueryRepo struct{ d *DB }

const savedQueryCols = `id, project_id, domain_id, name, base_dn, scope, filter, attributes, created_at, updated_at`

func scanSavedQuery(s interface{ Scan(...any) error }) (store.SavedQuery, error) {
	var q store.SavedQuery
	var dom sql.NullString
	var attrs, created, updated string
	if err := s.Scan(&q.ID, &q.ProjectID, &dom, &q.Name, &q.BaseDN, &q.Scope, &q.Filter, &attrs, &created, &updated); err != nil {
		return q, mapErr(err)
	}
	q.DomainID = dom.String
	if err := json.Unmarshal([]byte(attrs), &q.Attributes); err != nil {
		return q, err
	}
	var err error
	if q.CreatedAt, err = store.ParseTime(created); err != nil {
		return q, err
	}
	q.UpdatedAt, err = store.ParseTime(updated)
	return q, err
}

func (r savedQueryRepo) Create(ctx context.Context, q store.SavedQuery) error {
	attrs, err := jsonText(nonNilStr(q.Attributes))
	if err != nil {
		return err
	}
	var dom any
	if q.DomainID != "" {
		dom = q.DomainID
	}
	_, err = r.d.q.ExecContext(ctx, `INSERT INTO saved_queries (`+savedQueryCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		q.ID, q.ProjectID, dom, q.Name, q.BaseDN, q.Scope, q.Filter, attrs, store.FormatTime(q.CreatedAt), store.FormatTime(q.UpdatedAt))
	return mapErr(err)
}

func (r savedQueryRepo) Update(ctx context.Context, q store.SavedQuery) error {
	attrs, err := jsonText(nonNilStr(q.Attributes))
	if err != nil {
		return err
	}
	var dom any
	if q.DomainID != "" {
		dom = q.DomainID
	}
	res, err := r.d.q.ExecContext(ctx, `UPDATE saved_queries SET domain_id=?, name=?, base_dn=?, scope=?, filter=?, attributes=?, updated_at=? WHERE id=? AND project_id=?`,
		dom, q.Name, q.BaseDN, q.Scope, q.Filter, attrs, store.FormatTime(q.UpdatedAt), q.ID, q.ProjectID)
	return affected(res, mapErr(err))
}

func (r savedQueryRepo) Get(ctx context.Context, projectID, id string) (store.SavedQuery, error) {
	return scanSavedQuery(r.d.q.QueryRowContext(ctx, `SELECT `+savedQueryCols+` FROM saved_queries WHERE id = ? AND project_id = ?`, id, projectID))
}

func (r savedQueryRepo) List(ctx context.Context, projectID string) ([]store.SavedQuery, error) {
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+savedQueryCols+` FROM saved_queries WHERE project_id = ? ORDER BY name, id`, projectID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []store.SavedQuery
	for rows.Next() {
		q, err := scanSavedQuery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

func (r savedQueryRepo) Delete(ctx context.Context, projectID, id string) error {
	res, err := r.d.q.ExecContext(ctx, `DELETE FROM saved_queries WHERE id = ? AND project_id = ?`, id, projectID)
	return affected(res, err)
}
