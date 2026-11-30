package sqlite

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/tzf1003/touchad/internal/store"
)

type auditRepo struct{ d *DB }

const auditCols = `seq, id, request_id, phase, ts, actor, project_id, action, target_type, target_id, domain_id, result, risk, detail, prev_hash, hash`

func scanAudit(s interface{ Scan(...any) error }) (store.AuditRecord, error) {
	var r store.AuditRecord
	var ts, detail string
	if err := s.Scan(&r.Seq, &r.ID, &r.RequestID, &r.Phase, &ts, &r.Actor, &r.ProjectID, &r.Action, &r.TargetType, &r.TargetID,
		&r.DomainID, &r.Result, &r.Risk, &detail, &r.PrevHash, &r.Hash); err != nil {
		return r, mapErr(err)
	}
	t, err := store.ParseTime(ts)
	if err != nil {
		return r, err
	}
	r.TS = t
	r.Detail = json.RawMessage(detail)
	return r, nil
}

// AppendChained 在一个事务里读链尾并写入新记录；并发写入由 IMMEDIATE 事务串行化。
func (r auditRepo) AppendChained(ctx context.Context, build func(prev *store.AuditRecord) (store.AuditRecord, error)) (store.AuditRecord, error) {
	var out store.AuditRecord
	err := r.d.InTx(ctx, func(tx store.Store) error {
		t := tx.(*DB)
		var prev *store.AuditRecord
		row := t.q.QueryRowContext(ctx, `SELECT `+auditCols+` FROM audit_logs ORDER BY seq DESC LIMIT 1`)
		p, err := scanAudit(row)
		switch {
		case err == nil:
			prev = &p
		case err == store.ErrNotFound:
		default:
			return err
		}
		rec, err := build(prev)
		if err != nil {
			return err
		}
		_, err = t.q.ExecContext(ctx, `INSERT INTO audit_logs (`+auditCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			rec.Seq, rec.ID, rec.RequestID, rec.Phase, store.FormatTime(rec.TS), rec.Actor, rec.ProjectID, rec.Action, rec.TargetType, rec.TargetID,
			rec.DomainID, rec.Result, rec.Risk, string(rec.Detail), rec.PrevHash, rec.Hash)
		if err != nil {
			return mapErr(err)
		}
		out = rec
		return nil
	})
	return out, err
}

type auditFilterSQL struct {
	clause string
	args   []any
}

func buildAuditWhere(f store.AuditFilter) auditFilterSQL {
	var conds []string
	var args []any
	eq := func(col, v string) {
		if v != "" {
			conds = append(conds, col+" = ?")
			args = append(args, v)
		}
	}
	eq("actor", f.Actor)
	eq("action", f.Action)
	eq("domain_id", f.DomainID)
	eq("request_id", f.RequestID)
	eq("result", f.Result)
	eq("phase", f.Phase)
	if !f.Since.IsZero() {
		conds = append(conds, "ts >= ?")
		args = append(args, store.FormatTime(f.Since))
	}
	if !f.Until.IsZero() {
		conds = append(conds, "ts <= ?")
		args = append(args, store.FormatTime(f.Until))
	}
	if len(conds) == 0 {
		return auditFilterSQL{}
	}
	return auditFilterSQL{clause: " WHERE " + strings.Join(conds, " AND "), args: args}
}

func (r auditRepo) List(ctx context.Context, f store.AuditFilter, p store.Page) ([]store.AuditRecord, int, error) {
	p = p.Normalize()
	w := buildAuditWhere(f)
	var total int
	if err := r.d.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`+w.clause, w.args...).Scan(&total); err != nil {
		return nil, 0, mapErr(err)
	}
	args := append(append([]any{}, w.args...), p.Limit, p.Offset)
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+auditCols+` FROM audit_logs`+w.clause+` ORDER BY seq DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	defer rows.Close()
	var out []store.AuditRecord
	for rows.Next() {
		rec, err := scanAudit(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, rec)
	}
	return out, total, rows.Err()
}

func (r auditRepo) Scan(ctx context.Context, fn func(store.AuditRecord) error) error {
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+auditCols+` FROM audit_logs ORDER BY seq ASC`)
	if err != nil {
		return mapErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		rec, err := scanAudit(rows)
		if err != nil {
			return err
		}
		if err := fn(rec); err != nil {
			return err
		}
	}
	return rows.Err()
}
