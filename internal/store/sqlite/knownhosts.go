package sqlite

import (
	"context"

	"github.com/tzf1003/touchad/internal/store"
)

type knownHostRepo struct{ d *DB }

const knownHostCols = `id, project_id, host, port, key_type, public_key, fingerprint_sha256, created_by, created_at, updated_at`

func scanKnownHost(s interface{ Scan(...any) error }) (store.KnownHost, error) {
	var h store.KnownHost
	var created, updated string
	if err := s.Scan(&h.ID, &h.ProjectID, &h.Host, &h.Port, &h.KeyType, &h.PublicKey, &h.Fingerprint, &h.CreatedBy, &created, &updated); err != nil {
		return h, mapErr(err)
	}
	var err error
	if h.CreatedAt, err = store.ParseTime(created); err != nil {
		return h, err
	}
	h.UpdatedAt, err = store.ParseTime(updated)
	return h, err
}

func (r knownHostRepo) Get(ctx context.Context, projectID, host string, port int) (store.KnownHost, error) {
	return scanKnownHost(r.d.q.QueryRowContext(ctx, `SELECT `+knownHostCols+` FROM ssh_known_hosts WHERE project_id = ? AND host = ? AND port = ?`, projectID, host, port))
}

func (r knownHostRepo) List(ctx context.Context, projectID string) ([]store.KnownHost, error) {
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+knownHostCols+` FROM ssh_known_hosts WHERE project_id = ? ORDER BY host, port`, projectID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []store.KnownHost
	for rows.Next() {
		h, err := scanKnownHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (r knownHostRepo) Create(ctx context.Context, h store.KnownHost) error {
	_, err := r.d.q.ExecContext(ctx, `INSERT INTO ssh_known_hosts (`+knownHostCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		h.ID, h.ProjectID, h.Host, h.Port, h.KeyType, h.PublicKey, h.Fingerprint, h.CreatedBy, store.FormatTime(h.CreatedAt), store.FormatTime(h.UpdatedAt))
	return mapErr(err)
}

func (r knownHostRepo) Replace(ctx context.Context, h store.KnownHost, expectFingerprint string) error {
	res, err := r.d.q.ExecContext(ctx, `UPDATE ssh_known_hosts SET key_type = ?, public_key = ?, fingerprint_sha256 = ?, updated_at = ?
		WHERE id = ? AND project_id = ? AND fingerprint_sha256 = ?`,
		h.KeyType, h.PublicKey, h.Fingerprint, store.FormatTime(h.UpdatedAt), h.ID, h.ProjectID, expectFingerprint)
	return casAffected(res, mapErr(err))
}

func (r knownHostRepo) Delete(ctx context.Context, projectID, id, expectFingerprint string) error {
	res, err := r.d.q.ExecContext(ctx, `DELETE FROM ssh_known_hosts WHERE id = ? AND project_id = ? AND fingerprint_sha256 = ?`, id, projectID, expectFingerprint)
	return casAffected(res, mapErr(err))
}

// casAffected 把「0 行受影响」解释为 CAS 冲突（记录不存在或指纹已变）。
func casAffected(res interface{ RowsAffected() (int64, error) }, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrConflict
	}
	return nil
}
