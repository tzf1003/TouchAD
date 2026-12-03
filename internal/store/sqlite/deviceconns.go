package sqlite

import (
	"context"
	"database/sql"

	"github.com/tzf1003/touchad/internal/store"
)

// deviceConnRepo 实现 store.DeviceConnRepo（0007_device_conns.sql）。
type deviceConnRepo struct{ d *DB }

const deviceConnCols = "project_id, asset_id, protocol, port, winrm_https, winrm_auth, skip_verify, ca_pem, default_credential_id, updated_by, updated_at"

func scanDeviceConn(s interface{ Scan(...any) error }) (store.DeviceConn, error) {
	var (
		c       store.DeviceConn
		https   int
		skip    int
		cred    sql.NullString
		updated string
	)
	if err := s.Scan(&c.ProjectID, &c.AssetID, &c.Protocol, &c.Port, &https, &c.WinRMAuth, &skip, &c.CAPEM,
		&cred, &c.UpdatedBy, &updated); err != nil {
		return store.DeviceConn{}, mapErr(err)
	}
	t, err := store.ParseTime(updated)
	if err != nil {
		return store.DeviceConn{}, err
	}
	c.WinRMHTTPS = https == 1
	c.SkipVerify = skip == 1
	c.DefaultCredentialID = cred.String
	c.UpdatedAt = t
	return c, nil
}

func (r deviceConnRepo) Get(ctx context.Context, projectID, assetID string) (store.DeviceConn, error) {
	row := r.d.q.QueryRowContext(ctx, "SELECT "+deviceConnCols+" FROM device_conns WHERE project_id = ? AND asset_id = ?",
		projectID, assetID)
	return scanDeviceConn(row)
}

func (r deviceConnRepo) Put(ctx context.Context, c store.DeviceConn) error {
	var cred any // 空凭据写 NULL，满足外键
	if c.DefaultCredentialID != "" {
		cred = c.DefaultCredentialID
	}
	_, err := r.d.q.ExecContext(ctx, `INSERT INTO device_conns (`+deviceConnCols+`)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (project_id, asset_id) DO UPDATE SET
  protocol = excluded.protocol,
  port = excluded.port,
  winrm_https = excluded.winrm_https,
  winrm_auth = excluded.winrm_auth,
  skip_verify = excluded.skip_verify,
  ca_pem = excluded.ca_pem,
  default_credential_id = excluded.default_credential_id,
  updated_by = excluded.updated_by,
  updated_at = excluded.updated_at`,
		c.ProjectID, c.AssetID, c.Protocol, c.Port, boolInt(c.WinRMHTTPS), c.WinRMAuth, boolInt(c.SkipVerify),
		c.CAPEM, cred, c.UpdatedBy, store.FormatTime(c.UpdatedAt))
	return mapErr(err)
}

func (r deviceConnRepo) Delete(ctx context.Context, projectID, assetID string) error {
	return affected(r.d.q.ExecContext(ctx, "DELETE FROM device_conns WHERE project_id = ? AND asset_id = ?", projectID, assetID))
}
