package sqlite

import (
	"context"

	"github.com/tzf1003/touchad/internal/store"
)

// probeSettingsRepo 实现 store.ProbeSettingsRepo（0008_asset_probe_settings.sql，#25）。
type probeSettingsRepo struct{ d *DB }

func (r probeSettingsRepo) Get(ctx context.Context, projectID string) (store.ProbeSettings, error) {
	var (
		s       store.ProbeSettings
		enabled int
		updated string
	)
	err := r.d.q.QueryRowContext(ctx,
		"SELECT project_id, enabled, interval_sec, updated_by, updated_at FROM asset_probe_settings WHERE project_id = ?",
		projectID).Scan(&s.ProjectID, &enabled, &s.IntervalSec, &s.UpdatedBy, &updated)
	if err != nil {
		return store.ProbeSettings{}, mapErr(err)
	}
	t, err := store.ParseTime(updated)
	if err != nil {
		return store.ProbeSettings{}, err
	}
	s.Enabled = enabled == 1
	s.UpdatedAt = t
	return s, nil
}

func (r probeSettingsRepo) Put(ctx context.Context, s store.ProbeSettings) error {
	_, err := r.d.q.ExecContext(ctx, `INSERT INTO asset_probe_settings (project_id, enabled, interval_sec, updated_by, updated_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (project_id) DO UPDATE SET
  enabled = excluded.enabled,
  interval_sec = excluded.interval_sec,
  updated_by = excluded.updated_by,
  updated_at = excluded.updated_at`,
		s.ProjectID, boolInt(s.Enabled), s.IntervalSec, s.UpdatedBy, store.FormatTime(s.UpdatedAt))
	return mapErr(err)
}
