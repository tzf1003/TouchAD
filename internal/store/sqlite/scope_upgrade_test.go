package sqlite

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/tzf1003/touchad/internal/store/migrations"
)

// 升级路径：scopes 迁移之前已存在的 authorized 资产不能因为新表里没有规则而保留授权。
// 物化列必须等于「按规则重算」的结果，而升级后没有任何规则，所以应回到 unauthorized，主机名保持不变。
func TestScopesMigrationResetsPreexistingAuthorization(t *testing.T) {
	ctx := context.Background()
	d, err := openUnmigrated(ctx, filepath.Join(t.TempDir(), "upgrade.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	ms, err := loadMigrations(migrations.SQLite())
	if err != nil {
		t.Fatal(err)
	}
	split := -1
	for i, m := range ms {
		if m.name == "scopes" {
			split = i
		}
	}
	if split < 0 {
		t.Fatal("缺少 scopes 迁移")
	}
	if err := d.migrateWith(ctx, ms[:split]); err != nil {
		t.Fatal(err)
	}
	if _, err := d.db.ExecContext(ctx, `INSERT INTO assets
		(id, project_id, source, hostname, authorization, created_at, updated_at)
		VALUES ('a-old', 'default', 'manual', 'old-host', 'authorized', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := d.migrateWith(ctx, ms); err != nil {
		t.Fatal(err)
	}
	var auth, host string
	if err := d.db.QueryRowContext(ctx, `SELECT authorization, hostname FROM assets WHERE id = 'a-old'`).Scan(&auth, &host); err != nil {
		t.Fatal(err)
	}
	if auth != "unauthorized" || host != "old-host" {
		t.Fatalf("升级后 authorization = %q、hostname = %q；应为 unauthorized 且保留 old-host", auth, host)
	}
}
