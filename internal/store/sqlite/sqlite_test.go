package sqlite

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/migrations"
	"github.com/tzf1003/touchad/internal/store/storetest"
)

func open(t *testing.T) *DB {
	t.Helper()
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "touchad.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store { return open(t) })
}

func TestPragmas(t *testing.T) {
	db := open(t)
	var mode string
	if err := db.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, %v", mode, err)
	}
	var fk int
	if err := db.db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys = %d, %v", fk, err)
	}
}

func TestMigrateIdempotentAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "touchad.db")
	for i := 0; i < 3; i++ {
		db, err := Open(context.Background(), path)
		if err != nil {
			t.Fatalf("第 %d 次打开: %v", i+1, err)
		}
		var n int
		if err := db.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil || n != wantMigrations(t) {
			t.Fatalf("schema_migrations 行数 = %d, %v", n, err)
		}
		_ = db.Close()
	}
}

func TestModifiedAppliedMigrationRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "touchad.db")
	db, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	// 模拟「已应用的迁移被改动」：用不同内容的同版本迁移再迁移一次。
	// 只改第一个迁移的内容；其余迁移用真实内容（否则会因「数据库含有未知版本」先失败）。
	tampered := fstest.MapFS{"0001_init.sql": {Data: []byte("-- tampered\nSELECT 1;")}}
	entries, err := fs.ReadDir(migrations.SQLite(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == "0001_init.sql" {
			continue
		}
		b, err := fs.ReadFile(migrations.SQLite(), e.Name())
		if err != nil {
			t.Fatal(err)
		}
		tampered[e.Name()] = &fstest.MapFile{Data: b}
	}
	ms, err := loadMigrations(tampered)
	if err != nil {
		t.Fatal(err)
	}
	err = db.migrateWith(context.Background(), ms)
	if err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("应拒绝被改动的迁移: %v", err)
	}
	_ = db.Close()
}

func TestUnknownNewerMigrationRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "touchad.db")
	db, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`INSERT INTO schema_migrations (version,name,checksum,applied_at) VALUES (99,'future','x','2030-01-01T00:00:00.000Z')`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := Open(context.Background(), path); err == nil || !strings.Contains(err.Error(), "未知的迁移版本") {
		t.Fatalf("来自更新版本的库应拒绝启动: %v", err)
	}
}

func TestMigrationFilesValid(t *testing.T) {
	if _, err := loadMigrations(migrations.SQLite()); err != nil {
		t.Fatal(err)
	}
}

func TestAuditTriggersBlockUpdateAndDelete(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	_, err := db.Audit().AppendChained(ctx, func(prev *store.AuditRecord) (store.AuditRecord, error) {
		return store.AuditRecord{ID: store.NewID(), RequestID: "r", Phase: store.PhaseDecision, TS: store.Now(), Actor: "system", ProjectID: store.DefaultProjectID,
			Action: "x", Result: store.ResultAllowed, Risk: "low", Detail: []byte(`{}`), Seq: 1, Hash: "h"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`UPDATE audit_logs SET actor='evil'`); err == nil {
		t.Fatal("UPDATE audit_logs 应被触发器拒绝")
	}
	if _, err := db.db.Exec(`DELETE FROM audit_logs`); err == nil {
		t.Fatal("DELETE audit_logs 应被触发器拒绝")
	}
}

func TestInvalidPath(t *testing.T) {
	if _, err := Open(context.Background(), ""); err == nil {
		t.Fatal("空路径应报错")
	}
}

func TestFileCreatedOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "touchad.db")
	db, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

// wantMigrations 是内置迁移文件的个数：新增迁移时不必再改这个测试。
func wantMigrations(t *testing.T) int {
	t.Helper()
	ms, err := loadMigrations(migrations.SQLite())
	if err != nil {
		t.Fatal(err)
	}
	return len(ms)
}
