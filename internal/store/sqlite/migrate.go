package sqlite

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"

	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/migrations"
)

var migrationName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

type migration struct {
	version  int
	name     string
	sql      string
	checksum string
}

func loadMigrations(fsys fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, e := range entries {
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("迁移文件名不合法: %s（应为 NNNN_name.sql）", e.Name())
		}
		body, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, err
		}
		v, _ := strconv.Atoi(m[1])
		sum := sha256.Sum256(body)
		out = append(out, migration{version: v, name: m[2], sql: string(body), checksum: hex.EncodeToString(sum[:])})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	for i, m := range out {
		if m.version != i+1 {
			return nil, fmt.Errorf("迁移版本必须从 1 连续递增，第 %d 个文件版本为 %d", i+1, m.version)
		}
	}
	return out, nil
}

func (d *DB) migrate(ctx context.Context) error {
	ms, err := loadMigrations(migrations.SQLite())
	if err != nil {
		return fmt.Errorf("sqlite: 读取迁移: %w", err)
	}
	return d.migrateWith(ctx, ms)
}

// migrateWith 应用尚未应用的迁移；已应用的迁移必须与记录的 checksum 一致，否则拒绝启动。
func (d *DB) migrateWith(ctx context.Context, ms []migration) error {
	if _, err := d.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		name       TEXT NOT NULL,
		checksum   TEXT NOT NULL,
		applied_at TEXT NOT NULL
	)`); err != nil {
		return fmt.Errorf("sqlite: 创建 schema_migrations: %w", err)
	}
	applied := map[int]string{}
	rows, err := d.db.QueryContext(ctx, `SELECT version, checksum FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("sqlite: 读取 schema_migrations: %w", err)
	}
	for rows.Next() {
		var v int
		var sum string
		if err := rows.Scan(&v, &sum); err != nil {
			_ = rows.Close()
			return err
		}
		applied[v] = sum
	}
	if err := rows.Close(); err != nil {
		return err
	}
	known := map[int]migration{}
	for _, m := range ms {
		known[m.version] = m
	}
	for v := range applied {
		if _, ok := known[v]; !ok {
			return fmt.Errorf("sqlite: 数据库含有本程序未知的迁移版本 %d（数据库来自更新的版本？），拒绝启动", v)
		}
	}
	for _, m := range ms {
		if sum, ok := applied[m.version]; ok {
			if sum != m.checksum {
				return fmt.Errorf("sqlite: 迁移 %04d_%s 已应用但内容被改动（checksum 不一致），拒绝启动", m.version, m.name)
			}
			continue
		}
		if err := d.InTx(ctx, func(tx store.Store) error {
			t := tx.(*DB)
			if _, err := t.q.ExecContext(ctx, m.sql); err != nil {
				return err
			}
			_, err := t.q.ExecContext(ctx, `INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)`,
				m.version, m.name, m.checksum, store.FormatTime(store.Now()))
			return err
		}); err != nil {
			return fmt.Errorf("sqlite: 应用迁移 %04d_%s: %w", m.version, m.name, err)
		}
	}
	return nil
}
