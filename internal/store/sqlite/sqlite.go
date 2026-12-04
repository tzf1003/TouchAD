// Package sqlite 是 internal/store 的 SQLite 实现（modernc.org/sqlite，纯 Go，无 cgo）。
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	msqlite "modernc.org/sqlite"

	"github.com/tzf1003/touchad/internal/store"
)

// querier 是 *sql.DB 与 *sql.Tx 的公共子集。
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// DB 实现 store.Store。
type DB struct {
	db *sql.DB
	q  querier
	tx bool // 是否处于事务内
}

var _ store.Store = (*DB)(nil)

// Open 打开（必要时创建）数据库并迁移到最新。path 由上层注入（App.Path(PathUserData)/touchad.db），
// store 不依赖 mygo。
func Open(ctx context.Context, path string) (*DB, error) {
	d, err := openUnmigrated(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := d.migrate(ctx); err != nil {
		_ = d.db.Close()
		return nil, err
	}
	return d, nil
}

// openUnmigrated 只建立连接、不迁移；供升级测试逐版本迁移。
func openUnmigrated(ctx context.Context, path string) (*DB, error) {
	if path == "" || strings.ContainsAny(path, "?#") {
		return nil, fmt.Errorf("sqlite: 非法的数据库路径 %q", path)
	}
	// WAL；外键；等待锁最多 5s；事务一律 IMMEDIATE，避免读升级写时的死锁。
	dsn := path + "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	sdb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite: 打开 %s: %w", path, err)
	}
	sdb.SetMaxOpenConns(4)
	if err := sdb.PingContext(ctx); err != nil {
		_ = sdb.Close()
		return nil, fmt.Errorf("sqlite: 连接 %s: %w", path, err)
	}
	return &DB{db: sdb, q: sdb}, nil
}

// Close 关闭数据库。
func (d *DB) Close() error { return d.db.Close() }

// Driver 返回驱动名。
func (d *DB) Driver() string { return "sqlite" }

// Settings 等返回各仓储（共享同一 querier，因此在事务内自然参与事务）。
func (d *DB) Settings() store.SettingsRepo           { return settingsRepo{d} }
func (d *DB) Security() store.SecurityRepo           { return securityRepo{settingsRepo{d}} }
func (d *DB) Projects() store.ProjectRepo            { return projectRepo{d} }
func (d *DB) Credentials() store.CredentialRepo      { return credentialRepo{d} }
func (d *DB) Domains() store.DomainRepo              { return domainRepo{d} }
func (d *DB) Audit() store.AuditRepo                 { return auditRepo{d} }
func (d *DB) SavedQueries() store.SavedQueryRepo     { return savedQueryRepo{d} }
func (d *DB) Assets() store.AssetRepo                { return assetRepo{d} }
func (d *DB) KnownHosts() store.KnownHostRepo        { return knownHostRepo{d} }
func (d *DB) Scopes() store.ScopeRepo                { return scopeRepo{d} }
func (d *DB) DeviceConns() store.DeviceConnRepo      { return deviceConnRepo{d} }
func (d *DB) ProbeSettings() store.ProbeSettingsRepo { return probeSettingsRepo{d} }

// InTx 在事务内运行 fn；已在事务内时加入当前事务。
func (d *DB) InTx(ctx context.Context, fn func(tx store.Store) error) error {
	if d.tx {
		return fn(d)
	}
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: 开启事务: %w", err)
	}
	txStore := &DB{db: d.db, q: tx, tx: true}
	if err := fn(txStore); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			return errors.Join(err, fmt.Errorf("sqlite: 回滚: %w", rbErr))
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: 提交: %w", err)
	}
	return nil
}

// mapErr 把驱动错误归一为 store 的哨兵错误。
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	var se *msqlite.Error
	if errors.As(err, &se) && se.Code()&0xff == 19 { // SQLITE_CONSTRAINT（含 UNIQUE/FOREIGN KEY/CHECK）
		return fmt.Errorf("%w: %v", store.ErrConflict, err)
	}
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
