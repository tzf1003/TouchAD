// Package app 是组合根：装配依赖并管理生命周期。
//
// 启动无副作用：New 只构造服务外壳（供 mygo.Bind 与 mygo generate 使用）；
// 打开数据库、迁移、访问钥匙串等一律放在 Start 里，由 cmd/touchad 在 App.WhenReady 之后调用。
// 本包不得导入 mygo（见 ARCHITECTURE.md §3）。
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/ipc"
	"github.com/tzf1003/touchad/internal/redact"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/security"
	"github.com/tzf1003/touchad/internal/service/settings"
	"github.com/tzf1003/touchad/internal/service/system"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

// Deps 是由 cmd/touchad 注入的、依赖 mygo 的实现（本包不得导入 mygo）。
type Deps struct {
	KeyStore  secret.KeyStore  // 系统钥匙串
	Confirmer access.Confirmer // 原生确认对话框
}

// App 持有已绑定的 IPC 外壳、业务服务与生命周期。
type App struct {
	log  *slog.Logger
	env  system.Env
	deps Deps

	System *ipc.SystemService

	// Start 之后可用：
	Store       store.Store
	Guard       *access.Guard
	Audit       *audit.Recorder
	Vault       *secret.Vault
	Settings    *settings.Service
	Credentials *credential.Service
	Security    *security.Service
	Operator    access.Actor
}

// New 构造外壳，不做任何 I/O。
func New(env system.Env, deps Deps, log *slog.Logger) *App {
	if log == nil {
		log = slog.Default()
	}
	m := ipc.NewMapper(log, redact.String)
	return &App{log: log, env: env, deps: deps, System: ipc.NewSystemService(m)}
}

// Bindings 返回要交给 mygo.Bind 的服务。
func (a *App) Bindings() []any { return []any{a.System} }

// Start 在 App.WhenReady 之后调用：打开数据库（含迁移）、装配 Guard 与业务服务。
func (a *App) Start(ctx context.Context) error {
	dir, err := a.env.DataDir()
	if err != nil {
		return fmt.Errorf("数据目录: %w", err)
	}
	db, err := sqlite.Open(ctx, filepath.Join(dir, "touchad.db"))
	if err != nil {
		return fmt.Errorf("打开数据库: %w", err)
	}
	a.Store = db
	a.Audit = audit.New(db.Audit())
	a.Vault = secret.NewVault(a.deps.KeyStore)
	a.Guard = access.NewGuard(db, a.Audit, nil, nil)
	if a.deps.Confirmer != nil {
		a.Guard.SetConfirmer(a.deps.Confirmer)
	}
	a.Operator = access.Local(a.env.Operator())
	a.Settings = settings.New(db, a.Guard)
	a.Credentials = credential.New(db, a.Guard, a.Vault)
	a.Security = security.New(a.Guard)

	sys := system.New(a.env)
	sys.AddCheck(func(ctx context.Context) system.Component {
		if _, err := db.Settings().Get(ctx, "health.probe"); err != nil && !errors.Is(err, store.ErrNotFound) {
			return system.Component{Name: "database", Status: "unavailable", Detail: redact.String(err.Error())}
		}
		return system.Component{Name: "database", Status: "ok"}
	})
	sys.AddCheck(func(ctx context.Context) system.Component {
		if err := a.Vault.Available(); err != nil {
			return system.Component{Name: "keystore", Status: "unavailable", Detail: "系统钥匙串不可用：凭据无法保存（不会回退为明文）"}
		}
		return system.Component{Name: "keystore", Status: "ok"}
	})
	ipc.AttachSystem(a.System, sys)
	return nil
}

// Close 释放资源（退出时调用）。
func (a *App) Close() error {
	if a.Store != nil {
		return a.Store.Close()
	}
	return nil
}
