// Package app 是组合根：装配依赖并管理生命周期。
//
// 启动无副作用：New 只构造服务外壳（供 mygo.Bind 与 mygo generate 使用）；
// 打开数据库、迁移、访问钥匙串等一律放在 Start 里，由 cmd/touchad 在 App.WhenReady 之后调用。
// 本包不得导入 mygo（见 ARCHITECTURE.md §3）。
package app

import (
	"context"
	"log/slog"

	"github.com/tzf1003/touchad/internal/ipc"
	"github.com/tzf1003/touchad/internal/service/system"
)

// App 持有已绑定的 IPC 外壳与生命周期。
type App struct {
	log *slog.Logger
	env system.Env

	System *ipc.SystemService
}

// New 构造外壳，不做任何 I/O。
func New(env system.Env, log *slog.Logger) *App {
	if log == nil {
		log = slog.Default()
	}
	m := ipc.NewMapper(log, nil)
	return &App{log: log, env: env, System: ipc.NewSystemService(m)}
}

// Bindings 返回要交给 mygo.Bind 的服务。
func (a *App) Bindings() []any { return []any{a.System} }

// Start 在 App.WhenReady 之后调用：装配业务实现。
func (a *App) Start(ctx context.Context) error {
	ipc.AttachSystem(a.System, system.New(a.env))
	return nil
}

// Close 释放资源（退出时调用）。
func (a *App) Close() error { return nil }
