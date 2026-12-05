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
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/ipc"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/redact"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/asset"
	"github.com/tzf1003/touchad/internal/service/auditlog"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/deviceconn"
	"github.com/tzf1003/touchad/internal/service/directory"
	"github.com/tzf1003/touchad/internal/service/domain"
	remotesvc "github.com/tzf1003/touchad/internal/service/remote"
	"github.com/tzf1003/touchad/internal/service/remoteops"
	"github.com/tzf1003/touchad/internal/service/security"
	"github.com/tzf1003/touchad/internal/service/settings"
	"github.com/tzf1003/touchad/internal/service/sshconn"
	"github.com/tzf1003/touchad/internal/service/system"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

// Deps 是由 cmd/touchad 注入的、依赖 mygo 的实现（本包不得导入 mygo）。
type Deps struct {
	KeyStore  secret.KeyStore  // 系统钥匙串
	Confirmer access.Confirmer // 原生确认对话框
	UI        UIPrefs          // 原生窗口外观与原生对话框语言（可为 nil：无窗口环境）
	Files     ipc.FilePicker   // 原生文件对话框（LDIF 导入导出；可为 nil：无窗口环境）
	OpenURL   system.Opener    // 系统浏览器打开外链（mygo.Shell.OpenExternal；可为 nil：无窗口环境）
}

// UIPrefs 把界面偏好同步到原生层：窗口外观（深浅色）随 ui.theme，原生确认框语言随 ui.language。
// 实现在 internal/platform（依赖 mygo）；本包只依赖这个接口，因此可在无窗口环境下测试。
type UIPrefs interface {
	SetTheme(pref string)    // "system" | "light" | "dark"
	SetLanguage(lang string) // "zh-CN" | "en"
}

// App 持有已绑定的 IPC 外壳、业务服务与生命周期。
type App struct {
	log  *slog.Logger
	env  system.Env
	deps Deps

	System       *ipc.SystemService
	Domains      *ipc.DomainService
	DirectoryIP  *ipc.DirectoryService
	LdifIP       *ipc.LdifService
	Assets       *ipc.AssetService
	Objects      *ipc.ObjectService
	Access       *ipc.AccessService
	Credential   *ipc.CredentialService
	AuditSvc     *ipc.AuditService
	SettingsIP   *ipc.SettingsService
	RemoteIP     *ipc.RemoteService
	DeviceConnIP *ipc.DeviceConnService
	RemoteOpsIP  *ipc.RemoteOpsService

	// Start 之后可用：
	Store       store.Store
	Guard       *access.Guard
	Audit       *audit.Recorder
	Vault       *secret.Vault
	Settings    *settings.Service
	Credentials *credential.Service
	Security    *security.Service
	Domain      *domain.Service
	Directory   *directory.Service
	Remote      *remotesvc.Service
	DeviceConn  *deviceconn.Service
	SSHConn     *sshconn.Service
	RemoteOps   *remoteops.Service
	AuditLog    *auditlog.Service
	Operator    access.Actor

	stop context.CancelFunc
}

// WriteModeSweepInterval 是检查写模式是否到期并补写审计的间隔。
// 判定本身按时间计算、不依赖它；它只负责把「自动回到只读」落审计并通知页面。
const WriteModeSweepInterval = 20 * time.Second

// New 构造外壳，不做任何 I/O。
func New(env system.Env, deps Deps, log *slog.Logger) *App {
	if log == nil {
		log = slog.Default()
	}
	m := ipc.NewMapper(log, redact.String)
	return &App{log: log, env: env, deps: deps,
		System: ipc.NewSystemService(m), Domains: ipc.NewDomainService(m), DirectoryIP: ipc.NewDirectoryService(m), Objects: ipc.NewObjectService(m), LdifIP: ipc.NewLdifService(m), Assets: ipc.NewAssetService(m), Access: ipc.NewAccessService(m),
		Credential: ipc.NewCredentialService(m), AuditSvc: ipc.NewAuditService(m), SettingsIP: ipc.NewSettingsService(m), RemoteIP: ipc.NewRemoteService(m),
		DeviceConnIP: ipc.NewDeviceConnService(m), RemoteOpsIP: ipc.NewRemoteOpsService(m)}
}

// Bindings 返回要交给 mygo.Bind 的服务。
func (a *App) Bindings() []any {
	return []any{a.System, a.Domains, a.DirectoryIP, a.Objects, a.LdifIP, a.Assets, a.Access, a.Credential, a.AuditSvc, a.SettingsIP, a.RemoteIP, a.DeviceConnIP, a.RemoteOpsIP}
}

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
	a.syncUIPrefs(ctx)
	a.Settings.SetNotify(a.onSettingChanged)
	a.Credentials = credential.New(db, a.Guard, a.Vault)
	a.Security = security.New(a.Guard)
	// 以只读启动：在任何服务可用之前先丢弃未到期的写模式（审计写失败时 Guard 也会先落只读再报错，即 fail-closed；这里只记日志）。
	if reverted, err := a.Security.ApplyStartupPolicy(ctx); err != nil {
		a.log.Warn("启动时应用「以只读启动」策略失败", "err", redact.String(err.Error()))
	} else if reverted {
		a.log.Info("以只读启动：已丢弃上次未到期的写模式")
	}

	sys := system.New(a.env, a.Guard, a.deps.OpenURL)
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
	a.Domain = domain.New(db, a.Guard, a.Credentials, ldapx.NetDialer{})
	a.Directory = directory.New(a.Guard, a.Domain, 0)
	a.Directory.SetNotify(ipc.BroadcastDirectory)
	queries := directory.NewQueries(db, a.Guard)
	a.Domain.OnChange(a.Directory.Forget) // 域配置变更/删除时回收对应的目录连接
	// 远程会话（#27）：范围由 access.Guard 按授权清单判定（#26）。设备来源是资产的远程连接配置（#26 PR-A3，asset.DeviceSource）；
	// 没有配置的设备以 remote.not_configured 拒绝并写拒绝审计（fail closed）。拨号地址只来自 Guard.AuthorizeDial。
	a.Remote = remotesvc.New(a.Guard, remotesvc.Deps{Devices: asset.NewDeviceSource(db), Credentials: a.Credentials, Pins: a.Domain, Dialer: remoteDialer{}}, 0)
	a.Remote.SetNotify(ipc.BroadcastRemote)
	a.Domain.OnChange(func(string) { a.Remote.SweepOutOfScope(context.Background()) }) // 域配置变化后，立即断开已不在范围内的会话
	a.DeviceConn = deviceconn.New(db, a.Guard, a.Remote)
	// SSH 设备的交互终端与命令执行（#29）：会话借用远程服务的连接池；Guard 高风险确认与结果审计在 sshconn 的会话里做。
	a.SSHConn = sshconn.New(db, a.Guard, a.Credentials, a.Remote)
	a.RemoteOps = remoteops.New(db, a.Guard, winRMExec{next: a.Remote}, a.SSHConn)
	a.AuditLog = auditlog.New(a.Guard, a.Audit)
	actor := func() access.Actor { return a.Operator }

	a.Domain.SetNotify(ipc.BroadcastDomain)
	a.Audit.SetNotify(func(r store.AuditRecord) { ipc.BroadcastAudit(auditlog.ToRecord(r)) })

	ipc.AttachSystem(a.System, sys, actor)
	ipc.AttachDomain(a.Domains, a.Domain, actor)
	ipc.AttachDirectory(a.DirectoryIP, a.Directory, queries, actor)
	ipc.AttachLdif(a.LdifIP, a.Directory, a.deps.Files, actor)
	ipc.AttachObjects(a.Objects, a.Directory, actor)
	assets := asset.New(db, a.Guard, a.Directory)
	assets.SetRevoker(remoteRevoker{s: a.Remote}) // 资产失去授权或地址变化时断开它的远程会话（plan §3.5）
	assets.SetPinSource(a.Domain)                 // WinRM HTTPS 识别的证书固定来源（§6.1，与远程会话同一来源）
	ipc.AttachAssets(a.Assets, assets, a.deps.Files, actor)
	ipc.AttachAccess(a.Access, a.Security, actor)
	ipc.AttachAccessScope(a.Access, assets) // 授权清单（范围规则与域闸门）由资产服务执行，挂在访问控制入口下
	ipc.AttachCredential(a.Credential, a.Credentials, actor)
	ipc.AttachAudit(a.AuditSvc, a.AuditLog, actor)
	ipc.AttachSettings(a.SettingsIP, a.Settings, actor)
	ipc.AttachRemote(a.RemoteIP, a.Remote)
	ipc.AttachDeviceConn(a.DeviceConnIP, a.DeviceConn, actor)
	ipc.AttachRemoteOps(a.RemoteOpsIP, a.RemoteOps, actor)

	sweepCtx, cancel := context.WithCancel(context.Background())
	a.stop = cancel
	go a.sweepWriteMode(sweepCtx)
	go a.Directory.Run(sweepCtx)
	go a.Remote.Run(sweepCtx)
	go assets.RunProbeSchedule(sweepCtx) // 定时在线探测：设置关闭时不发出探测流量（#25）
	return nil
}

// sweepWriteMode 周期性检查限时写模式：到期则落回只读、补写审计并通知页面。
func (a *App) sweepWriteMode(ctx context.Context) {
	t := time.NewTicker(WriteModeSweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if expired, err := a.Security.ExpireWriteMode(ctx); err != nil {
				a.log.Warn("写模式到期处理失败", "err", redact.String(err.Error()))
			} else if expired {
				a.log.Info("写模式已到期，自动回到只读")
				a.RecycleConnections("写模式已到期，已断开目录连接")
				ipc.BroadcastAccess(ctx, a.Security)
			}
		}
	}
}

// RecycleConnections 回收全部目录连接并清空游标与缓存（锁屏、休眠、写模式回只读；ARCHITECTURE.md §3.3）。
// 下次读取会按需重新建立连接（重新走 Guard 与审计）。
func (a *App) RecycleConnections(reason string) {
	if a.Directory != nil {
		a.Directory.RecycleAll(reason)
	}
	if a.Remote != nil {
		a.Remote.RecycleAll(reason) // 远程会话同样：锁屏/休眠/写模式回只读后须重新经授权与 Guard 建立
	}
}

// Close 释放资源（退出时调用）。
func (a *App) Close() error {
	if a.stop != nil {
		a.stop()
	}
	if a.Directory != nil {
		a.Directory.Close()
	}
	if a.RemoteOps != nil {
		a.RemoteOps.Close() // 先结束终端（它们借用远程服务的连接），再关远程服务
	}
	if a.Remote != nil {
		a.Remote.Close()
	}
	if a.Store != nil {
		return a.Store.Close()
	}
	return nil
}
