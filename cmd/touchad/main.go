// Command touchad 是 TouchAD 桌面应用入口。
//
// App.Run 之前只做绑定与装配（`mygo generate` 会运行到 App.Run 为止），不得有副作用。
package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"runtime"
	"sync/atomic"

	"github.com/egoist/mygo"

	"github.com/tzf1003/touchad/internal/app"
	"github.com/tzf1003/touchad/internal/platform"
)

// selfcheck 供 CI 断言发布产物不是开发构建（开发构建信任回环地址上任意端口的页面，ARCHITECTURE.md §2.2）：
// `touchad --selfcheck <文件>` 写出构建信息后立即退出，不启动应用、无任何其他副作用。
func selfcheck(path string) error {
	b, err := json.Marshal(map[string]any{"dev": mygo.IsDev(), "os": runtime.GOOS, "arch": runtime.GOARCH})
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--selfcheck" {
		if err := selfcheck(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	mygo.App.SetName("TouchAD")
	// 所有 slog 输出先经脱敏 Handler（ARCHITECTURE.md §8.3）：以后直接 slog.Info(... "password", x) 也不会原样落盘。
	logger := setupLogging(os.Stderr)

	var win atomic.Pointer[mygo.Window] // 对话框在其它 goroutine 读取父窗口
	ui := &platform.UIPrefs{}           // 设置里的主题/语言 → 原生窗口外观与原生确认框语言
	a := app.New(platform.Env{}, app.Deps{
		KeyStore:  platform.KeyStore{},
		Confirmer: platform.NativeConfirmer{Parent: win.Load, Lang: ui.Language},
		UI:        ui,
		Files:     platform.FilePicker{Parent: win.Load, Lang: ui.Language},
	}, logger)
	mygo.Bind(a.Bindings()...)

	mygo.App.WhenReady(func() {
		if err := a.Start(context.Background()); err != nil {
			log.Fatalf("启动失败: %v", err)
		}
		win.Store(platform.OpenMainWindow())
		// 锁屏/休眠：回收全部目录连接，避免已认证的会话在无人看管时继续存活（ARCHITECTURE.md §3.3）。
		mygo.Power.OnLockScreen(func() { a.RecycleConnections("屏幕已锁定，已断开目录连接") })
		mygo.Power.OnSuspend(func() { a.RecycleConnections("系统休眠，已断开目录连接") })
	})
	mygo.App.OnWillQuit(func(*mygo.QuitEvent) { _ = a.Close() })

	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
