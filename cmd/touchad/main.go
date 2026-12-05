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

// webviewCheck 供 CI 与实机排障：`touchad --webview-check <文件>` 只做运行时检测（与启动时同一个 mygo.WebViewAvailable），
// 写出 {"webview":bool} 后以 0（有）或 platform.ExitWebViewMissing（无）退出；不弹窗、不启动应用、无其他副作用。
func webviewCheck(path string) (int, error) {
	ok := mygo.WebViewAvailable()
	b, err := json.Marshal(map[string]any{"webview": ok, "os": runtime.GOOS, "arch": runtime.GOARCH})
	if err != nil {
		return 1, err
	}
	// O_EXCL：不覆盖、不跟随已存在的文件（含符号链接），调用方需给出一个新路径。
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 1, err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return 1, err
	}
	if err := f.Close(); err != nil {
		return 1, err
	}
	if !ok {
		return platform.ExitWebViewMissing, nil
	}
	return 0, nil
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--selfcheck" {
		if err := selfcheck(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--webview-check" {
		code, err := webviewCheck(os.Args[2])
		if err != nil {
			log.Fatal(err)
		}
		os.Exit(code)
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
		OpenURL:   mygo.Shell.OpenExternal,
	}, logger)
	mygo.Bind(a.Bindings()...)

	guard := platform.DefaultStartupGuard(os.Stderr)
	mygo.App.WhenReady(func() {
		// 先于一切有副作用的动作（打开数据库、迁移、钥匙串）检查系统 WebView：缺失时弹原生提示并以明确退出码结束，
		// 不让用户面对「双击没反应」（#71）。对话框只能在 WhenReady 之后用，所以不放在 main 里。
		if !guard.Check() {
			return
		}
		if err := a.Start(context.Background()); err != nil {
			log.Fatalf("启动失败: %v", err)
		}
		w := guard.OpenMainWindowOrExit(platform.OpenMainWindow, func() {
			// App.Exit 不触发 OnWillQuit：自己关闭数据库与会话，避免半途退出留下未收尾的状态。
			_ = a.Close()
		})
		if w == nil {
			return
		}
		win.Store(w)
		// 锁屏/休眠：回收全部目录连接，避免已认证的会话在无人看管时继续存活（ARCHITECTURE.md §3.3）。
		mygo.Power.OnLockScreen(func() { a.RecycleConnections("屏幕已锁定，已断开目录连接") })
		mygo.Power.OnSuspend(func() { a.RecycleConnections("系统休眠，已断开目录连接") })
	})
	mygo.App.OnWillQuit(func(*mygo.QuitEvent) { _ = a.Close() })

	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
