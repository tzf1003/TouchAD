package platform

import "github.com/egoist/mygo"

// OpenMainWindow 创建主窗口，并锁定导航：离开应用自身来源的一切导航都被取消
// （来自目标环境的数据不得借导航获得对 Go 绑定的访问，ARCHITECTURE.md §2.2）。
func OpenMainWindow() *mygo.Window {
	win := mygo.NewWindow(mygo.WindowOptions{
		Title:     "TouchAD",
		Width:     1280,
		Height:    800,
		MinWidth:  960,
		MinHeight: 600,
		StateKey:  "main",
		// 与设计系统 --background 的浅色/深色值一致（docs/design/DESIGN-SYSTEM.md §2）；随 Theme.SetSource 自动切换。
		BackgroundColor: "light-dark(#f5f6f8, #0f1217)",
		URL:             "/",
	})
	dev := mygo.IsDev()
	win.Page().OnWillNavigate(func(e *mygo.NavigateEvent) {
		if !AllowedNavigation(e.URL, dev) {
			e.PreventDefault()
		}
	})
	win.Page().SetWindowOpenHandler(DenyWindowOpen)
	return win
}

// DenyWindowOpen 拒绝页面的 window.open() 与 target="_blank" 链接。
// MyGo 在没有处理器时会把 http(s) 链接直接交给系统浏览器——这会绕过
// SystemService.OpenExternal 的校验，且无需用户确认；任何新窗口也不应获得
// 对 Go 绑定的访问（ARCHITECTURE.md §2.2）。外链只能经显式的「在浏览器打开」动作。
func DenyWindowOpen(mygo.WindowOpenRequest) *mygo.WindowOptions { return nil }
