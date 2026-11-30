package platform

import "github.com/egoist/mygo"

// OpenMainWindow 创建主窗口，并锁定导航：离开应用自身来源的一切导航都被取消
// （来自目标环境的数据不得借导航获得对 Go 绑定的访问，ARCHITECTURE.md §2.2）。
func OpenMainWindow() *mygo.Window {
	win := mygo.NewWindow(mygo.WindowOptions{
		Title:           "TouchAD",
		Width:           1280,
		Height:          800,
		MinWidth:        960,
		MinHeight:       600,
		StateKey:        "main",
		BackgroundColor: "light-dark(#ffffff, #111111)",
		URL:             "/",
	})
	dev := mygo.IsDev()
	win.Page().OnWillNavigate(func(e *mygo.NavigateEvent) {
		if !AllowedNavigation(e.URL, dev) {
			e.PreventDefault()
		}
	})
	return win
}
