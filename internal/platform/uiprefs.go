package platform

import (
	"sync/atomic"

	"github.com/egoist/mygo"
)

// UIPrefs 把界面偏好同步到原生层（实现 app.UIPrefs）：
//   - 主题：mygo.Theme.SetSource 让原生窗口外观（标题栏、窗口背景、原生对话框、页面的 prefers-color-scheme）
//     与设置里的 ui.theme 一致，而不只是页面里的 .dark 类；
//   - 语言：原生确认框的文案语言（NativeConfirmer 通过 Language 读取）。
//
// 主题调用可在任意 goroutine 上进行（MyGo 内部切回主线程），启动时在窗口创建之前调用也是安全的。
type UIPrefs struct {
	lang atomic.Pointer[string]
}

// ThemeSource 把 ui.theme 的取值映射到 MyGo 的主题来源；未知取值返回 false（调用方保持原状）。
func ThemeSource(pref string) (mygo.ThemeSource, bool) {
	switch pref {
	case "system":
		return mygo.ThemeSystem, true
	case "light":
		return mygo.ThemeLight, true
	case "dark":
		return mygo.ThemeDark, true
	}
	return "", false
}

// SetTheme 切换原生外观。
func (u *UIPrefs) SetTheme(pref string) {
	if src, ok := ThemeSource(pref); ok {
		mygo.Theme.SetSource(src)
	}
}

// SetLanguage 记录原生对话框使用的语言。
func (u *UIPrefs) SetLanguage(lang string) {
	if l, ok := normalizeLang(lang); ok {
		u.lang.Store(&l)
	}
}

// Language 返回当前原生对话框语言，未设置时为简体中文（与设置的默认值一致）。
func (u *UIPrefs) Language() string {
	if p := u.lang.Load(); p != nil {
		return *p
	}
	return LangZH
}
