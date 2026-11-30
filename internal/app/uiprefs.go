package app

import (
	"context"
	"encoding/json"

	"github.com/tzf1003/touchad/internal/service/settings"
)

// syncUIPrefs 在窗口打开之前把已保存的主题与语言交给原生层，窗口一出现就是正确的深浅色，
// 原生确认框也从第一次起使用正确的语言。读不到（首次运行、库里没有）就保持默认：跟随系统 / 简体中文。
func (a *App) syncUIPrefs(ctx context.Context) {
	for _, key := range []string{settings.KeyTheme, settings.KeyLanguage} {
		raw, err := a.Store.Settings().Get(ctx, key)
		if err != nil {
			continue
		}
		a.onSettingChanged(key, raw)
	}
}

// onSettingChanged 是 settings.Service 写入成功后的回调，也被启动时的 syncUIPrefs 复用。
// 取值已由 settings 白名单校验过；这里仍只接受字符串，其余忽略。
func (a *App) onSettingChanged(key string, value json.RawMessage) {
	if a.deps.UI == nil {
		return
	}
	var s string
	if json.Unmarshal(value, &s) != nil {
		return
	}
	switch key {
	case settings.KeyTheme:
		a.deps.UI.SetTheme(s)
	case settings.KeyLanguage:
		a.deps.UI.SetLanguage(s)
	}
}
