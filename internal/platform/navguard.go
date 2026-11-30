// Package platform 封装与操作系统/框架相关的适配：数据目录、导航锁、钥匙串等。
// 它是除 cmd/touchad 与 internal/ipc 之外唯一允许导入 mygo 的包（ARCHITECTURE.md §3）。
package platform

import "net/url"

// devOrigin 是 `mygo dev` 下 Vite 开发服务器的来源（与 mygo.config.ts 的 devUrl 一致）。
const devOrigin = "http://localhost:5173"

// ownOrigins 是应用自身页面的来源：macOS 为 mygo://localhost，Windows 为
// http://mygo.localhost（ARCHITECTURE.md §2.2）。
var ownOrigins = map[string]bool{
	"mygo://localhost":       true,
	"http://mygo.localhost":  true,
	"https://mygo.localhost": true,
}

// AllowedNavigation 判断主窗口是否可以导航到 rawURL。只允许应用自身来源；
// dev 为 true（开发构建）时额外允许 Vite 开发服务器。其余一律拒绝：
// 外链只能经显式的「在浏览器打开」动作交给系统浏览器。
func AllowedNavigation(rawURL string, dev bool) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	origin := u.Scheme + "://" + u.Host
	if ownOrigins[origin] {
		return true
	}
	return dev && origin == devOrigin
}

// ExternalURLAllowed 判断 rawURL 是否可以交给系统浏览器：仅 http/https。
func ExternalURLAllowed(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}
