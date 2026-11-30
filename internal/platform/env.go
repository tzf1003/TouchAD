package platform

import (
	"os/user"
	"runtime"

	"github.com/egoist/mygo"
)

// Env 用 mygo 实现 service/system.Env。
type Env struct{}

// Version 返回应用版本。
func (Env) Version() string {
	if v := mygo.App.Version(); v != "" {
		return v
	}
	return "dev"
}

// OS 与 Arch 返回运行平台。
func (Env) OS() string   { return runtime.GOOS }
func (Env) Arch() string { return runtime.GOARCH }

// Dev 报告是否为开发构建。
func (Env) Dev() bool { return mygo.IsDev() }

// DataDir 返回用户数据目录（不存在时创建）。开发版目录与正式版独立（由应用名区分）。
func (Env) DataDir() (string, error) { return mygo.App.Path(mygo.PathUserData) }

// Operator 返回当前操作系统用户名，作为 P1 的单一默认操作者（ARCHITECTURE.md §3.2）。
func (Env) Operator() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "operator"
}
