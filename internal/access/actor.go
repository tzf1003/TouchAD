// Package access 是统一的授权入口 Guard（ARCHITECTURE.md §3.1）。
package access

import (
	"errors"
	"regexp"
	"strings"
)

// Actor 是调用者身份，全程写入审计：local:<operator> | system | mcp:<client>。
type Actor string

// System 是后台作业。
const System Actor = "system"

var actorName = regexp.MustCompile(`^[^\s:]{1,64}$`)

// Local 构造本地操作者（应用窗口）。
func Local(operator string) Actor {
	operator = strings.TrimSpace(operator)
	if !actorName.MatchString(operator) {
		operator = "operator"
	}
	return Actor("local:" + operator)
}

// MCP 构造 MCP 客户端调用者（P6 使用；P1 只预留类型，所有写类/高风险动作对其一律拒绝）。
func MCP(client string) Actor {
	if !actorName.MatchString(client) {
		client = "unknown"
	}
	return Actor("mcp:" + client)
}

// Kind 返回类别："local" | "mcp" | "system" | ""（非法）。
func (a Actor) Kind() string {
	switch {
	case a == System:
		return "system"
	case strings.HasPrefix(string(a), "local:") && actorName.MatchString(string(a)[len("local:"):]):
		return "local"
	case strings.HasPrefix(string(a), "mcp:") && actorName.MatchString(string(a)[len("mcp:"):]):
		return "mcp"
	}
	return ""
}

// Valid 报告 Actor 是否合法。
func (a Actor) Valid() bool { return a.Kind() != "" }

// String 实现 fmt.Stringer。
func (a Actor) String() string { return string(a) }

// ErrDenied 是 Guard 拒绝时错误链上的哨兵。
var ErrDenied = errors.New("access: 操作被拒绝")
