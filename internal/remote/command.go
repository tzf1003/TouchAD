package remote

import (
	"strings"

	"github.com/tzf1003/touchad/internal/redact"
)

// Preview 压成单行、先脱敏，并截断到 max 个字符，用于确认框、审计预览与任务标题。
func Preview(s string, max int) string {
	s = strings.Join(strings.Fields(redact.String(s)), " ")
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

// Program 返回命令行的程序名（第一个空白分隔的词），截断到 64 个字符。
// 审计只记程序名、哈希与长度：操作员键入的参数里常有口令与令牌（如 net user x Pa55），无法可靠识别，不能原样记录。
func Program(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}
	return Preview(f[0], 64)
}
