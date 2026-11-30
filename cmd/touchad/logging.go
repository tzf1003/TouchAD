package main

import (
	"io"
	"log/slog"

	"github.com/tzf1003/touchad/internal/redact"
)

// setupLogging 把默认 slog 换成「脱敏 Handler + 显式的底层 Handler」。
//
// 底层 Handler 必须显式构造：不能用 slog.Default().Handler() 再 slog.SetDefault——
// SetDefault 会把 log 包的输出转给新的默认 Handler，而旧默认 Handler 又写回 log，二者互相回写，首条日志即死锁。
func setupLogging(w io.Writer) *slog.Logger {
	logger := slog.New(redact.NewHandler(slog.NewTextHandler(w, nil)))
	slog.SetDefault(logger)
	return logger
}
