package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
)

// AppError 是页面唯一能读到的错误形态：MyGo 只传递错误文本，因此 Error() 返回单行 JSON
// （ARCHITECTURE.md §7.2）。字段均已脱敏。
type AppError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Stage     string `json:"stage,omitempty"`
	Hint      string `json:"hint,omitempty"`
	Retryable bool   `json:"retryable"`
}

// Error 实现 error，返回单行 JSON。
func (e *AppError) Error() string {
	b, err := json.Marshal(e)
	if err != nil {
		return `{"code":"internal","message":"内部错误","retryable":false}`
	}
	return string(b)
}

// Coded 由 service/protocol 层的结构化错误实现；ipc 据此编码，而不需要被它们依赖。
type Coded interface {
	error
	ErrorCode() string   // 稳定的点分错误码
	UserMessage() string // 面向用户、已脱敏的说明
	ErrorStage() string  // 失败阶段，可为空
	ErrorHint() string   // 建议动作，可为空
	IsRetryable() bool
}

const (
	codeInternal  = "internal"
	codeCancelled = "cancelled"
	codeTimeout   = "timeout"
)

// Mapper 把任意 error 收敛为 *AppError：已识别的结构化错误带码返回；
// 其余归为 internal，原始错误经 Redact 后只写本地日志，不发往页面。
type Mapper struct {
	Log    *slog.Logger
	Redact func(string) string // 为空时用占位实现，不能原样输出
}

// NewMapper 创建映射器。log 为空时用 slog.Default()。
func NewMapper(log *slog.Logger, redact func(string) string) *Mapper {
	if log == nil {
		log = slog.Default()
	}
	return &Mapper{Log: log, Redact: redact}
}

// Err 转换错误；nil 返回 nil。
func (m *Mapper) Err(err error) error {
	if err == nil {
		return nil
	}
	var app *AppError
	if errors.As(err, &app) {
		return app
	}
	var c Coded
	if errors.As(err, &c) {
		return &AppError{Code: c.ErrorCode(), Message: c.UserMessage(), Stage: c.ErrorStage(), Hint: c.ErrorHint(), Retryable: c.IsRetryable()}
	}
	switch {
	case errors.Is(err, context.Canceled):
		return &AppError{Code: codeCancelled, Message: "操作已取消"}
	case errors.Is(err, context.DeadlineExceeded):
		return &AppError{Code: codeTimeout, Message: "操作超时", Retryable: true}
	}
	m.Log.Error("ipc: 未识别的内部错误", "error", m.redact(err.Error()))
	return &AppError{Code: codeInternal, Message: "内部错误，详情见本地日志"}
}

func (m *Mapper) redact(s string) string {
	if m.Redact == nil {
		return "<未配置脱敏，已省略>"
	}
	return m.Redact(s)
}
