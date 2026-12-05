// Package errs 是服务层的结构化错误。它实现 ipc.Coded，使 ipc 能统一编码为 AppError，
// 而 ipc 与 service 之间不产生反向依赖（ARCHITECTURE.md §7.2）。
package errs

import (
	"errors"
	"fmt"
)

// Error 带稳定错误码、用户可读消息与可选阶段/提示。
type Error struct {
	Code      string // 稳定的点分码，如 credential.in_use
	Message   string // 展示给用户的单行说明
	Stage     string
	Hint      string
	Retryable bool
	Err       error // 原始错误：只写脱敏日志，不展示
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Err)
	}
	return e.Code + ": " + e.Message
}
func (e *Error) Unwrap() error { return e.Err }

// ErrorCode 等方法实现 ipc.Coded。
func (e *Error) ErrorCode() string   { return e.Code }
func (e *Error) UserMessage() string { return e.Message }
func (e *Error) ErrorStage() string  { return e.Stage }
func (e *Error) ErrorHint() string   { return e.Hint }
func (e *Error) IsRetryable() bool   { return e.Retryable }

// New 构造错误。
func New(code, message string) *Error { return &Error{Code: code, Message: message} }

// Wrap 构造带原始错误的错误。
func Wrap(code, message string, err error) *Error {
	return &Error{Code: code, Message: message, Err: err}
}

// WithHint 返回附带提示的副本。
func (e *Error) WithHint(h string) *Error { c := *e; c.Hint = h; return &c }

// WithStage 返回附带阶段的副本。
func (e *Error) WithStage(s string) *Error { c := *e; c.Stage = s; return &c }

// Code 提取错误码（不是 *Error 时返回空串）。
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// CodeOr 取 err 的稳定错误码：任何实现了 ErrorCode() 的错误都行，包括 access.DeniedError；都没有时返回 fallback。
// 与 Code 不同，Code 只认 *Error，供既有调用方保持原行为（它们依赖"不是 *Error 就是空串"）。
func CodeOr(err error, fallback string) string {
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) && coded.ErrorCode() != "" {
		return coded.ErrorCode()
	}
	return fallback
}

// 常用错误码。
const (
	CodeInvalidArgument     = "invalid_argument"
	CodeNotFound            = "not_found"
	CodeConflict            = "conflict"
	CodeKeystoreUnavailable = "credential.keystore_unavailable"
	CodeCredentialInUse     = "credential.in_use"
	CodeSettingNotAllowed   = "settings.key_not_allowed"
	CodeSettingInvalidValue = "settings.invalid_value"
)
