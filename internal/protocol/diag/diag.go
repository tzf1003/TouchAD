// Package diag 定义协议层共用的阶段、阶段结果与结构化错误。
//
// 协议层不依赖业务、权限、存储与 IPC；错误经方法集（ErrorCode 等）被 ipc 层按接口识别并编码为 AppError。
package diag

import (
	"errors"
	"time"
)

// Stage 是一次连接测试里的阶段（ARCHITECTURE.md §6.1）。
type Stage string

const (
	StageDNS      Stage = "dns"
	StageTCP      Stage = "tcp"
	StageTLS      Stage = "tls"
	StageKerberos Stage = "kerberos"
	StageAuth     Stage = "auth"  // 远程管理协议（WinRM/SSH）的认证阶段
	StageShell    Stage = "shell" // 远程管理协议创建 shell/会话并执行的阶段
	StageBind     Stage = "bind"
	StageRootDSE  Stage = "rootdse"
)

// Status 是阶段状态。
type Status string

const (
	StatusOK      Status = "ok"
	StatusFailed  Status = "failed"
	StatusSkipped Status = "skipped"
)

// Diagnosis 是失败的可读诊断。Message 与 Hint 面向用户，不含凭据。
type Diagnosis struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Hint      string `json:"hint,omitempty"`
	Stage     Stage  `json:"stage"`
	Retryable bool   `json:"retryable"`
}

// StageResult 是一个阶段的结果，经回调实时上报。
type StageResult struct {
	Stage   Stage         `json:"stage"`
	Status  Status        `json:"status"`
	Elapsed time.Duration `json:"elapsed"`
	Detail  string        `json:"detail,omitempty"`
	Error   *Diagnosis    `json:"error,omitempty"`
}

// Reporter 接收阶段结果；可以为 nil。
type Reporter func(StageResult)

// Report 在 r 非空时上报。
func (r Reporter) Report(s StageResult) {
	if r != nil {
		r(s)
	}
}

// CodeAddrUnauthorized 表示没有已授权的地址可以拨号：Guard 没有放行该地址，或解析结果为空。
const CodeAddrUnauthorized = "net.addr.unauthorized"

// Error 是带阶段与错误码的结构化错误，同时携带底层原因（不对用户展示，经脱敏后写本地日志）。
type Error struct {
	Diagnosis
	Err error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return e.Code + ": " + e.Message + ": " + e.Err.Error()
	}
	return e.Code + ": " + e.Message
}

// Unwrap 暴露底层原因，便于 errors.Is/As。
func (e *Error) Unwrap() error { return e.Err }

// ErrorCode 等方法让 *Error 满足 ipc.Coded。
func (e *Error) ErrorCode() string   { return e.Code }
func (e *Error) UserMessage() string { return e.Message }
func (e *Error) ErrorStage() string  { return string(e.Stage) }
func (e *Error) ErrorHint() string   { return e.Hint }
func (e *Error) IsRetryable() bool   { return e.Retryable }

// New 构造结构化错误。
func New(stage Stage, code, message, hint string, retryable bool, cause error) *Error {
	return &Error{Diagnosis: Diagnosis{Code: code, Message: message, Hint: hint, Stage: stage, Retryable: retryable}, Err: cause}
}

// As 取出错误链里的 *Error。
func As(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// Fail 构造「失败」阶段结果。
func Fail(stage Stage, elapsed time.Duration, err *Error) StageResult {
	d := err.Diagnosis
	return StageResult{Stage: stage, Status: StatusFailed, Elapsed: elapsed, Error: &d}
}

// OK 构造「成功」阶段结果。
func OK(stage Stage, elapsed time.Duration, detail string) StageResult {
	return StageResult{Stage: stage, Status: StatusOK, Elapsed: elapsed, Detail: detail}
}

// Skipped 构造「跳过」阶段结果。
func Skipped(stage Stage, detail string) StageResult {
	return StageResult{Stage: stage, Status: StatusSkipped, Detail: detail}
}
