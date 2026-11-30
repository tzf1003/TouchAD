package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
)

type codedErr struct{}

func (codedErr) Error() string       { return "raw secret=hunter2" }
func (codedErr) ErrorCode() string   { return "ldap.bind.invalid_credentials" }
func (codedErr) UserMessage() string { return "用户名或密码不正确" }
func (codedErr) ErrorStage() string  { return "bind" }
func (codedErr) ErrorHint() string   { return "检查账号格式" }
func (codedErr) IsRetryable() bool   { return false }

func TestAppErrorSingleLineJSON(t *testing.T) {
	m := NewMapper(nil, func(s string) string { return s })
	err := m.Err(fmt.Errorf("wrap: %w", codedErr{}))
	msg := err.Error()
	if strings.ContainsAny(msg, "\n\r") {
		t.Fatalf("错误文本必须是单行: %q", msg)
	}
	var got AppError
	if e := json.Unmarshal([]byte(msg), &got); e != nil {
		t.Fatal(e)
	}
	want := AppError{Code: "ldap.bind.invalid_credentials", Message: "用户名或密码不正确", Stage: "bind", Hint: "检查账号格式"}
	if got != want {
		t.Fatalf("got %+v want %+v", got, want)
	}
	if strings.Contains(msg, "hunter2") {
		t.Fatal("原始错误文本泄露到页面")
	}
}

func TestInternalErrorsAreCollapsedAndLoggedRedacted(t *testing.T) {
	var buf bytes.Buffer
	m := NewMapper(slog.New(slog.NewTextHandler(&buf, nil)), func(s string) string {
		return strings.ReplaceAll(s, "hunter2", "***")
	})
	err := m.Err(errors.New("dial failed password=hunter2"))
	var app *AppError
	if !errors.As(err, &app) || app.Code != "internal" {
		t.Fatalf("应归为 internal: %v", err)
	}
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "dial") {
		t.Fatalf("内部细节泄露到页面: %s", err)
	}
	if strings.Contains(buf.String(), "hunter2") || !strings.Contains(buf.String(), "***") {
		t.Fatalf("日志应记录脱敏后的原因: %s", buf.String())
	}
}

func TestMissingRedactorNeverLogsRaw(t *testing.T) {
	var buf bytes.Buffer
	m := NewMapper(slog.New(slog.NewTextHandler(&buf, nil)), nil)
	_ = m.Err(errors.New("password=hunter2"))
	if strings.Contains(buf.String(), "hunter2") {
		t.Fatal("未配置脱敏时不得输出原文")
	}
}

func TestContextErrors(t *testing.T) {
	m := NewMapper(nil, nil)
	var a *AppError
	if !errors.As(m.Err(context.Canceled), &a) || a.Code != "cancelled" {
		t.Fatal("cancelled")
	}
	if !errors.As(m.Err(context.DeadlineExceeded), &a) || a.Code != "timeout" || !a.Retryable {
		t.Fatal("timeout")
	}
	if m.Err(nil) != nil {
		t.Fatal("nil")
	}
}

// access.AuditOutcomeError 必须被编码成自己的错误码，而不是 internal，且底层错误文本不外泄。
func TestAuditOutcomeErrorEncodedWithOwnCode(t *testing.T) {
	m := NewMapper(nil, func(s string) string { return s })
	var _ Coded = (*access.AuditOutcomeError)(nil)
	err := m.Err(fmt.Errorf("wrap: %w", &access.AuditOutcomeError{Cause: errors.New("disk /var/secret/audit.db full")}))
	var got AppError
	if e := json.Unmarshal([]byte(err.Error()), &got); e != nil {
		t.Fatal(e)
	}
	if got.Code != "access.audit_outcome_failed" || got.Stage != "access" || got.Retryable {
		t.Fatalf("got %+v", got)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("底层错误文本泄露: %s", err.Error())
	}
}
