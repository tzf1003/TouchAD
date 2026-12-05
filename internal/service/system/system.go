// Package system 提供应用自身的信息、健康状态与受确认的外部链接打开（SystemService 的业务实现）。
package system

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"unicode"
	"unicode/utf8"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/errs"
)

const (
	// CodeExternalURLInvalid 表示请求打开的外链不是合法的 http(s) 地址（或超长、含控制/双向格式字符）。
	CodeExternalURLInvalid = "system.external_url.invalid"
	// CodeExternalURLUnavailable 表示当前环境未装配 Guard 或系统浏览器打开器（如无窗口环境）。
	CodeExternalURLUnavailable = "system.external_url.unavailable"

	// MaxExternalURLLength 与前端 terminalSession 的链接长度上限一致：超过则拒绝，防止超长地址遮蔽真实域名或撑破原生对话框。
	MaxExternalURLLength = 2048
)

// Opener 在系统浏览器中打开已校验并经原生确认的外部链接（生产由 cmd/touchad 注入 mygo.Shell.OpenExternal，测试用 fake）。
type Opener func(rawURL string) error

// Env 是服务依赖的运行环境，由 internal/platform 实现，测试中用 fake。
type Env interface {
	Version() string
	OS() string
	Arch() string
	Dev() bool
	DataDir() (string, error)
	Operator() string
}

// Info 描述应用与运行环境。
type Info struct {
	Version  string
	OS       string
	Arch     string
	Dev      bool
	DataDir  string
	Operator string
}

// Service 是 SystemService 的业务实现。
type Service struct {
	env    Env
	guard  *access.Guard
	open   Opener
	checks []Check
}

// New 创建服务。guard 或 open 为 nil 时，OpenExternal 按 fail-closed 拒绝。
func New(env Env, guard *access.Guard, open Opener) *Service {
	return &Service{env: env, guard: guard, open: open}
}

// ValidateExternalURL 校验外链：仅允许 http/https、非空主机名、UTF-8 合法、长度不超过上限且不含控制字符或不可见格式字符（含双向文本控制符）。
// 拒绝控制与不可见格式字符可保证 Go 侧原生确认框经 sanitize 展示的地址与最终交给系统浏览器打开的地址逐字一致。
func ValidateExternalURL(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > MaxExternalURLLength || !utf8.ValidString(raw) {
		return nil, errs.New(CodeExternalURLInvalid, "只允许打开 http/https 链接，且长度不能超过 2048 字节")
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return nil, errs.New(CodeExternalURLInvalid, "链接包含控制字符或不可见格式字符，已拒绝")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
		return nil, errs.New(CodeExternalURLInvalid, "只允许打开 http/https 链接")
	}
	return u, nil
}

// OpenExternal 校验 http(s) 链接，经 Guard（高风险、Go 侧原生确认框展示完整地址）确认并写两段式审计后，在系统浏览器中打开。
func (s *Service) OpenExternal(ctx context.Context, actor access.Actor, rawURL string) error {
	u, err := ValidateExternalURL(rawURL)
	if err != nil {
		return err
	}
	if s.guard == nil || s.open == nil {
		return errs.New(CodeExternalURLUnavailable, "当前环境无法打开系统浏览器")
	}
	sum := sha256.Sum256([]byte(rawURL))
	digest := hex.EncodeToString(sum[:])
	// 审计只记协议、主机、摘要与长度（URL 的查询参数或内嵌凭据可能含敏感信息，不落审计明文）；
	// 完整地址仅在原生确认框中展示给操作员本人核对。
	detail := map[string]any{
		"scheme":     u.Scheme,
		"host":       u.Host,
		"url_sha256": digest,
		"url_len":    len(rawURL),
	}
	gr, err := s.guard.Check(ctx, access.Request{
		Actor:      actor,
		Action:     access.ActSystemOpenExternal,
		TargetType: "external_url",
		TargetID:   u.Host,
		Risk:       access.RiskHigh,
		Summary:    "在系统浏览器中打开外部链接",
		SummaryEN:  "Open external link in the system browser",
		Risks: []string{
			"链接可能来自目标设备输出且未经验证，请核对完整地址后再决定是否打开。",
			"完整地址：" + rawURL,
		},
		RisksEN: []string{
			"This link may come from untrusted target output; check the full address before opening it.",
			"Full URL: " + rawURL,
		},
		Targets: []string{u.Host},
		Digest:  digest,
		Detail:  detail,
	})
	if err != nil {
		return err
	}
	openErr := s.open(rawURL)
	if errors.Is(openErr, context.Canceled) {
		openErr = nil
	}
	if ferr := gr.Finish(ctx, openErr, nil); openErr == nil && ferr != nil {
		return ferr
	}
	return openErr
}

// Info 返回应用信息。
func (s *Service) Info(ctx context.Context) (Info, error) {
	dir, err := s.env.DataDir()
	if err != nil {
		return Info{}, err
	}
	return Info{
		Version:  s.env.Version(),
		OS:       s.env.OS(),
		Arch:     s.env.Arch(),
		Dev:      s.env.Dev(),
		DataDir:  dir,
		Operator: s.env.Operator(),
	}, nil
}

// Component 是健康检查的单个结果。
type Component struct {
	Name   string
	Status string // ok | degraded | unavailable
	Detail string
}

// HealthReport 汇总所有已注册检查。
type HealthReport struct {
	Status     string // ok | degraded
	Components []Component
}

// Check 是可注册的健康检查（数据库、钥匙串等在对应模块接入时注册）。
type Check func(ctx context.Context) Component

// AddCheck 注册健康检查；仅在装配阶段调用。
func (s *Service) AddCheck(c Check) { s.checks = append(s.checks, c) }

// Health 运行所有检查；任一组件非 ok 则整体 degraded。
func (s *Service) Health(ctx context.Context) HealthReport {
	rep := HealthReport{Status: "ok"}
	for _, c := range s.checks {
		r := c(ctx)
		if r.Status != "ok" {
			rep.Status = "degraded"
		}
		rep.Components = append(rep.Components, r)
	}
	return rep
}
