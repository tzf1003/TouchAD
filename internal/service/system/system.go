// Package system 提供应用自身的信息与健康状态（SystemService 的业务实现）。
package system

import "context"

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
	checks []Check
}

// New 创建服务。
func New(env Env) *Service { return &Service{env: env} }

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
