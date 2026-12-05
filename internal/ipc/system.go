package ipc

import (
	"context"
	"sync/atomic"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/system"
)

// SystemInfoDTO 是 SystemService.Info 的返回。
type SystemInfoDTO struct {
	Version  string `json:"version"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Dev      bool   `json:"dev"`
	DataDir  string `json:"dataDir"`
	Operator string `json:"operator"`
}

// HealthComponentDTO 是单个组件的健康状态。
type HealthComponentDTO struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | degraded | unavailable
	Detail string `json:"detail,omitempty"`
}

// HealthDTO 是 SystemService.Health 的返回。
type HealthDTO struct {
	Status     string               `json:"status"` // ok | degraded
	Components []HealthComponentDTO `json:"components"`
}

// ErrNotReady 表示后端尚未完成 WhenReady 之后的初始化。
var ErrNotReady = &AppError{Code: "app.not_ready", Message: "应用仍在初始化，请稍后重试", Retryable: true}

// SystemService 是绑定给前端的薄适配层。导出方法即页面可调用的全部接口。实现在 AttachSystem 之后才可用（启动无副作用，见 AGENTS.md）。
type SystemService struct {
	m     *Mapper
	actor func() access.Actor
	svc   atomic.Pointer[system.Service]
}

// NewSystemService 创建尚未装配的服务外壳。
func NewSystemService(m *Mapper) *SystemService { return &SystemService{m: m} }

// AttachSystem 在 App.WhenReady 之后装配业务实现。
//
// 刻意做成包级函数而不是方法：MyGo 会把绑定类型的全部导出方法暴露给页面，
// 装配入口不能被页面调用。先写 actor 再发布实现，确保实现存在时 actor 已就位。
func AttachSystem(s *SystemService, svc *system.Service, actor func() access.Actor) {
	s.actor = actor
	s.svc.Store(svc)
}

func (s *SystemService) ready() (*system.Service, access.Actor, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	var a access.Actor
	if s.actor != nil {
		a = s.actor()
	}
	return svc, a, nil
}

// Info 返回版本、平台、数据目录与当前操作者。
func (s *SystemService) Info(ctx context.Context) (SystemInfoDTO, error) {
	svc, _, err := s.ready()
	if err != nil {
		return SystemInfoDTO{}, err
	}
	info, err := svc.Info(ctx)
	if err != nil {
		return SystemInfoDTO{}, s.m.Err(err)
	}
	return SystemInfoDTO{Version: info.Version, OS: info.OS, Arch: info.Arch, Dev: info.Dev, DataDir: info.DataDir, Operator: info.Operator}, nil
}

// Health 汇总各组件状态（数据库、钥匙串等在对应模块接入后加入）。
func (s *SystemService) Health(ctx context.Context) (HealthDTO, error) {
	svc, _, err := s.ready()
	if err != nil {
		return HealthDTO{}, err
	}
	rep := svc.Health(ctx)
	out := HealthDTO{Status: rep.Status, Components: make([]HealthComponentDTO, 0, len(rep.Components))}
	for _, c := range rep.Components {
		out.Components = append(out.Components, HealthComponentDTO{Name: c.Name, Status: c.Status, Detail: c.Detail})
	}
	return out, nil
}

// OpenExternal 经 Go 侧原生确认框展示完整地址后，在系统浏览器打开 http(s) 链接。主窗口禁止一切站外导航，外链只能经此显式动作。
func (s *SystemService) OpenExternal(ctx context.Context, url string) error {
	svc, a, err := s.ready()
	if err != nil {
		return err
	}
	if err := svc.OpenExternal(ctx, a, url); err != nil {
		return s.m.Err(err)
	}
	return nil
}
