package ipc

import (
	"context"
	"encoding/json"
	"sync/atomic"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/settings"
)

// SettingsService 读写界面偏好（键白名单：主题、语言、表格密度、会话超时、操作员显示名）。
// 值是 JSON 文本。只读/写模式、审批人约束、TLS 校验等安全相关设置不在这里：它们走 AccessService / DomainService 并经原生确认。
type SettingsService struct {
	m     *Mapper
	actor func() access.Actor
	svc   atomic.Pointer[settings.Service]
}

// NewSettingsService 创建尚未装配的外壳。
func NewSettingsService(m *Mapper) *SettingsService { return &SettingsService{m: m} }

// AttachSettings 装配实现。
func AttachSettings(s *SettingsService, svc *settings.Service, actor func() access.Actor) {
	s.actor = actor
	s.svc.Store(svc)
}

func (s *SettingsService) ready() (*settings.Service, access.Actor, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	return svc, s.actor(), nil
}

// Get 返回一项设置的 JSON 文本（未设置时返回默认值）。
func (s *SettingsService) Get(ctx context.Context, key string) (string, error) {
	svc, a, err := s.ready()
	if err != nil {
		return "", err
	}
	v, err := svc.Get(ctx, a, key)
	if err != nil {
		return "", s.m.Err(err)
	}
	return string(v), nil
}

// List 返回全部允许的设置（键 → JSON 文本）。
func (s *SettingsService) List(ctx context.Context) (map[string]string, error) {
	svc, a, err := s.ready()
	if err != nil {
		return nil, err
	}
	m, err := svc.List(ctx, a)
	if err != nil {
		return nil, s.m.Err(err)
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = string(v)
	}
	return out, nil
}

// Set 写入一项设置（value 为 JSON 文本）。键不在白名单或值非法时返回错误。
func (s *SettingsService) Set(ctx context.Context, key, value string) error {
	svc, a, err := s.ready()
	if err != nil {
		return err
	}
	return s.m.Err(svc.Set(ctx, a, key, json.RawMessage(value)))
}
