// Package security 暴露访问控制的状态与专用开关（只读/限时写模式、审批人约束）。
// 放松任何一项都是高风险动作，必须经 Guard + 原生确认 + 审计，因此不放进通用设置服务。
package security

import (
	"context"
	"time"

	"github.com/tzf1003/touchad/internal/access"
)

// Service 是访问控制服务。
type Service struct{ guard *access.Guard }

// New 构造。
func New(g *access.Guard) *Service { return &Service{guard: g} }

// State 是访问控制的当前状态。
type State struct {
	ReadOnly         bool       // 当前是否只读（默认 true；写模式到期后也为 true）
	WriteUntil       *time.Time // 写模式截止时间（仅在可写时有值）
	DistinctApprover bool       // 审批人须不同于发起人
	StartReadOnly    bool       // 以只读启动（默认 true）
	DefaultMinutes   int        // 写模式默认时长（分钟）
	MaxMinutes       int
}

// State 读取当前状态。
func (s *Service) State(ctx context.Context) (State, error) {
	st := State{DefaultMinutes: int(access.DefaultWriteWindow.Minutes()), MaxMinutes: int(access.MaxWriteWindow.Minutes())}
	until, ok, err := s.guard.WriteUntil(ctx)
	if err != nil {
		return st, err
	}
	st.ReadOnly = !ok
	if ok {
		st.WriteUntil = &until
	}
	if st.DistinctApprover, err = s.guard.DistinctApprover(ctx); err != nil {
		return st, err
	}
	if st.StartReadOnly, err = s.guard.StartReadOnly(ctx); err != nil {
		return st, err
	}
	return st, nil
}

// ReadOnly 返回当前是否只读。
func (s *Service) ReadOnly(ctx context.Context) (bool, error) { return s.guard.GlobalReadOnly(ctx) }

// SetReadOnly 开启只读（低风险，立即生效）；关闭只读 = 开启默认时长的写模式（高风险，原生确认）。
func (s *Service) SetReadOnly(ctx context.Context, actor access.Actor, enabled bool) error {
	return s.guard.SetReadOnly(ctx, actor, enabled)
}

// EnableWriteMode 开启限时写模式；minutes≤0 取默认 45 分钟，超出范围会被截断。
func (s *Service) EnableWriteMode(ctx context.Context, actor access.Actor, minutes int) error {
	return s.guard.EnableWriteMode(ctx, actor, time.Duration(minutes)*time.Minute)
}

// ExpireWriteMode 由应用定时器调用：写模式到期后补写审计。返回是否发生了回落。
func (s *Service) ExpireWriteMode(ctx context.Context) (bool, error) {
	return s.guard.ExpireWriteMode(ctx)
}

// SetDistinctApprover 设置审批人约束（收紧低风险，放松高风险）。
func (s *Service) SetDistinctApprover(ctx context.Context, actor access.Actor, on bool) error {
	return s.guard.SetDistinctApprover(ctx, actor, on)
}

// SetStartReadOnly 设置「以只读启动」（开启=收紧低风险；关闭=放松高风险，原生确认）。
func (s *Service) SetStartReadOnly(ctx context.Context, actor access.Actor, on bool) error {
	return s.guard.SetStartReadOnly(ctx, actor, on)
}

// ApplyStartupPolicy 启动时调用：开启「以只读启动」则丢弃未到期的写模式。
func (s *Service) ApplyStartupPolicy(ctx context.Context) (bool, error) {
	return s.guard.ApplyStartupPolicy(ctx)
}
