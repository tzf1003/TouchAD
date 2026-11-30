// Package security 暴露访问控制的状态与专用开关（全局只读）。
// 关闭只读是高风险动作，必须经 Guard + 原生确认 + 审计，因此不放进通用设置服务。
package security

import (
	"context"

	"github.com/tzf1003/touchad/internal/access"
)

// Service 是访问控制服务。
type Service struct{ guard *access.Guard }

// New 构造。
func New(g *access.Guard) *Service { return &Service{guard: g} }

// ReadOnly 返回全局只读是否开启。
func (s *Service) ReadOnly(ctx context.Context) (bool, error) { return s.guard.GlobalReadOnly(ctx) }

// SetReadOnly 设置全局只读（开启低风险；关闭为高风险，须操作员在原生对话框确认）。
func (s *Service) SetReadOnly(ctx context.Context, actor access.Actor, enabled bool) error {
	return s.guard.SetReadOnly(ctx, actor, enabled)
}
