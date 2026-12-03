package ipc

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/asset"
	"github.com/tzf1003/touchad/internal/service/security"
)

// AccessStateDTO 是访问控制状态。
type AccessStateDTO struct {
	ReadOnly         bool   `json:"readOnly"`             // 默认 true；写模式到期后回到 true
	WriteUntil       string `json:"writeUntil,omitempty"` // RFC3339，仅可写时有值
	DistinctApprover bool   `json:"distinctApprover"`
	StartReadOnly    bool   `json:"startReadOnly"` // 以只读启动（默认 true）
	DefaultMinutes   int    `json:"defaultMinutes"`
	MaxMinutes       int    `json:"maxMinutes"`
}

// AccessChangedEvent 在只读/写模式变化（含到期自动回只读）时广播。
var AccessChangedEvent = mygo.NewEvent[AccessStateDTO]("access:changed")

// AccessService 是访问控制开关的专用入口：安全设置不走通用 SettingsService。
// 放松（开启写模式、取消审批人约束）会弹系统原生确认框，页面无法绕过。
// 授权清单（范围规则、域闸门）也归这里：它们是安全边界，放宽动作的两级确认由 asset.Service 经 Guard 完成。
type AccessService struct {
	m      *Mapper
	actor  func() access.Actor
	svc    atomic.Pointer[security.Service]
	scopes atomic.Pointer[asset.Service]
}

// NewAccessService 创建尚未装配的外壳。
func NewAccessService(m *Mapper) *AccessService { return &AccessService{m: m} }

// AttachAccess 装配实现。
func AttachAccess(s *AccessService, svc *security.Service, actor func() access.Actor) {
	s.actor = actor
	s.svc.Store(svc)
}

// BroadcastAccess 读取最新状态并推给页面。
func BroadcastAccess(ctx context.Context, svc *security.Service) {
	if st, err := svc.State(ctx); err == nil {
		_ = AccessChangedEvent.Broadcast(toAccessState(st))
	}
}

func (s *AccessService) ready() (*security.Service, access.Actor, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	return svc, s.actor(), nil
}

// State 返回当前状态。
func (s *AccessService) State(ctx context.Context) (AccessStateDTO, error) {
	svc, _, err := s.ready()
	if err != nil {
		return AccessStateDTO{}, err
	}
	st, err := svc.State(ctx)
	if err != nil {
		return AccessStateDTO{}, s.m.Err(err)
	}
	return toAccessState(st), nil
}

// EnableWriteMode 开启限时写模式（高风险：系统原生确认框）。minutes ≤ 0 取默认 45 分钟。
func (s *AccessService) EnableWriteMode(ctx context.Context, minutes int) (AccessStateDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AccessStateDTO{}, err
	}
	if err := svc.EnableWriteMode(ctx, a, minutes); err != nil {
		return AccessStateDTO{}, s.m.Err(err)
	}
	BroadcastAccess(ctx, svc)
	return s.State(ctx)
}

// SetReadOnly 回到只读（收紧，低风险，立即生效）。要开启写模式请调用 EnableWriteMode。
func (s *AccessService) SetReadOnly(ctx context.Context) (AccessStateDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AccessStateDTO{}, err
	}
	if err := svc.SetReadOnly(ctx, a, true); err != nil {
		return AccessStateDTO{}, s.m.Err(err)
	}
	BroadcastAccess(ctx, svc)
	return s.State(ctx)
}

// SetDistinctApprover 设置「审批人须不同于发起人」（收紧低风险；取消要原生确认）。
func (s *AccessService) SetDistinctApprover(ctx context.Context, on bool) (AccessStateDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AccessStateDTO{}, err
	}
	if err := svc.SetDistinctApprover(ctx, a, on); err != nil {
		return AccessStateDTO{}, s.m.Err(err)
	}
	BroadcastAccess(ctx, svc)
	return s.State(ctx)
}

// SetStartReadOnly 设置「以只读启动」（开启=收紧低风险；关闭=放松高风险，系统原生确认框）。
func (s *AccessService) SetStartReadOnly(ctx context.Context, on bool) (AccessStateDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AccessStateDTO{}, err
	}
	if err := svc.SetStartReadOnly(ctx, a, on); err != nil {
		return AccessStateDTO{}, s.m.Err(err)
	}
	BroadcastAccess(ctx, svc)
	return s.State(ctx)
}

func toAccessState(st security.State) AccessStateDTO {
	d := AccessStateDTO{ReadOnly: st.ReadOnly, DistinctApprover: st.DistinctApprover, StartReadOnly: st.StartReadOnly, DefaultMinutes: st.DefaultMinutes, MaxMinutes: st.MaxMinutes}
	if st.WriteUntil != nil {
		d.WriteUntil = st.WriteUntil.UTC().Format(time.RFC3339)
	}
	return d
}
