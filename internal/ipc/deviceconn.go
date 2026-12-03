package ipc

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/deviceconn"
)

// DeviceConnDTO 是资产的远程连接配置（#26 PR-A3）。
//
// 刻意不含主机地址、realm 或 KDC：拨号地址只来自资产台账并经 Guard.AuthorizeDial 判定，realm 与 KDC 由凭据和 krb5 配置决定（ARCHITECTURE.md §10.2）。
// 没有任何口令或密钥字段；CAPEM 是公开证书，可以回显。
type DeviceConnDTO struct {
	AssetID             string `json:"assetId"`
	Configured          bool   `json:"configured"` // 只在读取时有意义；保存时忽略
	Protocol            string `json:"protocol"`   // ssh | winrm
	Port                int    `json:"port"`       // 0 取协议默认端口
	HTTPS               bool   `json:"https"`      // 仅 winrm
	WinRMAuth           string `json:"winrmAuth"`  // 仅 winrm：ntlm | kerberos | basic
	SkipVerify          bool   `json:"skipVerify"` // 仅 winrm HTTPS；需要高风险原生确认
	CAPEM               string `json:"caPem"`
	DefaultCredentialID string `json:"defaultCredentialId"`
	UpdatedAt           string `json:"updatedAt,omitempty"`
}

// DeviceConnService 管理资产的远程连接配置。写操作经 access.Guard 并写审计；只读模式下保存与删除被拒绝。
type DeviceConnService struct {
	m     *Mapper
	actor func() access.Actor
	svc   atomic.Pointer[deviceconn.Service]
}

// NewDeviceConnService 创建尚未装配的外壳。
func NewDeviceConnService(m *Mapper) *DeviceConnService { return &DeviceConnService{m: m} }

// AttachDeviceConn 装配实现。
func AttachDeviceConn(s *DeviceConnService, svc *deviceconn.Service, actor func() access.Actor) {
	s.actor = actor
	s.svc.Store(svc)
}

func (s *DeviceConnService) ready() (*deviceconn.Service, access.Actor, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	return svc, s.actor(), nil
}

// Get 读取资产的远程连接配置。未配置不是错误：返回 Configured 为 false 的空配置。
func (s *DeviceConnService) Get(ctx context.Context, assetID string) (DeviceConnDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DeviceConnDTO{}, err
	}
	c, ok, err := svc.Get(ctx, a, assetID)
	if err != nil {
		return DeviceConnDTO{}, s.m.Err(err)
	}
	if !ok {
		return DeviceConnDTO{AssetID: assetID}, nil
	}
	return toDeviceConnDTO(c), nil
}

// Save 整行保存资产的远程连接配置。跳过证书校验时由 Go 侧 access.Confirmer 弹出原生高风险确认；
// 页面不回传确认凭证，也没有任何确认参数（AGENTS.md「高风险确认不经过页面」）。
func (s *DeviceConnService) Save(ctx context.Context, in DeviceConnDTO) (DeviceConnDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DeviceConnDTO{}, err
	}
	c, err := svc.Save(ctx, a, in.AssetID, deviceconn.Input{
		Protocol:            in.Protocol,
		Port:                in.Port,
		WinRMHTTPS:          in.HTTPS,
		WinRMAuth:           in.WinRMAuth,
		SkipVerify:          in.SkipVerify,
		CAPEM:               in.CAPEM,
		DefaultCredentialID: in.DefaultCredentialID,
	})
	if err != nil {
		return DeviceConnDTO{}, s.m.Err(err)
	}
	return toDeviceConnDTO(c), nil
}

// Delete 删除资产的远程连接配置，并断开该资产上的远程会话。未配置时返回 remote.not_configured。
func (s *DeviceConnService) Delete(ctx context.Context, assetID string) error {
	svc, a, err := s.ready()
	if err != nil {
		return err
	}
	if err := svc.Delete(ctx, a, assetID); err != nil {
		return s.m.Err(err)
	}
	return nil
}

func toDeviceConnDTO(c deviceconn.Config) DeviceConnDTO {
	return DeviceConnDTO{
		AssetID:             c.AssetID,
		Configured:          true,
		Protocol:            c.Protocol,
		Port:                c.Port,
		HTTPS:               c.WinRMHTTPS,
		WinRMAuth:           c.WinRMAuth,
		SkipVerify:          c.SkipVerify,
		CAPEM:               c.CAPEM,
		DefaultCredentialID: c.DefaultCredentialID,
		UpdatedAt:           c.UpdatedAt.Format(time.RFC3339),
	}
}
