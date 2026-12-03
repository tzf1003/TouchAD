package asset

import (
	"context"
	"errors"

	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/deviceconn"
	"github.com/tzf1003/touchad/internal/service/errs"
	remotesvc "github.com/tzf1003/touchad/internal/service/remote"
	"github.com/tzf1003/touchad/internal/store"
)

// DeviceSource 把资产台账与远程连接配置拼成 remote.Devices（#26 PR-A3，plan §3.3）。
// 身份（资产 ID、项目、名称）读台账；连接参数读 device_conns。它只读：不写审计、不做范围判定，
// 范围由 Guard.Check 与 AuthorizeDial 决定。返回值不含主机地址、realm 或 KDC（ARCHITECTURE.md §10.2）。
type DeviceSource struct {
	st store.Store
}

// NewDeviceSource 返回绑定到 st 的设备来源。
func NewDeviceSource(st store.Store) DeviceSource {
	return DeviceSource{st: st}
}

// Device 读取资产的远程连接参数。资产不存在时返回 remotesvc.CodeDeviceNotFound；
// 资产存在但没有配置时透传 deviceconn.CodeNotConfigured，由调用方写拒绝审计。
func (d DeviceSource) Device(ctx context.Context, id string) (remotesvc.Device, error) {
	a, err := d.st.Assets().Get(ctx, store.DefaultProjectID, id)
	if errors.Is(err, store.ErrNotFound) {
		return remotesvc.Device{}, errs.New(remotesvc.CodeDeviceNotFound, "设备不存在")
	}
	if err != nil {
		return remotesvc.Device{}, err
	}
	c, err := deviceconn.Load(ctx, d.st, store.DefaultProjectID, a.ID)
	if err != nil {
		return remotesvc.Device{}, err
	}
	return remotesvc.Device{
		ID:                  a.ID,
		ProjectID:           c.ProjectID,
		Name:                deviceconn.AssetName(a),
		Protocol:            remote.Protocol(c.Protocol),
		Port:                c.Port,
		HTTPS:               c.WinRMHTTPS,
		Auth:                c.WinRMAuth,
		CAPEM:               c.CAPEM,
		SkipVerify:          c.SkipVerify,
		DefaultCredentialID: c.DefaultCredentialID,
	}, nil
}
