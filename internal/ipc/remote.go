package ipc

import (
	"sync/atomic"

	"github.com/egoist/mygo"

	"github.com/tzf1003/touchad/internal/service/remote"
)

// RemoteStatusEvent 在远程会话状态变化（连接中、已连接、降级重连、断开、认证失败……）时广播。
var RemoteStatusEvent = mygo.NewEvent[RemoteStatusDTO]("remote:status")

// RemoteStatusDTO 是一条远程会话的状态。
type RemoteStatusDTO struct {
	DeviceID     string `json:"deviceId"`
	CredentialID string `json:"credentialId"`
	Protocol     string `json:"protocol"`
	State        string `json:"state"` // idle|connecting|connected|degraded|disconnected|auth_failed|unreachable|tls_error
	Reason       string `json:"reason,omitempty"`
	Code         string `json:"code,omitempty"`
	Generation   uint64 `json:"generation"`
	At           string `json:"at"`
}

// RemoteService 暴露远程会话的只读状态与「断开」。
//
// 刻意不提供 Connect / Exec：连接与命令执行目前只有 Go 侧内置功能可以发起（设备授权清单 #26 与终端 #28 落地后再按需开放），
// 页面没有任何能直接下发远程命令的入口；断开是收紧动作，不需要确认。
type RemoteService struct {
	m   *Mapper
	svc atomic.Pointer[remote.Service]
}

// NewRemoteService 创建尚未装配的外壳。
func NewRemoteService(m *Mapper) *RemoteService { return &RemoteService{m: m} }

// AttachRemote 装配实现。
func AttachRemote(s *RemoteService, svc *remote.Service) { s.svc.Store(svc) }

// BroadcastRemote 把远程会话状态变化推给页面。
func BroadcastRemote(st remote.Status) {
	_ = RemoteStatusEvent.Broadcast(toRemoteStatusDTO(st))
}

func toRemoteStatusDTO(st remote.Status) RemoteStatusDTO {
	return RemoteStatusDTO{DeviceID: st.DeviceID, CredentialID: st.CredentialID, Protocol: string(st.Protocol), State: string(st.State),
		Reason: st.Reason, Code: st.Code, Generation: st.Generation, At: st.At.UTC().Format("2006-01-02T15:04:05.000Z")}
}

// Sessions 返回当前已知的远程会话（不含空闲/已回收的）。
func (s *RemoteService) Sessions() ([]RemoteStatusDTO, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, ErrNotReady
	}
	infos := svc.Sessions()
	out := make([]RemoteStatusDTO, 0, len(infos))
	for _, i := range infos {
		out = append(out, RemoteStatusDTO{DeviceID: i.DeviceID, CredentialID: i.CredentialID, Protocol: string(i.Protocol), State: string(i.State),
			Code: i.Code, Generation: i.Generation, At: i.At.UTC().Format("2006-01-02T15:04:05.000Z")})
	}
	return out, nil
}

// Disconnect 断开设备上的远程会话；credentialId 为空则断开该设备的全部会话。返回断开的会话数。
func (s *RemoteService) Disconnect(deviceID, credentialID string) (int, error) {
	svc := s.svc.Load()
	if svc == nil {
		return 0, ErrNotReady
	}
	return svc.Disconnect(deviceID, credentialID), nil
}
