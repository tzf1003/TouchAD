package ipc

import (
	"context"
	"encoding/base64"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/egoist/mygo"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/remoteops"
)

// TerminalOpenDTO 是打开交互终端的入参（#29）。只有资产 ID 与凭据 ID：拨号地址只来自资产记录，经 Guard.AuthorizeDial 判定（plan §2.5）。
// SessionID 由页面生成，之后用它写入、调整大小与关闭。
type TerminalOpenDTO struct {
	SessionID    string `json:"sessionId"`
	AssetID      string `json:"assetId"`
	CredentialID string `json:"credentialId"`
	Cols         int    `json:"cols"`
	Rows         int    `json:"rows"`
}

// TerminalChunkDTO 是终端输出的一段原始字节（base64）。页面解码成 Uint8Array 直接写进 xterm，
// 多字节字符被切在两段之间也不会出错（字符串 JSON 装不下任意字节，所以不用字符串）。
type TerminalChunkDTO struct {
	Data string `json:"data"`
}

// TerminalDoneDTO 是终端结束时远端的退出码；页面主动关闭时为 0（退出码不是错误）。
type TerminalDoneDTO struct {
	ExitCode int `json:"exitCode"`
}

// ExecDTO 是命令执行的入参。CredentialID 为空时使用设备保存的默认凭据。
// PowerShell 只对 WinRM 有效；SSH 设备用 PowerShell 模式会被拒绝（remote.unsupported_protocol）。
type ExecDTO struct {
	AssetID      string `json:"assetId"`
	CredentialID string `json:"credentialId"`
	Line         string `json:"line"`
	PowerShell   bool   `json:"powerShell"`
}

// ExecChunkDTO 是命令输出的一段（base64）。Stream 为 stdout 或 stderr。
type ExecChunkDTO struct {
	Stream string `json:"stream"`
	Data   string `json:"data"`
}

// ExecResultDTO 是命令结束时的退出码。非零退出码不是错误。
type ExecResultDTO struct {
	ExitCode int `json:"exitCode"`
}

// DeviceSystemInfoDTO 是 WinRM 设备的系统信息（固定的只读查询）。LastBoot 为 UTC 的 RFC3339 文本，查不到时为空。
type DeviceSystemInfoDTO struct {
	ComputerName   string `json:"computerName"`
	OSCaption      string `json:"osCaption"`
	OSVersion      string `json:"osVersion"`
	OSBuild        string `json:"osBuild"`
	ServicePack    string `json:"servicePack"`
	UpdateRevision int    `json:"updateRevision"`
	LastBoot       string `json:"lastBoot"`
	Manufacturer   string `json:"manufacturer"`
	Model          string `json:"model"`
	MemoryBytes    uint64 `json:"memoryBytes"`
	CPUName        string `json:"cpuName"`
	CPUCores       int    `json:"cpuCores"`
}

// ProcessDTO 是进程列表的一行。User、StartedAt、CommandLine 为 null 表示权限不足或属性不可读，不是错误。
// CommandLine 已脱敏并截断，原文不出现在结果里；Protected 为 true 时界面禁止结束该进程。
type ProcessDTO struct {
	PID                  int     `json:"pid"`
	Name                 string  `json:"name"`
	User                 *string `json:"user"`
	CPUSeconds           float64 `json:"cpuSeconds"`
	WorkingSetBytes      int64   `json:"workingSetBytes"`
	StartedAt            *string `json:"startedAt"`
	CommandLine          *string `json:"commandLine"`
	CommandLineAvailable bool    `json:"commandLineAvailable"`
	Protected            bool    `json:"protected"`
}

// ProcessListDTO 是一次进程查询的结果；CollectedAt 为 UTC 的 RFC3339 时间。
type ProcessListDTO struct {
	CollectedAt string       `json:"collectedAt"`
	Items       []ProcessDTO `json:"items"`
}

// ServiceDTO 是服务列表的一行。StartType 为 automatic、manual、disabled，其它取值（Boot、System 等）原样只读展示；
// RunAs 为 null 表示查不到。Protected 为 true 时界面禁止停止与改启动类型。
type ServiceDTO struct {
	Name             string  `json:"name"`
	DisplayName      string  `json:"displayName"`
	State            string  `json:"state"`
	StartType        string  `json:"startType"`
	DelayedAutoStart bool    `json:"delayedAutoStart"`
	RunAs            *string `json:"runAs"`
	Protected        bool    `json:"protected"`
}

// ServiceListDTO 是一次服务查询的结果；CollectedAt 为 UTC 的 RFC3339 时间。
type ServiceListDTO struct {
	CollectedAt string       `json:"collectedAt"`
	Items       []ServiceDTO `json:"items"`
}

// KillProcessDTO 是结束进程的入参（#31 PR-2，高风险）。PID、进程名与启动时间共同构成进程身份；服务端在确认前后都核对三者，
// 身份不符返回 remote.process_changed，绝不误杀重用同一 PID 的其它进程。
type KillProcessDTO struct {
	AssetID      string `json:"assetId"`
	CredentialID string `json:"credentialId"`
	PID          int    `json:"pid"`
	Name         string `json:"name"`
	StartedAt    string `json:"startedAt"`
}

// ControlServiceDTO 是服务启动、停止与重启的入参（#31 PR-2）；Action 为 start、stop、restart。
type ControlServiceDTO struct {
	AssetID      string `json:"assetId"`
	CredentialID string `json:"credentialId"`
	Name         string `json:"name"`
	Action       string `json:"action"`
}

// SetServiceStartTypeDTO 是修改服务启动类型的入参（#31 PR-2）；StartType 为 automatic、manual、disabled。
type SetServiceStartTypeDTO struct {
	AssetID      string `json:"assetId"`
	CredentialID string `json:"credentialId"`
	Name         string `json:"name"`
	StartType    string `json:"startType"`
}

// ActionResultDTO 是写操作的结果。失败走 AppError，因此 Result 只会是 "ok"。
// AuditIncomplete 为 true 表示操作已经生效，只是结果没能写进审计日志：界面必须提示，且不得让用户重复提交。
type ActionResultDTO struct {
	Result          string `json:"result"`
	AuditIncomplete bool   `json:"auditIncomplete"`
}

// RemoteOpsService 暴露交互终端、命令执行、系统信息、进程/服务只读列表（#29、#31），以及结束进程、服务启停与改启动类型（#31 PR-2）。
//
// 入参只有资产 ID 与凭据 ID，没有地址、realm、KDC 或确认凭证：页面无法指定拨号目标，高风险确认由 Go 侧 access.Confirmer 完成（AGENTS.md）。
// 每个调用都进 remoteops 门面：授权范围与配置预检、协议分流、Guard 风险确认与审计都在 Go 侧。
type RemoteOpsService struct {
	m     *Mapper
	actor func() access.Actor
	svc   atomic.Pointer[remoteops.Service]
}

// NewRemoteOpsService 创建尚未装配的外壳。
func NewRemoteOpsService(m *Mapper) *RemoteOpsService { return &RemoteOpsService{m: m} }

// AttachRemoteOps 装配实现。先写 actor 再发布实现：只要实现存在，actor 一定已就位。
func AttachRemoteOps(s *RemoteOpsService, svc *remoteops.Service, actor func() access.Actor) {
	s.actor = actor
	s.svc.Store(svc)
}

func (s *RemoteOpsService) ready() (*remoteops.Service, access.Actor, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	return svc, s.actor(), nil
}

// OpenTerminal 打开交互终端并阻塞到它结束；输出经 out 实时推送（base64 原始字节）。
// 只提供给 SSH 设备（WinRM 设备返回 remote.unsupported_protocol）。打开前经 Guard 做高风险确认（原生确认框，页面不参与）。
// 页面关闭通道或导航离开会取消 ctx，终端随之结束；页面主动结束用 TerminalClose。
func (s *RemoteOpsService) OpenTerminal(ctx context.Context, in TerminalOpenDTO, out *mygo.Channel[TerminalChunkDTO]) (TerminalDoneDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return TerminalDoneDTO{}, err
	}
	var mu sync.Mutex
	w := chunkWriter{mu: &mu, send: func(_, data string) error {
		if out == nil {
			return nil
		}
		return out.Send(TerminalChunkDTO{Data: data})
	}}
	code, err := svc.OpenTerminal(ctx, a, remoteops.TerminalInput{SessionID: in.SessionID, AssetID: in.AssetID, CredentialID: in.CredentialID, Cols: in.Cols, Rows: in.Rows}, w)
	if err != nil {
		return TerminalDoneDTO{}, s.m.Err(err)
	}
	return TerminalDoneDTO{ExitCode: code}, nil
}

// TerminalWrite 把页面的输入写进终端。输入不进审计（与 sshconn 一致，审计只记打开与结束）。
func (s *RemoteOpsService) TerminalWrite(sessionID, data string) error {
	svc, _, err := s.ready()
	if err != nil {
		return err
	}
	if err := svc.WriteTerminal(sessionID, []byte(data)); err != nil {
		return s.m.Err(err)
	}
	return nil
}

// TerminalResize 调整终端的行列数（页面尺寸变化时调用）。
func (s *RemoteOpsService) TerminalResize(sessionID string, cols, rows int) error {
	svc, _, err := s.ready()
	if err != nil {
		return err
	}
	if err := svc.ResizeTerminal(sessionID, cols, rows); err != nil {
		return s.m.Err(err)
	}
	return nil
}

// TerminalClose 结束一个终端（页面关标签时调用）。未知或已结束的会话返回 remote.terminal_not_found。
func (s *RemoteOpsService) TerminalClose(sessionID string) error {
	svc, _, err := s.ready()
	if err != nil {
		return err
	}
	if err := svc.CloseTerminal(sessionID); err != nil {
		return s.m.Err(err)
	}
	return nil
}

// Exec 在设备上执行一条命令；stdout 与 stderr 实时经 out 推送（base64），返回远端退出码。
// 执行前经 Guard 做高风险确认（SSH 由 sshconn 的会话确认；WinRM 由 remote.Service 确认）。
func (s *RemoteOpsService) Exec(ctx context.Context, in ExecDTO, out *mygo.Channel[ExecChunkDTO]) (ExecResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ExecResultDTO{}, err
	}
	var mu sync.Mutex // stdout 与 stderr 可能并发写入，共用一把锁保证每次 Send 不交错
	send := func(stream, data string) error {
		if out == nil {
			return nil
		}
		return out.Send(ExecChunkDTO{Stream: stream, Data: data})
	}
	code, err := svc.Exec(ctx, a, remoteops.ExecInput{AssetID: in.AssetID, CredentialID: in.CredentialID, Line: in.Line, PowerShell: in.PowerShell},
		chunkWriter{mu: &mu, stream: "stdout", send: send}, chunkWriter{mu: &mu, stream: "stderr", send: send})
	if err != nil {
		return ExecResultDTO{}, s.m.Err(err)
	}
	return ExecResultDTO{ExitCode: code}, nil
}

// SystemInfo 返回 WinRM 设备的系统信息（只读查询，低风险，每次都写审计）。SSH 设备不提供这项查询，门面以不支持的错误拒绝（见 remoteops.SystemInfo）。
func (s *RemoteOpsService) SystemInfo(ctx context.Context, assetID, credentialID string) (DeviceSystemInfoDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DeviceSystemInfoDTO{}, err
	}
	info, err := svc.SystemInfo(ctx, a, assetID, credentialID)
	if err != nil {
		return DeviceSystemInfoDTO{}, s.m.Err(err)
	}
	return DeviceSystemInfoDTO{ComputerName: info.ComputerName, OSCaption: info.OSCaption, OSVersion: info.OSVersion, OSBuild: info.OSBuild,
		ServicePack: info.ServicePack, UpdateRevision: info.UpdateRevision, LastBoot: info.LastBoot, Manufacturer: info.Manufacturer,
		Model: info.Model, MemoryBytes: info.MemoryBytes, CPUName: info.CPUName, CPUCores: info.CPUCores}, nil
}

// Processes 返回 WinRM 设备的进程列表（只读查询，低风险，每次都写审计）。SSH 设备返回 remote.unsupported_protocol。
// 结果整体上限 8 MiB；超限返回 remote.output_too_large，不返回部分列表。
func (s *RemoteOpsService) Processes(ctx context.Context, assetID, credentialID string) (ProcessListDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ProcessListDTO{}, err
	}
	list, err := svc.Processes(ctx, a, assetID, credentialID)
	if err != nil {
		return ProcessListDTO{}, s.m.Err(err)
	}
	out := ProcessListDTO{CollectedAt: list.CollectedAt, Items: make([]ProcessDTO, 0, len(list.Items))}
	for _, p := range list.Items {
		out.Items = append(out.Items, ProcessDTO{PID: p.PID, Name: p.Name, User: p.User, CPUSeconds: p.CPUSeconds,
			WorkingSetBytes: p.WorkingSetBytes, StartedAt: p.StartedAt, CommandLine: p.CommandLine,
			CommandLineAvailable: p.CommandLineAvailable, Protected: p.Protected})
	}
	return out, nil
}

// Services 返回 WinRM 设备的服务列表（只读查询，低风险，每次都写审计）。不含服务的可执行文件路径。SSH 设备返回 remote.unsupported_protocol。
func (s *RemoteOpsService) Services(ctx context.Context, assetID, credentialID string) (ServiceListDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ServiceListDTO{}, err
	}
	list, err := svc.Services(ctx, a, assetID, credentialID)
	if err != nil {
		return ServiceListDTO{}, s.m.Err(err)
	}
	out := ServiceListDTO{CollectedAt: list.CollectedAt, Items: make([]ServiceDTO, 0, len(list.Items))}
	for _, v := range list.Items {
		out.Items = append(out.Items, ServiceDTO{Name: v.Name, DisplayName: v.DisplayName, State: v.State,
			StartType: v.StartType, DelayedAutoStart: v.DelayedAutoStart, RunAs: v.RunAs, Protected: v.Protected})
	}
	return out, nil
}

// KillProcess 结束一个进程（#31 PR-2，高风险）。进程身份由 PID、进程名与启动时间共同核对；身份不符返回 remote.process_changed 且不结束任何进程。
// 只读模式在任何远端连接之前拒绝；确认由 Go 侧原生确认框完成，页面不参与。
func (s *RemoteOpsService) KillProcess(ctx context.Context, in KillProcessDTO) (ActionResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ActionResultDTO{}, err
	}
	return s.actionResult(svc.KillProcess(ctx, a, remoteops.KillProcessInput{AssetID: in.AssetID, CredentialID: in.CredentialID,
		PID: in.PID, Name: in.Name, StartedAt: in.StartedAt}))
}

// ControlService 启动、停止或重启一个服务（#31 PR-2）。受保护服务只允许启动；有运行中依赖时停止与重启被拒绝（不加 -Force）。
func (s *RemoteOpsService) ControlService(ctx context.Context, in ControlServiceDTO) (ActionResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ActionResultDTO{}, err
	}
	return s.actionResult(svc.ControlService(ctx, a, remoteops.ServiceControlInput{AssetID: in.AssetID, CredentialID: in.CredentialID,
		Name: in.Name, Action: in.Action}))
}

// SetServiceStartType 修改服务的启动类型（#31 PR-2，高风险）。受保护服务与 Boot、System 驱动拒绝修改。
func (s *RemoteOpsService) SetServiceStartType(ctx context.Context, in SetServiceStartTypeDTO) (ActionResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ActionResultDTO{}, err
	}
	return s.actionResult(svc.SetServiceStartType(ctx, a, remoteops.ServiceStartTypeInput{AssetID: in.AssetID, CredentialID: in.CredentialID,
		Name: in.Name, StartType: in.StartType}))
}

// actionResult 映射写操作的结果。AuditOutcomeError 表示写入已生效、只是结果审计失败：不能当作失败返回，否则用户会重复提交。
func (s *RemoteOpsService) actionResult(err error) (ActionResultDTO, error) {
	var ao *access.AuditOutcomeError
	if errors.As(err, &ao) {
		return ActionResultDTO{Result: "ok", AuditIncomplete: true}, nil
	}
	if err != nil {
		return ActionResultDTO{}, s.m.Err(err)
	}
	return ActionResultDTO{Result: "ok"}, nil
}

// chunkWriter 把写入的字节按 base64 经 send 送出；stream 原样传给 send（终端为空串）。
// 锁由同一次调用的所有写入者共享。
type chunkWriter struct {
	mu     *sync.Mutex
	stream string
	send   func(stream, data string) error
}

func (w chunkWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.send(w.stream, base64.StdEncoding.EncodeToString(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}
