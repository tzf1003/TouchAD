// Package remoteops 是远程管理的应用层门面（#29）：把交互终端、命令执行与系统信息接到已有的远程服务上。
//
// 协议分流：WinRM 设备的命令执行与系统信息走 remote.Service（它自己做 Guard 检查与审计）；交互终端只提供给 SSH 设备（走 OpenSSH，
// 不做 PSRP，见 docs/spikes/winrm-psrp.md）。SSH 设备的命令执行与终端走 sshconn，其 guarded 会话在 Exec/Shell 上做高风险确认与结果审计。
// 门面自己做三件事：授权范围与设备配置的预检（拒绝都经 Guard.Refuse 写审计，且先于读取配置与取凭据，#110 评审项）、协议分流、终端会话表。
package remoteops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/deviceconn"
	"github.com/tzf1003/touchad/internal/service/errs"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
	"github.com/tzf1003/touchad/internal/service/sshconn"
	"github.com/tzf1003/touchad/internal/store"
)

// 错误码（前端按 err.<码> 取文案，两份 i18n 都要有）。
const (
	CodeTerminalNotFound = "remote.terminal_not_found"
	CodeTerminalExists   = "remote.terminal_exists"
	CodeTerminalLimit    = "remote.terminal_limit"
	CodeSysInfoFailed    = "remote.sysinfo_failed"
	CodeSysInfoInvalid   = "remote.sysinfo_invalid"
)

const (
	maxTerminals     = 16 // 同时打开的终端上限，防止页面无限开会话占满 SSH 连接
	maxSessionIDLen  = 64
	sysInfoTimeout   = 30 * time.Second
	defaultTermType  = "xterm-256color"
	closedServiceMsg = "远程管理服务已关闭"
)

// sysInfoScript 是固定的只读查询：只读 Win32_* 与环境变量，输出一个压缩的 JSON 对象。
// 不在这里重复 winrm.Preamble（EncodePowerShell 会在前面加上）。
const sysInfoScript = `$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
$cpus = @(Get-CimInstance -ClassName Win32_Processor)
[pscustomobject]@{
  computerName = $env:COMPUTERNAME
  osCaption = $os.Caption
  osVersion = $os.Version
  osBuild = $os.BuildNumber
  servicePack = $os.CSDVersion
  updateRevision = [int](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR -ErrorAction SilentlyContinue).UBR
  lastBoot = $os.LastBootUpTime.ToUniversalTime().ToString('o')
  manufacturer = $cs.Manufacturer
  model = $cs.Model
  memoryBytes = [uint64]$cs.TotalPhysicalMemory
  cpuName = $cpus[0].Name
  cpuCores = [int](($cpus | Measure-Object -Property NumberOfCores -Sum).Sum)
} | ConvertTo-Json -Compress`

// WinRM 是 WinRM 设备的命令执行后端（remote.Service 满足它）。传入的 stderr 必须已是纯文本：
// PowerShell 的 CLIXML 错误记录由装配层过滤（app.winRMExec），service 不直接依赖 protocol/winrm（archtest）。
type WinRM interface {
	Exec(ctx context.Context, actor access.Actor, req rsvc.ExecRequest, stdout, stderr io.Writer) (rsvc.ExecResult, error)
	QueryArray(ctx context.Context, actor access.Actor, req rsvc.ExecRequest, depth int, out any) error
	Mutate(ctx context.Context, actor access.Actor, ws rsvc.WriteSpec) error
}

// SSH 是 SSH 设备的会话后端（sshconn.Service 满足它）。
type SSH interface {
	Connect(ctx context.Context, actor access.Actor, in sshconn.ConnectInput) (remote.Session, error)
}

// ExecInput 是命令执行的输入。CredentialID 为空时使用设备保存的默认凭据。
type ExecInput struct {
	AssetID, CredentialID string
	Line                  string
	PowerShell            bool
}

// TerminalInput 是打开终端的输入。SessionID 由页面生成，之后用它写入、调整大小与关闭。
type TerminalInput struct {
	SessionID, AssetID, CredentialID string
	Cols, Rows                       int
}

// Info 是 WinRM 设备的系统信息。LastBoot 为 UTC 的 RFC3339 文本，查不到时为空。
// ServicePack 是 Win32_OperatingSystem.CSDVersion（Windows 10/11 上通常为空）；UpdateRevision 是注册表 UBR，即补丁级别的小版本号，查不到时为 0。
type Info struct {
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

// Service 是远程管理门面。
type Service struct {
	st    store.Store
	guard *access.Guard
	win   WinRM
	ssh   SSH

	mu     sync.Mutex
	terms  map[string]*terminal
	closed bool
}

// terminal 是一个打开中的终端。reserve 时就登记在表里（之后 attach 挂上会话），所以 shell 可能还是 nil。
type terminal struct {
	mu     sync.Mutex
	sess   remote.Session
	shell  remote.Shell
	closed bool
}

// New 装配门面。st 读取设备配置；win 是 WinRM 设备的 remote.Service；ssh 是 SSH 设备的 sshconn.Service。
func New(st store.Store, guard *access.Guard, win WinRM, ssh SSH) *Service {
	return &Service{st: st, guard: guard, win: win, ssh: ssh, terms: map[string]*terminal{}}
}

// Exec 在设备上执行一条命令：stdout 与 stderr 实时写入对应的 writer，返回远端退出码（非零退出码不是错误）。
func (s *Service) Exec(ctx context.Context, actor access.Actor, in ExecInput, stdout, stderr io.Writer) (int, error) {
	if strings.TrimSpace(in.Line) == "" {
		return 0, s.refuse(ctx, actor, access.ActRemoteExec, in.AssetID, errs.New(errs.CodeInvalidArgument, "命令不能为空"))
	}
	dev, err := s.resolve(ctx, actor, access.ActRemoteExec, in.AssetID)
	if err != nil {
		return 0, err
	}
	if remote.Protocol(dev.Protocol) == remote.ProtocolSSH {
		if in.PowerShell {
			return 0, s.refuse(ctx, actor, access.ActRemoteExec, in.AssetID, errs.New(rsvc.CodeUnsupported, "SSH 设备的命令执行不支持 PowerShell 模式（请直接输入 shell 命令）"))
		}
		sess, err := s.ssh.Connect(ctx, actor, sshTarget(in.AssetID, in.CredentialID))
		if err != nil {
			return 0, err
		}
		defer func() { _ = sess.Close() }()
		res, err := sess.Exec(ctx, remote.Command{Line: in.Line}, remote.Streams{Stdout: stdout, Stderr: stderr})
		return res.ExitCode, err
	}
	// WinRM：stderr 的 CLIXML 过滤由装配层完成，这里直接转交。
	res, err := s.win.Exec(ctx, actor, rsvc.ExecRequest{
		AssetID: in.AssetID, CredentialID: in.CredentialID,
		Spec:   remote.Command{Line: in.Line, PowerShell: in.PowerShell},
		Intent: "执行命令", IntentEN: "Run a command",
	}, stdout, stderr)
	return res.ExitCode, err
}

// SystemInfo 查询 WinRM 设备的系统信息（只读查询，低风险，每次都写审计）。SSH 设备不提供这项查询。
func (s *Service) SystemInfo(ctx context.Context, actor access.Actor, assetID, credentialID string) (Info, error) {
	dev, err := s.resolve(ctx, actor, access.ActRemoteQuery, assetID)
	if err != nil {
		return Info{}, err
	}
	if remote.Protocol(dev.Protocol) != remote.ProtocolWinRM {
		return Info{}, s.refuse(ctx, actor, access.ActRemoteQuery, assetID, errs.New(rsvc.CodeUnsupported, "只有 WinRM 设备提供系统信息查询"))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// 输出超过上限即取消命令并整体丢弃：系统信息只是一个 JSON 对象，超限说明远端输出异常，不能用截断的前缀去解析。
	stdout := remote.NewLimitedWriter(remote.MaxJSONBytes, cancel)
	res, err := s.win.Exec(ctx, actor, rsvc.ExecRequest{
		AssetID: assetID, CredentialID: credentialID,
		Spec:     remote.Command{Line: sysInfoScript, PowerShell: true},
		ReadOnly: true, Timeout: sysInfoTimeout,
		Intent: "查询系统信息", IntentEN: "Query system information",
	}, stdout, io.Discard)
	if stdout.Over() {
		if errors.Is(err, remote.ErrCancelUnverified) {
			return Info{}, err
		}
		return Info{}, errs.New(rsvc.CodeOutputTooLarge, "远端输出超过上限，已丢弃全部结果").WithHint("系统信息输出异常，请检查远端环境")
	}
	if err != nil {
		return Info{}, err
	}
	if res.ExitCode != 0 {
		return Info{}, errs.New(CodeSysInfoFailed, fmt.Sprintf("系统信息查询失败（退出码 %d）", res.ExitCode))
	}
	return parseInfo(stdout.Bytes())
}

// OpenTerminal 打开 SSH 设备的交互终端，把远端输出写入 out，直到终端结束才返回：远端退出码为返回值。
// 页面关闭（CloseTerminal）、服务关闭或调用方取消都是正常结束，不作为错误返回。
func (s *Service) OpenTerminal(ctx context.Context, actor access.Actor, in TerminalInput, out io.Writer) (int, error) {
	dev, err := s.resolve(ctx, actor, access.ActRemoteShell, in.AssetID)
	if err != nil {
		return 0, err
	}
	if remote.Protocol(dev.Protocol) != remote.ProtocolSSH {
		return 0, s.refuse(ctx, actor, access.ActRemoteShell, in.AssetID, errs.New(rsvc.CodeUnsupported, "WinRM 设备不提供交互终端（交互终端走 OpenSSH；WinRM 设备请用命令执行）"))
	}
	if in.SessionID == "" || len(in.SessionID) > maxSessionIDLen {
		return 0, s.refuse(ctx, actor, access.ActRemoteShell, in.AssetID, errs.New(errs.CodeInvalidArgument, "终端会话 ID 无效"))
	}
	t, err := s.reserve(in.SessionID)
	if err != nil {
		return 0, s.refuse(ctx, actor, access.ActRemoteShell, in.AssetID, err)
	}
	defer s.release(in.SessionID, t)

	sess, err := s.ssh.Connect(ctx, actor, sshTarget(in.AssetID, in.CredentialID))
	if err != nil {
		return 0, err
	}
	sh, err := sess.Shell(ctx, remote.ShellOptions{Term: defaultTermType, Cols: in.Cols, Rows: in.Rows})
	if err != nil {
		_ = sess.Close()
		if errors.Is(err, remote.ErrShellUnsupported) { // 能力缺失而不是连接故障（internal/remote/remote.go:55）：给稳定码，页面按码显示
			return 0, errs.New(rsvc.CodeUnsupported, "该会话不提供交互终端")
		}
		return 0, err
	}
	if !t.attach(sess, sh) { // 服务在连接期间关闭了：会话归我们关
		_ = sh.Close()
		_ = sess.Close()
		return 0, errs.New(rsvc.CodeFailed, closedServiceMsg)
	}
	stop := context.AfterFunc(ctx, t.closeNow)
	defer stop()

	_, copyErr := io.Copy(out, sh)
	requested := t.isClosed() || ctx.Err() != nil // 页面关闭、服务关闭或调用方取消让读取结束：正常结束，不作为错误返回
	if copyErr != nil {
		t.closeNow() // 输出写不出去或读失败：先关掉，免得 Wait 一直挂着
	}
	code, waitErr := sh.Wait(ctx)
	t.closeNow()
	switch {
	case requested:
		return code, nil
	case copyErr != nil:
		return code, copyErr
	default:
		return code, waitErr
	}
}

// WriteTerminal 把页面的输入写进终端。输入内容不进审计（与 sshconn 的终端一致，只审计打开与结束）。
func (s *Service) WriteTerminal(sessionID string, data []byte) error {
	t, err := s.lookup(sessionID)
	if err != nil {
		return err
	}
	return t.write(data)
}

// ResizeTerminal 调整终端窗口大小。
func (s *Service) ResizeTerminal(sessionID string, cols, rows int) error {
	t, err := s.lookup(sessionID)
	if err != nil {
		return err
	}
	return t.resize(cols, rows)
}

// CloseTerminal 关闭终端；对应的 OpenTerminal 随即返回。
func (s *Service) CloseTerminal(sessionID string) error {
	t, err := s.lookup(sessionID)
	if err != nil {
		return err
	}
	t.closeNow()
	return nil
}

// Close 关闭所有终端并拒绝之后的打开（应用退出时调用）。
func (s *Service) Close() {
	s.mu.Lock()
	s.closed = true
	ts := make([]*terminal, 0, len(s.terms))
	for _, t := range s.terms {
		ts = append(ts, t)
	}
	s.terms = map[string]*terminal{}
	s.mu.Unlock()
	for _, t := range ts {
		t.closeNow()
	}
}

// resolve 先复核授权范围（越界报 access.out_of_scope，即使设备也未配置），再确认设备已配置。
// 读取配置与取凭据都在这之后；任何拒绝都经 Guard.Refuse 写审计。
func (s *Service) resolve(ctx context.Context, actor access.Actor, action, assetID string) (store.DeviceConn, error) {
	if assetID == "" {
		return store.DeviceConn{}, s.refuse(ctx, actor, action, assetID, errs.New(errs.CodeInvalidArgument, "设备不能为空"))
	}
	if err := s.guard.StillInScope(ctx, store.DefaultProjectID, assetID); err != nil {
		return store.DeviceConn{}, s.refuse(ctx, actor, action, assetID, err)
	}
	cfg, err := deviceconn.Load(ctx, s.st, store.DefaultProjectID, assetID)
	if err != nil {
		return store.DeviceConn{}, s.refuse(ctx, actor, action, assetID, err)
	}
	return cfg, nil
}

// refuse 记下拒绝（Guard.Refuse，写审计）并返回原因。errs.CodeOr 按接口取码：access.DeniedError 也经 ErrorCode() 暴露码。
func (s *Service) refuse(ctx context.Context, actor access.Actor, action, assetID string, cause error) error {
	return s.guard.Refuse(context.WithoutCancel(ctx), access.Request{Actor: actor, Action: action, TargetType: access.TargetAsset, TargetID: assetID}, errs.CodeOr(cause, rsvc.CodeFailed), cause)
}

// reserve 在表里占住一个终端 ID（打开前先占，避免并发重复）。
func (s *Service) reserve(id string) (*terminal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errs.New(rsvc.CodeFailed, closedServiceMsg)
	}
	if _, ok := s.terms[id]; ok {
		return nil, errs.New(CodeTerminalExists, "终端会话 ID 已被占用")
	}
	if len(s.terms) >= maxTerminals {
		return nil, errs.New(CodeTerminalLimit, fmt.Sprintf("同时打开的终端已达上限（%d）", maxTerminals))
	}
	t := &terminal{}
	s.terms[id] = t
	return t, nil
}

// release 从表里移除这一次打开占用的条目（只删自己的：同一 ID 可能已被新的打开占用），并关闭终端。
func (s *Service) release(id string, t *terminal) {
	s.mu.Lock()
	if s.terms[id] == t {
		delete(s.terms, id)
	}
	s.mu.Unlock()
	t.closeNow()
}

func (s *Service) lookup(id string) (*terminal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.terms[id]
	if !ok {
		return nil, errs.New(CodeTerminalNotFound, "终端会话不存在或已结束")
	}
	return t, nil
}

// attach 挂上已建好的会话；终端已被关闭时返回 false，由调用方关掉会话。
func (t *terminal) attach(sess remote.Session, sh remote.Shell) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.sess, t.shell = sess, sh
	return true
}

func (t *terminal) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// closeNow 关闭终端与底层会话，可重复调用。
func (t *terminal) closeNow() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	sh, sess := t.shell, t.sess
	t.mu.Unlock()
	if sh != nil {
		_ = sh.Close()
	}
	if sess != nil {
		_ = sess.Close()
	}
}

func (t *terminal) write(p []byte) error {
	t.mu.Lock()
	sh, closed := t.shell, t.closed
	t.mu.Unlock()
	if sh == nil || closed {
		return errs.New(CodeTerminalNotFound, "终端会话不存在或已结束")
	}
	_, err := sh.Write(p)
	return err
}

func (t *terminal) resize(cols, rows int) error {
	t.mu.Lock()
	sh, closed := t.shell, t.closed
	t.mu.Unlock()
	if sh == nil || closed {
		return errs.New(CodeTerminalNotFound, "终端会话不存在或已结束")
	}
	return sh.Resize(cols, rows)
}

// sshTarget 只带资产 ID 与项目；端口与地址都来自设备配置与台账（sshconn 内部取），页面不传地址。
func sshTarget(assetID, credentialID string) sshconn.ConnectInput {
	return sshconn.ConnectInput{Target: sshconn.Target{ProjectID: store.DefaultProjectID, AssetID: assetID}, CredentialID: credentialID}
}

// parseInfo 从 stdout 里取出最后一个 JSON 对象（脚本输出前后可能有别的文本）。
func parseInfo(out []byte) (Info, error) {
	start := bytes.IndexByte(out, '{')
	end := bytes.LastIndexByte(out, '}')
	var info Info
	if start < 0 || end < start || json.Unmarshal(out[start:end+1], &info) != nil {
		return Info{}, errs.New(CodeSysInfoInvalid, "系统信息输出无法解析")
	}
	return info, nil
}
