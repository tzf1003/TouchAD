package remoteops

import (
	"context"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/errs"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
)

// 进程与服务列表（#31，只读，动作 remote.query）。脚本是 Go 常量，只读取属性，不拼接任何外部输入。
// 列表经 QueryArray 解码，0 个、1 个或多个元素都是切片；超过 8 MiB 时整体失败，不返回部分列表。
// 不读取服务的可执行文件路径（PathName）：它可能含凭据或内部路径，v1 不展示（计划 T7）。
const (
	inventoryTimeout = 60 * time.Second
	inventoryDepth   = 2 // 列表项都是扁平对象
)

// processScript 列出进程。属主用 GetOwner 逐个取：取不到（权限不足、进程已退出）为 null，不影响其它进程。
// 时间统一为 ISO 8601（round-trip 格式，UTC）；CPU 为累计秒数（内核态加用户态，100 纳秒为单位换算）。
const processScript = `$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
foreach ($p in (Get-CimInstance -ClassName Win32_Process)) {
  $user = $null
  try {
    $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
    if ($o.ReturnValue -eq 0) { $user = if ($o.Domain) { "$($o.Domain)\$($o.User)" } else { [string]$o.User } }
  } catch { }
  $started = $null
  if ($p.CreationDate) { $started = ([datetime]$p.CreationDate).ToUniversalTime().ToString('o') }
  [pscustomobject]@{
    pid = [int]$p.ProcessId
    name = [string]$p.Name
    user = $user
    cpuSeconds = [math]::Round(([double]$p.KernelModeTime + [double]$p.UserModeTime) / 1e7, 3)
    workingSetBytes = [int64]$p.WorkingSetSize
    startedAt = $started
    commandLine = $p.CommandLine
  }
}`

// serviceScript 列出服务。StartMode 与 DelayedAutoStart 原样返回，由 Go 侧统一映射。
const serviceScript = `$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
foreach ($s in (Get-CimInstance -ClassName Win32_Service)) {
  [pscustomobject]@{
    name = [string]$s.Name
    displayName = [string]$s.DisplayName
    state = [string]$s.State
    startMode = [string]$s.StartMode
    delayedAutoStart = [bool]$s.DelayedAutoStart
    runAs = $s.StartName
  }
}`

// ProcessItem 是进程列表的一行。User、CommandLine 为 null 表示权限不足或属性不可读，不是错误；
// CommandLine 已脱敏并截断（remote.Preview），原文不出现在结果、审计或日志里。Protected 为 true 时界面禁止结束。
type ProcessItem struct {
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

// ProcessList 是一次进程查询的结果。
type ProcessList struct {
	CollectedAt string        `json:"collectedAt"`
	Items       []ProcessItem `json:"items"`
}

// ServiceItem 是服务列表的一行。StartType 为 automatic、manual、disabled，其它取值（如 Boot、System）原样保留并只读展示。
type ServiceItem struct {
	Name             string  `json:"name"`
	DisplayName      string  `json:"displayName"`
	State            string  `json:"state"`
	StartType        string  `json:"startType"`
	DelayedAutoStart bool    `json:"delayedAutoStart"`
	RunAs            *string `json:"runAs"`
	Protected        bool    `json:"protected"`
}

// ServiceList 是一次服务查询的结果。
type ServiceList struct {
	CollectedAt string        `json:"collectedAt"`
	Items       []ServiceItem `json:"items"`
}

type processRaw struct {
	PID             int     `json:"pid"`
	Name            string  `json:"name"`
	User            *string `json:"user"`
	CPUSeconds      float64 `json:"cpuSeconds"`
	WorkingSetBytes int64   `json:"workingSetBytes"`
	StartedAt       *string `json:"startedAt"`
	CommandLine     *string `json:"commandLine"`
}

type serviceRaw struct {
	Name             string  `json:"name"`
	DisplayName      string  `json:"displayName"`
	State            string  `json:"state"`
	StartMode        string  `json:"startMode"`
	DelayedAutoStart bool    `json:"delayedAutoStart"`
	RunAs            *string `json:"runAs"`
}

// protectedProcessNames 是 T8 列出的受保护进程（小写比较），外加 PID 0 与 4。结束它们会让系统或远程管理本身失效。
var protectedProcessNames = lowerSet("smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "lsass.exe", "services.exe",
	"svchost.exe", "wsmprovhost.exe", "sshd.exe", "msmpeng.exe", "system", "system idle process")

// protectedServiceNames 是 T8 列出的受保护服务（小写比较）。
var protectedServiceNames = lowerSet("WinRM", "sshd", "Winmgmt", "RpcSs", "RpcEptMapper", "DcomLaunch", "LSM", "SamSs",
	"EventLog", "Netlogon", "NTDS", "KDC")

func lowerSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[strings.ToLower(n)] = true
	}
	return m
}

func isProtectedProcess(pid int, name string) bool {
	return pid == 0 || pid == 4 || protectedProcessNames[strings.ToLower(name)]
}

// normalizeStartMode 把 Win32_Service.StartMode 统一为 automatic、manual、disabled；Auto 与 Automatic 都是自动启动。
func normalizeStartMode(mode string) string {
	switch strings.ToLower(mode) {
	case "auto", "automatic":
		return "automatic"
	case "manual":
		return "manual"
	case "disabled":
		return "disabled"
	}
	return mode
}

func toProcessItem(r processRaw) ProcessItem {
	item := ProcessItem{
		PID: r.PID, Name: r.Name, User: r.User, CPUSeconds: r.CPUSeconds, WorkingSetBytes: r.WorkingSetBytes,
		StartedAt: r.StartedAt, Protected: isProtectedProcess(r.PID, r.Name),
	}
	if r.CommandLine != nil {
		masked := remote.Preview(*r.CommandLine, 2048)
		item.CommandLine = &masked
		item.CommandLineAvailable = true
	}
	return item
}

func toServiceItem(r serviceRaw) ServiceItem {
	return ServiceItem{
		Name: r.Name, DisplayName: r.DisplayName, State: r.State, StartType: normalizeStartMode(r.StartMode),
		DelayedAutoStart: r.DelayedAutoStart, RunAs: r.RunAs, Protected: protectedServiceNames[strings.ToLower(r.Name)],
	}
}

// Processes 查询 WinRM 设备上的进程列表（只读，remote.query，每次都写审计）。SSH 设备不提供这项查询。
func (s *Service) Processes(ctx context.Context, actor access.Actor, assetID, credentialID string) (ProcessList, error) {
	dev, err := s.resolve(ctx, actor, access.ActRemoteQuery, assetID)
	if err != nil {
		return ProcessList{}, err
	}
	if remote.Protocol(dev.Protocol) != remote.ProtocolWinRM {
		return ProcessList{}, s.refuse(ctx, actor, access.ActRemoteQuery, assetID, errs.New(rsvc.CodeUnsupported, "只有 WinRM 设备提供进程查询"))
	}
	var rows []processRaw
	req := inventoryRequest(assetID, credentialID, processScript, "查询进程列表", "List processes")
	if err := s.win.QueryArray(ctx, actor, req, inventoryDepth, &rows); err != nil {
		return ProcessList{}, err
	}
	items := make([]ProcessItem, 0, len(rows))
	for _, r := range rows {
		items = append(items, toProcessItem(r))
	}
	return ProcessList{CollectedAt: collectedAt(), Items: items}, nil
}

// Services 查询 WinRM 设备上的服务列表（只读，remote.query，每次都写审计）。SSH 设备不提供这项查询。
func (s *Service) Services(ctx context.Context, actor access.Actor, assetID, credentialID string) (ServiceList, error) {
	dev, err := s.resolve(ctx, actor, access.ActRemoteQuery, assetID)
	if err != nil {
		return ServiceList{}, err
	}
	if remote.Protocol(dev.Protocol) != remote.ProtocolWinRM {
		return ServiceList{}, s.refuse(ctx, actor, access.ActRemoteQuery, assetID, errs.New(rsvc.CodeUnsupported, "只有 WinRM 设备提供服务查询"))
	}
	var rows []serviceRaw
	req := inventoryRequest(assetID, credentialID, serviceScript, "查询服务列表", "List services")
	if err := s.win.QueryArray(ctx, actor, req, inventoryDepth, &rows); err != nil {
		return ServiceList{}, err
	}
	items := make([]ServiceItem, 0, len(rows))
	for _, r := range rows {
		items = append(items, toServiceItem(r))
	}
	return ServiceList{CollectedAt: collectedAt(), Items: items}, nil
}

func inventoryRequest(assetID, credentialID, script, intent, intentEN string) rsvc.ExecRequest {
	return rsvc.ExecRequest{
		AssetID: assetID, CredentialID: credentialID,
		Spec:     remote.Command{Line: script, PowerShell: true},
		ReadOnly: true, Timeout: inventoryTimeout,
		Intent: intent, IntentEN: intentEN,
	}
}

func collectedAt() string {
	return time.Now().UTC().Format(time.RFC3339)
}
