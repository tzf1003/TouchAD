package remoteops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/errs"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
)

// 远程写操作（#31，PR-2）：结束进程、服务启停重启、修改启动类型。只有 WinRM 设备支持。
// 门禁顺序：本文件的输入校验与协议判断 → rsvc.Service.Mutate（只读门禁、同设备写互斥、只读预检、
// Plan 判定、原生确认、写脚本、结果审计）。受保护、身份不符、依赖、禁用等在 Plan 里判定，确认框之前拒绝。
//
// 脚本全部是 Go 常量；参数经 rsvc.ParamsScript 以 Base64 数据传入，脚本内 ConvertFrom-Json 解码，
// 不拼接任何外部输入。写脚本结尾是 | ConvertTo-Json -Compress，预检脚本由 QueryArray 包装输出数组。
const (
	CodeProcessChanged         = "remote.process_changed"
	CodeProcessProtected       = "remote.process_protected"
	CodeProcessAccessDenied    = "remote.process_access_denied"
	CodeServiceNotFound        = "remote.service_not_found"
	CodeServiceProtected       = "remote.service_protected"
	CodeServiceDependents      = "remote.service_dependents"
	CodeServiceDisabled        = "remote.service_disabled"
	CodeServiceStartTypeLocked = "remote.service_start_type_locked"
	CodeServiceAccessDenied    = "remote.service_access_denied"
	CodeServiceTimeout         = "remote.service_timeout"
)

// KillProcessInput 是结束进程的请求。PID、Name、StartedAt 三者共同确定进程身份（PID 会被重用，只看 PID 会误杀）。
type KillProcessInput struct {
	AssetID      string
	CredentialID string
	PID          int
	Name         string
	StartedAt    string // 列表里的 ISO 8601（UTC，7 位小数）原样回传
}

// ServiceControlInput 是启停或重启服务的请求。Action 为 start、stop、restart。
type ServiceControlInput struct {
	AssetID      string
	CredentialID string
	Name         string
	Action       string
}

// ServiceStartTypeInput 是修改服务启动类型的请求。StartType 为 automatic、manual、disabled。
type ServiceStartTypeInput struct {
	AssetID      string
	CredentialID string
	Name         string
	StartType    string
}

// killParams / serviceParams 是脚本参数（JSON 字段名即脚本里的 $p 属性名）。
type killParams struct {
	PID       int    `json:"pid"`
	Name      string `json:"name"`
	StartedAt string `json:"startedAt"`
}

type serviceParams struct {
	Name      string `json:"name"`
	Action    string `json:"action,omitempty"`
	StartType string `json:"startType,omitempty"`
}

// killPrecheckScript 只读取目标当前的 (PID, 名称, 启动时间)，不做任何改动。
const killPrecheckScript = `$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$t = @(Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + [uint32]$p.pid))
if ($t.Count -ne 1) {
  [pscustomobject]@{ found = $false; name = $null; startedAt = $null }
} else {
  $r = $t[0]
  $started = $null
  if ($r.CreationDate) { $started = ([datetime]$r.CreationDate).ToUniversalTime().ToString('o') }
  [pscustomobject]@{ found = $true; name = [string]$r.Name; startedAt = $started }
}`

// killWriteScript 在写之前重验 (名称, 启动时间)，不符则返回 changed，绝不结束重用了 PID 的其它进程。
// Terminate 的返回值 2、3 是拒绝访问；权限类异常同样归为 denied；其它结果一律 failed（不声称成功）。
const killWriteScript = `$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$o = [pscustomobject]@{ result = 'failed'; returnValue = $null }
$t = @(Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + [uint32]$p.pid))
$r = $null
if ($t.Count -eq 1) { $r = $t[0] }
$started = $null
if ($r -and $r.CreationDate) { $started = ([datetime]$r.CreationDate).ToUniversalTime().ToString('o') }
if ($t.Count -ne 1 -or ([string]$r.Name -ine [string]$p.name) -or ($started -cne [string]$p.startedAt)) {
  $o = [pscustomobject]@{ result = 'changed'; returnValue = $null }
} else {
  try {
    $ret = Invoke-CimMethod -InputObject $r -MethodName Terminate -Arguments @{ Reason = [uint32]1 }
    if ($null -eq $ret.ReturnValue) { $o = [pscustomobject]@{ result = 'failed'; returnValue = $null } }
    else {
      $v = [int]$ret.ReturnValue
      if ($v -eq 0) { $o = [pscustomobject]@{ result = 'ok'; returnValue = $v } }
      elseif ($v -eq 2 -or $v -eq 3) { $o = [pscustomobject]@{ result = 'denied'; returnValue = $v } }
      else { $o = [pscustomobject]@{ result = 'failed'; returnValue = $v } }
    }
  } catch {
    if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.Exception.HResult -eq -2147024891) {
      $o = [pscustomobject]@{ result = 'denied'; returnValue = $null }
    }
  }
}
$o | ConvertTo-Json -Compress`

// servicePrecheckScript 只读取服务的名称、显示名、状态、启动类型与依赖服务中未处于 Stopped 的那些（与写脚本的判定一致）。
// Get-Service 与 Where-Object 都用精确名称匹配（服务名已在 Go 侧校验，不含通配符）。
const servicePrecheckScript = `$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$svc = @(Get-Service -Name ([string]$p.name) -ErrorAction SilentlyContinue)
$cim = @(Get-CimInstance -ClassName Win32_Service | Where-Object { $_.Name -eq [string]$p.name })
if ($svc.Count -ne 1 -or $cim.Count -ne 1) {
  [pscustomobject]@{ found = $false; name = $null; displayName = $null; state = $null; startMode = $null; dependents = @() }
} else {
  $s = $svc[0]
  $deps = @($s.DependentServices | Where-Object { $_.Status -ne 'Stopped' } | ForEach-Object { [string]$_.Name })
  [pscustomobject]@{ found = $true; name = [string]$s.ServiceName; displayName = [string]$s.DisplayName; state = [string]$s.Status; startMode = [string]$cim[0].StartMode; dependents = $deps }
}`

// serviceControlScript 启动、停止或重启服务；每次状态迁移最多等 30 秒。重启 = 先停再启（中间失败则不再启动）。
// 停止与重启不级联：ServiceController.Stop() 会先停止所有依赖服务，那些服务没有经过确认，所以不用它。
// 停止前重查运行中的依赖（预检之后依赖可能已经启动）：有则返回 dependentsRunning，既不停止也不启动任何服务。
// 停止本身用 Win32_Service.StopService：SCM 在自己的锁下再检查依赖，仍有运行中的依赖时返回 3 且不停止任何服务。
// 状态用字符串（'Running'、'Stopped'）：[System.ServiceProcess.ServiceControllerStatus] 要等 Get-Service 加载程序集后才能解析，放在脚本开头会报 Unable to find type。
// 脚本与服务名一起进入编码后的命令行，上限约 8000 字符（见 winrm.EncodePowerShell），因此脚本不写注释、不回传依赖服务名；write_budget_test.go 校验长度。
const serviceControlScript = `$ErrorActionPreference = 'Stop'
$WarningPreference = $InformationPreference = 'SilentlyContinue'
function Test-Denied($e) { while ($e) { if ($e -is [System.UnauthorizedAccessException] -or $e.NativeErrorCode -eq 5) { return $true }; $e = $e.InnerException }; $false }
$o = @{ result = 'failed' }
$s = Get-Service -Name ([string]$p.name) -ErrorAction SilentlyContinue
if (-not $s) { $o.result = 'notFound' } else {
  $t = New-TimeSpan -Seconds 30
  try {
    $o.result = 'ok'
    if ($p.action -eq 'start') {
      if ($s.Status -ne 'Running') { $s.Start(); $s.WaitForStatus('Running', $t) }
    } else {
      if (@($s.DependentServices | Where-Object { $_.Status -ne 'Stopped' }).Count -gt 0) { $o.result = 'dependentsRunning' } elseif ($s.Status -ne 'Stopped') {
        $c = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -eq $s.ServiceName })
        $v = (Invoke-CimMethod -InputObject $c[0] -MethodName StopService).ReturnValue
        $o.result = switch ($v) {0 {'ok'} 6 {'ok'} 3 {'dependentsRunning'} 2 {'denied'} default {'failed'}}
      }
      if ($o.result -eq 'ok') { $s.WaitForStatus('Stopped', $t); if ($p.action -eq 'restart') { $s.Start(); $s.WaitForStatus('Running', $t) } }
    }
    $s.Refresh(); $o.state = [string]$s.Status
  } catch [System.ServiceProcess.TimeoutException] {
    $s.Refresh(); $o.result = 'timeout'; $o.state = [string]$s.Status
  } catch {
    $o.result = if (Test-Denied $_.Exception) { 'denied' } else { 'failed' }
  }
}
$o | ConvertTo-Json -Compress`

// serviceStartTypeScript 修改启动类型（Set-Service 只改 StartupType；延迟自动启动标志不动）。
const serviceStartTypeScript = `$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
function Test-Denied($e) {
  while ($null -ne $e) {
    if ($e -is [System.UnauthorizedAccessException]) { return $true }
    if ($e -is [System.ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 5) { return $true }
    $e = $e.InnerException
  }
  return $false
}
$o = [pscustomobject]@{ result = 'failed'; startMode = $null }
$svc = @(Get-Service -Name ([string]$p.name) -ErrorAction SilentlyContinue)
if ($svc.Count -ne 1) {
  $o = [pscustomobject]@{ result = 'notFound'; startMode = $null }
} else {
  try {
    Set-Service -InputObject $svc[0] -StartupType $p.startType
    $cim = @(Get-CimInstance -ClassName Win32_Service | Where-Object { $_.Name -eq [string]$p.name })
    $o = [pscustomobject]@{ result = 'ok'; startMode = [string]$cim[0].StartMode }
  } catch {
    $code = 'failed'
    if (Test-Denied $_.Exception) { $code = 'denied' }
    $o = [pscustomobject]@{ result = $code; startMode = $null }
  }
}
$o | ConvertTo-Json -Compress`

// servicePrecheck 是服务预检的一行（脚本输出的数组里恰好一个对象）。
type servicePrecheck struct {
	Found       bool     `json:"found"`
	Name        string   `json:"name"`
	DisplayName string   `json:"displayName"`
	State       string   `json:"state"`
	StartMode   string   `json:"startMode"`
	Dependents  []string `json:"dependents"`
}

// killPrecheck 是进程预检的一行。
type killPrecheck struct {
	Found     bool    `json:"found"`
	Name      string  `json:"name"`
	StartedAt *string `json:"startedAt"`
}

var (
	// startedAtPattern 匹配 PowerShell 'o' 格式（UTC，7 位小数）：列表返回的启动时间原样回传校验。
	startedAtPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z$`)
	// startTypeEnum 把请求里的启动类型映射为 Set-Service 的 StartupType 枚举名。
	startTypeEnum = map[string]string{"automatic": "Automatic", "manual": "Manual", "disabled": "Disabled"}
)

// serviceNameForbidden 是服务名里不允许的字符：通配符（Get-Service 会展开它们）与引号、命令分隔符。
// 名字只作数据传入脚本，这里仍拒绝它们，让无效输入在本地就被挡下。
const serviceNameForbidden = "*?[]'\"`$;|&<>/\\"

// writeGate 是门面的第一道门：只读模式在任何输入校验、本地查库与远端连接之前拒绝（审计拒绝记录）。
// rsvc.Service.Mutate 内部还有同样的门禁，供直接调用者使用。
func (s *Service) writeGate(ctx context.Context, actor access.Actor, action, assetID string) error {
	if err := s.guard.WriteGate(ctx, action, ""); err != nil {
		return s.refuse(ctx, actor, action, assetID, err)
	}
	return nil
}

// KillProcess 结束一个进程。身份三元组不符、受保护进程在确认框之前拒绝；通过后由 Mutate 完成确认与写入。
func (s *Service) KillProcess(ctx context.Context, actor access.Actor, in KillProcessInput) error {
	const action = access.ActRemoteProcessKill
	if err := s.writeGate(ctx, actor, action, in.AssetID); err != nil {
		return err
	}
	if err := validateKill(in); err != nil {
		return s.refuse(ctx, actor, action, in.AssetID, err)
	}
	if err := s.winRMOnly(ctx, actor, action, in.AssetID, "只有 WinRM 设备支持结束进程"); err != nil {
		return err
	}
	params := killParams{PID: in.PID, Name: in.Name, StartedAt: in.StartedAt}
	prefix, err := rsvc.ParamsScript(params)
	if err != nil {
		return s.refuse(ctx, actor, action, in.AssetID, paramsRefusal(err))
	}
	return s.win.Mutate(ctx, actor, rsvc.WriteSpec{
		Action: action, AssetID: in.AssetID, CredentialID: in.CredentialID,
		Intent: "核对进程身份", IntentEN: "Verify process identity",
		Precheck: prefix + killPrecheckScript,
		Plan: func(raw json.RawMessage) (rsvc.WritePlan, error) {
			return planKill(prefix, params, raw)
		},
	})
}

// ControlService 启动、停止或重启服务。受保护服务不能停止或重启；有运行中依赖时停止与重启都拒绝（不强制）。
func (s *Service) ControlService(ctx context.Context, actor access.Actor, in ServiceControlInput) error {
	const action = access.ActRemoteServiceControl
	if err := s.writeGate(ctx, actor, action, in.AssetID); err != nil {
		return err
	}
	if !validServiceName(in.Name) {
		return s.refuse(ctx, actor, action, in.AssetID, errs.New(errs.CodeInvalidArgument, "服务名无效"))
	}
	if in.Action != "start" && in.Action != "stop" && in.Action != "restart" {
		return s.refuse(ctx, actor, action, in.AssetID, errs.New(errs.CodeInvalidArgument, "服务操作无效"))
	}
	if err := s.winRMOnly(ctx, actor, action, in.AssetID, "只有 WinRM 设备支持服务控制"); err != nil {
		return err
	}
	params := serviceParams{Name: in.Name, Action: in.Action}
	prefix, err := rsvc.ParamsScript(params)
	if err != nil {
		return s.refuse(ctx, actor, action, in.AssetID, paramsRefusal(err))
	}
	return s.win.Mutate(ctx, actor, rsvc.WriteSpec{
		Action: action, AssetID: in.AssetID, CredentialID: in.CredentialID,
		Intent: "核对服务状态与依赖", IntentEN: "Verify service state and dependents",
		Precheck: prefix + servicePrecheckScript,
		Plan: func(raw json.RawMessage) (rsvc.WritePlan, error) {
			return planControl(prefix, in, raw)
		},
	})
}

// SetServiceStartType 修改服务启动类型。系统驱动（Boot、System）的启动类型不能在这里改；受保护服务也不能改。
func (s *Service) SetServiceStartType(ctx context.Context, actor access.Actor, in ServiceStartTypeInput) error {
	const action = access.ActRemoteServiceStartType
	if err := s.writeGate(ctx, actor, action, in.AssetID); err != nil {
		return err
	}
	enum, ok := startTypeEnum[in.StartType]
	if !validServiceName(in.Name) || !ok {
		return s.refuse(ctx, actor, action, in.AssetID, errs.New(errs.CodeInvalidArgument, "服务名或启动类型无效"))
	}
	if err := s.winRMOnly(ctx, actor, action, in.AssetID, "只有 WinRM 设备支持修改服务启动类型"); err != nil {
		return err
	}
	params := serviceParams{Name: in.Name, StartType: enum}
	prefix, err := rsvc.ParamsScript(params)
	if err != nil {
		return s.refuse(ctx, actor, action, in.AssetID, paramsRefusal(err))
	}
	return s.win.Mutate(ctx, actor, rsvc.WriteSpec{
		Action: action, AssetID: in.AssetID, CredentialID: in.CredentialID,
		Intent: "核对服务启动类型", IntentEN: "Verify service start type",
		Precheck: prefix + servicePrecheckScript,
		Plan: func(raw json.RawMessage) (rsvc.WritePlan, error) {
			return planStartType(prefix, in, raw)
		},
	})
}

// winRMOnly 解析设备并确认它是 WinRM 设备；否则经 Refuse 写审计并返回 CodeUnsupported。
func (s *Service) winRMOnly(ctx context.Context, actor access.Actor, action, assetID, msg string) error {
	dev, err := s.resolve(ctx, actor, action, assetID)
	if err != nil {
		return err
	}
	if remote.Protocol(dev.Protocol) != remote.ProtocolWinRM {
		return s.refuse(ctx, actor, action, assetID, errs.New(rsvc.CodeUnsupported, msg))
	}
	return nil
}

// paramsRefusal 把参数编码失败映射为结构化错误：超过预算是输入问题（CodeInvalidArgument），其余是内部失败。
// 两种都在任何远程连接之前返回，由调用方经 refuse 写入审计。
func paramsRefusal(err error) error {
	if errors.Is(err, rsvc.ErrParamsTooLong) {
		return errs.New(errs.CodeInvalidArgument, "参数过长（进程名或服务名过长，或含大量需转义的字符），无法安全地发送到远端")
	}
	return errs.Wrap(rsvc.CodeFailed, "参数编码失败", err)
}

func validateKill(in KillProcessInput) error {
	if in.PID <= 0 || int64(in.PID) > math.MaxUint32 {
		return errs.New(errs.CodeInvalidArgument, "进程 ID 无效")
	}
	if !validText(in.Name, 260) {
		return errs.New(errs.CodeInvalidArgument, "进程名无效")
	}
	if !startedAtPattern.MatchString(in.StartedAt) {
		return errs.New(errs.CodeInvalidArgument, "进程启动时间缺失或无效，无法核对进程身份")
	}
	return nil
}

func validServiceName(name string) bool {
	return validText(name, 256) && !strings.ContainsAny(name, serviceNameForbidden)
}

// validText 要求 1 到 maxRunes 个字符且不含控制字符。
func validText(s string, maxRunes int) bool {
	n := utf8.RuneCountInString(s)
	if n == 0 || n > maxRunes {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func planKill(prefix string, in killParams, raw json.RawMessage) (rsvc.WritePlan, error) {
	var rows []killPrecheck
	if err := json.Unmarshal(raw, &rows); err != nil {
		return rsvc.WritePlan{}, errs.Wrap(rsvc.CodeFailed, "进程预检结果无法解析", err)
	}
	if len(rows) != 1 || !rows[0].Found || !strings.EqualFold(rows[0].Name, in.Name) ||
		rows[0].StartedAt == nil || *rows[0].StartedAt != in.StartedAt {
		return rsvc.WritePlan{}, errs.New(CodeProcessChanged, "进程已退出，或 PID 已被其它进程占用；请重新载入进程列表后再试")
	}
	if isProtectedProcess(in.PID, in.Name) {
		return rsvc.WritePlan{}, errs.New(CodeProcessProtected, "这是受保护的系统进程，不能结束")
	}
	return rsvc.WritePlan{
		Script:    prefix + killWriteScript,
		Summary:   fmt.Sprintf("结束进程 %s（PID %d）", in.Name, in.PID),
		SummaryEN: fmt.Sprintf("End process %s (PID %d)", in.Name, in.PID),
		Risks:     []string{"进程中未保存的数据会丢失", "依赖该进程的程序或服务可能中断", "结束进程无法撤销，只能重新启动程序"},
		RisksEN:   []string{"Unsaved data in the process will be lost", "Programs or services that depend on this process may stop", "Ending a process cannot be undone; the program must be started again"},
		Targets:   []string{fmt.Sprintf("%s（PID %d）", in.Name, in.PID)},
		Detail:    map[string]any{"pid": in.PID, "process_name": in.Name, "started_at": in.StartedAt},
		Interpret: interpretKill,
	}, nil
}

func interpretKill(out json.RawMessage) (map[string]any, error) {
	var r struct {
		Result      string `json:"result"`
		ReturnValue *int   `json:"returnValue"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, errs.Wrap(rsvc.CodeFailed, "结束进程的结果无法解析", err)
	}
	detail := map[string]any{"result": r.Result, "return_value": r.ReturnValue}
	switch r.Result {
	case "ok":
		return detail, nil
	case "changed":
		return detail, errs.New(CodeProcessChanged, "确认后进程发生了变化，没有结束任何进程；请重新载入进程列表")
	case "denied":
		return detail, errs.New(CodeProcessAccessDenied, "没有权限结束该进程")
	default:
		return detail, errs.New(rsvc.CodeFailed, "结束进程失败").WithHint("重新载入进程列表核对进程是否仍在运行")
	}
}

func decodeServicePrecheck(raw json.RawMessage) (servicePrecheck, error) {
	var rows []servicePrecheck
	if err := json.Unmarshal(raw, &rows); err != nil {
		return servicePrecheck{}, errs.Wrap(rsvc.CodeFailed, "服务预检结果无法解析", err)
	}
	if len(rows) != 1 || !rows[0].Found {
		return servicePrecheck{}, errs.New(CodeServiceNotFound, "服务不存在，或名称不唯一")
	}
	return rows[0], nil
}

func isDisabledMode(mode string) bool {
	return normalizeStartMode(mode) == "disabled"
}

// controlVerbs 按动作取中英文动词与风险说明。
var controlVerbs = map[string][2]string{"start": {"启动", "Start"}, "stop": {"停止", "Stop"}, "restart": {"重启", "Restart"}}
var controlRisks = map[string][2][]string{
	"start":   {{"启动服务会运行该服务的程序，可能改变系统状态"}, {"Starting the service runs its program, which may change system state"}},
	"stop":    {{"停止后依赖该服务的功能可能中断"}, {"Features that depend on this service may stop"}},
	"restart": {{"重启会先停止再启动服务，期间服务不可用"}, {"The service is unavailable while it stops and starts again"}},
}

func planControl(prefix string, in ServiceControlInput, raw json.RawMessage) (rsvc.WritePlan, error) {
	row, err := decodeServicePrecheck(raw)
	if err != nil {
		return rsvc.WritePlan{}, err
	}
	if protectedServiceNames[strings.ToLower(row.Name)] && in.Action != "start" {
		return rsvc.WritePlan{}, errs.New(CodeServiceProtected, "这是受保护的服务，不能停止或重启（远程管理依赖它）")
	}
	if in.Action != "stop" && isDisabledMode(row.StartMode) {
		return rsvc.WritePlan{}, errs.New(CodeServiceDisabled, "服务已禁用，不能启动；请先修改启动类型")
	}
	if in.Action != "start" && len(row.Dependents) > 0 {
		return rsvc.WritePlan{}, errs.New(CodeServiceDependents, "仍有运行中的依赖服务；停止或重启不会强制停止它们").WithHint("运行中的依赖服务：" + strings.Join(row.Dependents, "、"))
	}
	verb, risks := controlVerbs[in.Action], controlRisks[in.Action]
	return rsvc.WritePlan{
		Script:    prefix + serviceControlScript,
		Summary:   fmt.Sprintf("%s服务 %s（%s）", verb[0], row.Name, row.DisplayName),
		SummaryEN: fmt.Sprintf("%s service %s (%s)", verb[1], row.Name, row.DisplayName),
		Risks:     risks[0], RisksEN: risks[1],
		Targets:   []string{row.Name},
		Detail:    map[string]any{"service": row.Name, "action": in.Action, "state_before": row.State, "start_mode": normalizeStartMode(row.StartMode)},
		Interpret: interpretService,
	}, nil
}

func planStartType(prefix string, in ServiceStartTypeInput, raw json.RawMessage) (rsvc.WritePlan, error) {
	row, err := decodeServicePrecheck(raw)
	if err != nil {
		return rsvc.WritePlan{}, err
	}
	if protectedServiceNames[strings.ToLower(row.Name)] {
		return rsvc.WritePlan{}, errs.New(CodeServiceProtected, "这是受保护的服务，不能修改启动类型（远程管理依赖它）")
	}
	before := normalizeStartMode(row.StartMode)
	if strings.EqualFold(before, "Boot") || strings.EqualFold(before, "System") {
		return rsvc.WritePlan{}, errs.New(CodeServiceStartTypeLocked, "系统驱动的启动类型由系统管理，不能在这里修改")
	}
	risks := []string{"修改会写入服务配置，影响之后的每次开机与启动"}
	risksEN := []string{"The change is written to the service configuration and affects every later boot and start"}
	switch in.StartType {
	case "disabled":
		risks = append(risks, "改为禁用后，该服务将无法启动，依赖它的功能可能失效")
		risksEN = append(risksEN, "Once disabled, the service cannot start and features that depend on it may stop working")
	case "automatic":
		risks = append(risks, "改为自动后，服务会随系统开机启动，占用资源")
		risksEN = append(risksEN, "Once automatic, the service starts with the system and uses resources at boot")
	}
	return rsvc.WritePlan{
		Script:    prefix + serviceStartTypeScript,
		Summary:   fmt.Sprintf("修改服务 %s（%s）的启动类型：%s → %s", row.Name, row.DisplayName, before, in.StartType),
		SummaryEN: fmt.Sprintf("Change start type of service %s (%s): %s → %s", row.Name, row.DisplayName, before, in.StartType),
		Risks:     risks, RisksEN: risksEN,
		Targets: []string{row.Name},
		Detail:  map[string]any{"service": row.Name, "start_type_before": before, "start_type": in.StartType},
		Interpret: func(out json.RawMessage) (map[string]any, error) {
			var r struct {
				Result    string  `json:"result"`
				StartMode *string `json:"startMode"`
			}
			if err := json.Unmarshal(out, &r); err != nil {
				return nil, errs.Wrap(rsvc.CodeFailed, "修改启动类型的结果无法解析", err)
			}
			detail := map[string]any{"result": r.Result}
			if r.StartMode != nil {
				detail["start_type_after"] = normalizeStartMode(*r.StartMode)
			}
			switch r.Result {
			case "ok":
				return detail, nil
			case "notFound":
				return detail, errs.New(CodeServiceNotFound, "服务在确认后已不存在")
			case "denied":
				return detail, errs.New(CodeServiceAccessDenied, "没有权限修改该服务的启动类型")
			default:
				return detail, errs.New(rsvc.CodeFailed, "修改启动类型失败").WithHint("重新载入服务列表核对启动类型")
			}
		},
	}, nil
}

// interpretService 解释服务启停的写脚本结果。超时指状态迁移在 30 秒内未达到目标（服务可能仍在过渡状态）。
// dependentsRunning 指脚本在停止前发现运行中的依赖服务（它们可能是确认后才启动的）：脚本没有停止或启动任何服务。
func interpretService(out json.RawMessage) (map[string]any, error) {
	var r struct {
		Result string  `json:"result"`
		State  *string `json:"state"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, errs.Wrap(rsvc.CodeFailed, "服务操作的结果无法解析", err)
	}
	detail := map[string]any{"result": r.Result, "state_after": r.State}
	switch r.Result {
	case "ok":
		return detail, nil
	case "notFound":
		return detail, errs.New(CodeServiceNotFound, "服务在确认后已不存在")
	case "dependentsRunning":
		return detail, errs.New(CodeServiceDependents, "确认后出现了运行中的依赖服务；没有停止或启动任何服务").WithHint("重新载入服务列表查看依赖关系后再操作")
	case "timeout":
		return detail, errs.New(CodeServiceTimeout, "服务状态在 30 秒内没有达到目标状态，请重新载入服务列表核对")
	case "denied":
		return detail, errs.New(CodeServiceAccessDenied, "没有权限控制该服务")
	default:
		return detail, errs.New(rsvc.CodeFailed, "服务操作失败").WithHint("重新载入服务列表核对状态")
	}
}
