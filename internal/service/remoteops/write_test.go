package remoteops

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/errs"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
)

const (
	writeStartedAt = "2026-12-06T10:00:00.0000000Z"
	codeReadOnly   = "access.read_only"
	jsonPipeSuffix = "| ConvertTo-Json -Compress"
	// serviceNameForbiddenProbe 列出服务名里每一个必须在本地被拒绝的字符（通配符、引号与命令分隔符）。
	serviceNameForbiddenProbe = "*?[]'\"`$;|&<>/\\"
)

var paramsBlob = regexp.MustCompile(`FromBase64String\('([A-Za-z0-9+/=]+)'\)`)

// lastWrite 返回门面最近一次交给后端的写请求；调用方应先确认请求已经到达后端。
func lastWrite(t *testing.T, e *env) rsvc.WriteSpec {
	t.Helper()
	if len(e.win.writes) == 0 {
		t.Fatal("写请求没有到达后端")
	}
	return e.win.writes[len(e.win.writes)-1]
}

// rowsJSON 把预检行编码成后端返回的 JSON 数组，供计划函数解析。
func rowsJSON(t *testing.T, rows ...any) json.RawMessage {
	t.Helper()
	if len(rows) == 0 {
		return json.RawMessage("[]")
	}
	b, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func strp(s string) *string { return &s }

// decodeParams 取出脚本里的 Base64 参数块并解码成 JSON 对象。
func decodeParams(t *testing.T, script string) map[string]any {
	t.Helper()
	m := paramsBlob.FindStringSubmatch(script)
	if m == nil {
		t.Fatal("脚本里没有 Base64 参数块")
	}
	raw, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// planOf 用给定的预检结果生成计划，并断言写脚本以 JSON 管道结尾（适配 QueryJSON 的单对象解析）。
func planOf(t *testing.T, ws rsvc.WriteSpec, rows json.RawMessage) (rsvc.WritePlan, error) {
	t.Helper()
	p, err := ws.Plan(rows)
	if err == nil && !strings.HasSuffix(strings.TrimSpace(p.Script), jsonPipeSuffix) {
		t.Fatalf("写脚本未以 %q 结尾", jsonPipeSuffix)
	}
	return p, err
}

// 输入校验在任何后端调用之前拒绝，返回 errs.CodeInvalidArgument。
func TestWriteInputValidationRefusedBeforeAnyBackend(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	long := strings.Repeat("a", 261)
	okKill := KillProcessInput{PID: 1234, Name: "notepad.exe", StartedAt: writeStartedAt}
	cases := []struct {
		name string
		call func(asset string) error
	}{
		{"进程 ID 为 0", func(a string) error {
			in := okKill
			in.AssetID, in.PID = a, 0
			return e.svc.KillProcess(ctx, actor, in)
		}},
		{"进程 ID 超出 32 位无符号范围", func(a string) error {
			in := okKill
			in.AssetID, in.PID = a, int(math.MaxUint32)+1
			return e.svc.KillProcess(ctx, actor, in)
		}},
		{"进程名为空", func(a string) error {
			in := okKill
			in.AssetID, in.Name = a, ""
			return e.svc.KillProcess(ctx, actor, in)
		}},
		{"进程名含控制字符", func(a string) error {
			in := okKill
			in.AssetID, in.Name = a, "note\x07pad.exe"
			return e.svc.KillProcess(ctx, actor, in)
		}},
		{"进程名超过 260 个字符", func(a string) error {
			in := okKill
			in.AssetID, in.Name = a, long
			return e.svc.KillProcess(ctx, actor, in)
		}},
		{"启动时间缺失", func(a string) error {
			in := okKill
			in.AssetID, in.StartedAt = a, ""
			return e.svc.KillProcess(ctx, actor, in)
		}},
		{"启动时间格式不对", func(a string) error {
			in := okKill
			in.AssetID, in.StartedAt = a, "2026-12-06 10:00:00"
			return e.svc.KillProcess(ctx, actor, in)
		}},
		{"服务名为空", func(a string) error {
			return e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: a, Name: "", Action: "stop"})
		}},
		{"服务名超过 256 个字符", func(a string) error {
			return e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: a, Name: strings.Repeat("s", 257), Action: "stop"})
		}},
		{"服务名含控制字符", func(a string) error {
			return e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: a, Name: "Spool\x00er", Action: "stop"})
		}},
		{"服务操作无效", func(a string) error {
			return e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: a, Name: "Spooler", Action: "pause"})
		}},
		{"启动类型无效", func(a string) error {
			return e.svc.SetServiceStartType(ctx, actor, ServiceStartTypeInput{AssetID: a, Name: "Spooler", StartType: "delayed"})
		}},
		{"启动类型 boot 不是可选值", func(a string) error {
			return e.svc.SetServiceStartType(ctx, actor, ServiceStartTypeInput{AssetID: a, Name: "Spooler", StartType: "boot"})
		}},
	}
	for _, r := range serviceNameForbiddenProbe {
		cases = append(cases, struct {
			name string
			call func(asset string) error
		}{"服务名含字符 " + string(r), func(a string) error {
			return e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: a, Name: "Spooler" + string(r), Action: "stop"})
		}})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assertCode(t, c.call(e.winDev), errs.CodeInvalidArgument)
			if e.win.calls != 0 {
				t.Fatalf("输入无效时后端被调用 %d 次", e.win.calls)
			}
		})
	}
}

// 只读模式先于资产查找与远端连接拒绝：越界资产也只报只读。
func TestWriteReadOnlyRefusedBeforeLookupOrContact(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	stray := e.seed(t, "stray.lab.test", "10.0.0.30", false)
	if err := e.g.SetReadOnly(ctx, actor, true); err != nil {
		t.Fatal(err)
	}
	assertCode(t, e.svc.KillProcess(ctx, actor, KillProcessInput{AssetID: stray, PID: 1234, Name: "notepad.exe", StartedAt: writeStartedAt}), codeReadOnly)
	assertCode(t, e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: stray, Name: "Spooler", Action: "restart"}), codeReadOnly)
	assertCode(t, e.svc.SetServiceStartType(ctx, actor, ServiceStartTypeInput{AssetID: stray, Name: "Spooler", StartType: "manual"}), codeReadOnly)
	if e.win.calls != 0 || e.ssh.connects != 0 {
		t.Fatalf("只读模式下后端被调用: win=%d ssh=%d", e.win.calls, e.ssh.connects)
	}
}

// 越界资产与 SSH 设备：三种写操作都在后端调用之前拒绝，并各写一条拒绝审计。
func TestWriteRefusedBeforeBackendForStrayAndSSHDevices(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	stray := e.seed(t, "stray2.lab.test", "10.0.0.32", false)
	writes := []struct {
		action string
		call   func(asset string) error
	}{
		{access.ActRemoteProcessKill, func(a string) error {
			return e.svc.KillProcess(ctx, actor, KillProcessInput{AssetID: a, PID: 1234, Name: "notepad.exe", StartedAt: writeStartedAt})
		}},
		{access.ActRemoteServiceControl, func(a string) error {
			return e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: a, Name: "Spooler", Action: "restart"})
		}},
		{access.ActRemoteServiceStartType, func(a string) error {
			return e.svc.SetServiceStartType(ctx, actor, ServiceStartTypeInput{AssetID: a, Name: "Spooler", StartType: "manual"})
		}},
	}
	for _, w := range writes {
		assertCode(t, w.call(stray), access.CodeOutOfScope)
		if n := e.denied(t, w.action, stray); n != 1 {
			t.Fatalf("%s 越界：拒绝审计 = %d 条，想要 1 条", w.action, n)
		}
		assertCode(t, w.call(e.sshDev), rsvc.CodeUnsupported)
		if n := e.denied(t, w.action, e.sshDev); n != 1 {
			t.Fatalf("%s 在 SSH 设备上：拒绝审计 = %d 条，想要 1 条", w.action, n)
		}
	}
	if e.win.calls != 0 || e.ssh.connects != 0 {
		t.Fatalf("越界或 SSH 设备上后端被调用: win=%d ssh=%d", e.win.calls, e.ssh.connects)
	}
}

// 参数只以 Base64 数据进入脚本：原始名称不出现在脚本文本里，解码后的 JSON 才携带它。
func TestWriteParamsTravelAsBase64DataOnly(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	hostile := "x';CANARY31;#.exe"
	if err := e.svc.KillProcess(ctx, actor, KillProcessInput{AssetID: e.winDev, PID: 1234, Name: hostile, StartedAt: writeStartedAt}); err != nil {
		t.Fatal(err)
	}
	ws := lastWrite(t, e)
	if strings.Contains(ws.Precheck, "CANARY31") {
		t.Fatal("原始进程名不得出现在预检脚本文本中")
	}
	if got := decodeParams(t, ws.Precheck); got["name"] != hostile || got["pid"] != float64(1234) {
		t.Fatalf("解码后的进程参数 = %v", got)
	}
	if err := e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: e.winDev, Name: "Spooler", Action: "restart"}); err != nil {
		t.Fatal(err)
	}
	ws = lastWrite(t, e)
	if got := decodeParams(t, ws.Precheck); got["name"] != "Spooler" || got["action"] != "restart" {
		t.Fatalf("解码后的服务参数 = %v", got)
	}
}

// 结束进程：身份三元组不符、受保护进程都在确认框之前拒绝；通过的计划带中英文摘要。
func TestKillPlanRefusesChangedOrProtectedBeforeConfirm(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	same := killPrecheck{Found: true, Name: "notepad.exe", StartedAt: strp(writeStartedAt)}
	cases := []struct {
		name string
		pid  int
		proc string
		rows json.RawMessage
		code string // 空表示计划应当通过
	}{
		{"进程已退出（无行）", 1234, "notepad.exe", rowsJSON(t), CodeProcessChanged},
		{"进程未找到", 1234, "notepad.exe", rowsJSON(t, killPrecheck{Found: false}), CodeProcessChanged},
		{"PID 已被复用（启动时间不符）", 1234, "notepad.exe", rowsJSON(t, killPrecheck{Found: true, Name: "notepad.exe", StartedAt: strp("2026-12-06T09:00:00.0000000Z")}), CodeProcessChanged},
		{"进程名不符", 1234, "notepad.exe", rowsJSON(t, killPrecheck{Found: true, Name: "calc.exe", StartedAt: strp(writeStartedAt)}), CodeProcessChanged},
		{"同一 PID 命中两行", 1234, "notepad.exe", rowsJSON(t, same, same), CodeProcessChanged},
		{"受保护进程 wsmprovhost.exe", 1234, "wsmprovhost.exe", rowsJSON(t, killPrecheck{Found: true, Name: "wsmprovhost.exe", StartedAt: strp(writeStartedAt)}), CodeProcessProtected},
		{"受保护的 PID 4", 4, "System", rowsJSON(t, killPrecheck{Found: true, Name: "System", StartedAt: strp(writeStartedAt)}), CodeProcessProtected},
		{"进程名大小写不同仍是同一进程", 1234, "notepad.exe", rowsJSON(t, killPrecheck{Found: true, Name: "NOTEPAD.EXE", StartedAt: strp(writeStartedAt)}), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := e.svc.KillProcess(ctx, actor, KillProcessInput{AssetID: e.winDev, PID: c.pid, Name: c.proc, StartedAt: writeStartedAt}); err != nil {
				t.Fatal(err)
			}
			p, err := planOf(t, lastWrite(t, e), c.rows)
			if c.code != "" {
				assertCode(t, err, c.code)
				return
			}
			if err != nil {
				t.Fatalf("计划应当通过，got %v", err)
			}
			if p.Summary != "结束进程 notepad.exe（PID 1234）" || p.SummaryEN != "End process notepad.exe (PID 1234)" {
				t.Fatalf("摘要 = %q / %q", p.Summary, p.SummaryEN)
			}
		})
	}
}

// 结束进程的结果解释：只有 ok 视为成功，其余各映射到对应的错误码。
func TestKillInterpretMapsResults(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.svc.KillProcess(ctx, actor, KillProcessInput{AssetID: e.winDev, PID: 1234, Name: "notepad.exe", StartedAt: writeStartedAt}); err != nil {
		t.Fatal(err)
	}
	p, err := planOf(t, lastWrite(t, e), rowsJSON(t, killPrecheck{Found: true, Name: "notepad.exe", StartedAt: strp(writeStartedAt)}))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		result, code string
	}{
		{"ok", ""},
		{"changed", CodeProcessChanged},
		{"denied", CodeProcessAccessDenied},
		{"failed", rsvc.CodeFailed},
	}
	for _, c := range cases {
		t.Run(c.result, func(t *testing.T) {
			detail, err := p.Interpret(json.RawMessage(`{"result":"` + c.result + `","returnValue":null}`))
			if detail["result"] != c.result {
				t.Fatalf("结果审计缺少原始结果: %v", detail)
			}
			if c.code == "" {
				if err != nil {
					t.Fatalf("ok 不应报错: %v", err)
				}
				return
			}
			assertCode(t, err, c.code)
		})
	}
}

// 服务启停：受保护服务不能停止或重启（启动不拦）；禁用服务不能启动或重启；仍有运行中依赖时停止与重启都拒绝。
func TestControlPlanRefusesBeforeConfirm(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	svc := func(name, state, mode string, deps ...string) servicePrecheck {
		return servicePrecheck{Found: true, Name: name, DisplayName: "测试服务", State: state, StartMode: mode, Dependents: deps}
	}
	cases := []struct {
		name, action, service string
		rows                  json.RawMessage
		code                  string
	}{
		{"服务不存在", "restart", "Spooler", rowsJSON(t), CodeServiceNotFound},
		{"服务名不唯一（两行）", "restart", "Spooler", rowsJSON(t, svc("Spooler", "Running", "Auto"), svc("Spooler", "Running", "Auto")), CodeServiceNotFound},
		{"停止受保护服务 WinRM", "stop", "WinRM", rowsJSON(t, svc("WinRM", "Running", "Auto")), CodeServiceProtected},
		{"重启受保护服务 sshd", "restart", "sshd", rowsJSON(t, svc("sshd", "Running", "Auto")), CodeServiceProtected},
		{"启动受保护服务不拦截", "start", "WinRM", rowsJSON(t, svc("WinRM", "Stopped", "Auto")), ""},
		{"启动已禁用服务", "start", "Spooler", rowsJSON(t, svc("Spooler", "Stopped", "Disabled")), CodeServiceDisabled},
		{"重启已禁用服务", "restart", "Spooler", rowsJSON(t, svc("Spooler", "Stopped", "Disabled")), CodeServiceDisabled},
		{"停止已禁用服务允许", "stop", "Spooler", rowsJSON(t, svc("Spooler", "Running", "Disabled")), ""},
		{"停止时仍有运行中依赖", "stop", "Spooler", rowsJSON(t, svc("Spooler", "Running", "Auto", "Dep1")), CodeServiceDependents},
		{"重启时仍有运行中依赖", "restart", "Spooler", rowsJSON(t, svc("Spooler", "Running", "Auto", "Dep1")), CodeServiceDependents},
		{"启动不受依赖限制", "start", "Spooler", rowsJSON(t, svc("Spooler", "Stopped", "Auto", "Dep1")), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: e.winDev, Name: c.service, Action: c.action}); err != nil {
				t.Fatal(err)
			}
			_, err := planOf(t, lastWrite(t, e), c.rows)
			if c.code == "" {
				if err != nil {
					t.Fatalf("计划应当通过，got %v", err)
				}
				return
			}
			assertCode(t, err, c.code)
		})
	}
}

// 服务启停的结果解释：超时、服务已不存在、无权限与其它失败各自映射；ok 视为成功。
func TestControlInterpretMapsResults(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: e.winDev, Name: "Spooler", Action: "start"}); err != nil {
		t.Fatal(err)
	}
	p, err := planOf(t, lastWrite(t, e), rowsJSON(t, servicePrecheck{Found: true, Name: "Spooler", DisplayName: "测试服务", State: "Stopped", StartMode: "Auto"}))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		result, code string
	}{
		{"ok", ""},
		{"notFound", CodeServiceNotFound},
		{"timeout", CodeServiceTimeout},
		{"denied", CodeServiceAccessDenied},
		{"dependentsRunning", CodeServiceDependents},
		{"failed", rsvc.CodeFailed},
	}
	for _, c := range cases {
		t.Run(c.result, func(t *testing.T) {
			detail, err := p.Interpret(json.RawMessage(`{"result":"` + c.result + `","state":"Running"}`))
			if detail["result"] != c.result {
				t.Fatalf("结果审计缺少原始结果: %v", detail)
			}
			if c.code == "" {
				if err != nil {
					t.Fatalf("ok 不应报错: %v", err)
				}
				return
			}
			assertCode(t, err, c.code)
		})
	}
}

// 确认后依赖服务才启动（预检时没有运行中的依赖）：写脚本在停止前重查并返回 dependentsRunning，停止与重启都必须映射为
// remote.service_dependents；提示引导重新核对依赖关系，审计记下确认后的服务状态，文案说明没有停止或启动任何服务。
func TestControlInterpretDependentsStartedAfterConfirm(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	for _, action := range []string{"stop", "restart"} {
		t.Run(action, func(t *testing.T) {
			if err := e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: e.winDev, Name: "Spooler", Action: action}); err != nil {
				t.Fatal(err)
			}
			p, err := planOf(t, lastWrite(t, e), rowsJSON(t, servicePrecheck{Found: true, Name: "Spooler", DisplayName: "测试服务", State: "Running", StartMode: "Auto"}))
			if err != nil {
				t.Fatal(err)
			}
			detail, err := p.Interpret(json.RawMessage(`{"result":"dependentsRunning","state":"Running"}`))
			assertCode(t, err, CodeServiceDependents)
			var ee *errs.Error
			if !errors.As(err, &ee) || !strings.Contains(ee.Hint, "重新载入服务列表") {
				t.Fatalf("提示应引导重新核对依赖关系，got %v", err)
			}
			if !strings.Contains(ee.Message, "没有停止或启动任何服务") {
				t.Fatalf("错误文案应说明没有停止或启动任何服务: %q", ee.Message)
			}
			if detail["result"] != "dependentsRunning" {
				t.Fatalf("审计缺少原始结果: %v", detail)
			}
			if st, _ := detail["state_after"].(*string); st == nil || *st != "Running" {
				t.Fatalf("审计应记下确认后的服务状态: %v", detail)
			}
		})
	}
}

// 修改启动类型：受保护服务与系统驱动（Boot、System）的启动类型不能改；普通服务通过并记录改前改后。
func TestSetStartTypePlanRefusesBeforeConfirm(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	svc := func(name, mode string) servicePrecheck {
		return servicePrecheck{Found: true, Name: name, DisplayName: "测试服务", State: "Running", StartMode: mode}
	}
	cases := []struct {
		name, service, startType string
		rows                     json.RawMessage
		code                     string
	}{
		{"受保护服务 WinRM", "WinRM", "manual", rowsJSON(t, svc("WinRM", "Auto")), CodeServiceProtected},
		{"Boot 驱动不可改", "kbdclass", "manual", rowsJSON(t, svc("kbdclass", "Boot")), CodeServiceStartTypeLocked},
		{"System 驱动不可改", "tcpip", "disabled", rowsJSON(t, svc("tcpip", "System")), CodeServiceStartTypeLocked},
		{"普通服务自动改手动", "Spooler", "manual", rowsJSON(t, svc("Spooler", "Auto")), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := e.svc.SetServiceStartType(ctx, actor, ServiceStartTypeInput{AssetID: e.winDev, Name: c.service, StartType: c.startType}); err != nil {
				t.Fatal(err)
			}
			p, err := planOf(t, lastWrite(t, e), c.rows)
			if c.code != "" {
				assertCode(t, err, c.code)
				return
			}
			if err != nil {
				t.Fatalf("计划应当通过，got %v", err)
			}
			if p.Detail["start_type_before"] != "automatic" || p.Detail["start_type"] != c.startType {
				t.Fatalf("计划的改前改后不对: %v", p.Detail)
			}
		})
	}
}

// 修改启动类型的结果解释：ok 时记录改后的启动类型；其余各自映射。
func TestSetStartTypeInterpretMapsResults(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.svc.SetServiceStartType(ctx, actor, ServiceStartTypeInput{AssetID: e.winDev, Name: "Spooler", StartType: "manual"}); err != nil {
		t.Fatal(err)
	}
	p, err := planOf(t, lastWrite(t, e), rowsJSON(t, servicePrecheck{Found: true, Name: "Spooler", DisplayName: "测试服务", State: "Running", StartMode: "Auto"}))
	if err != nil {
		t.Fatal(err)
	}
	detail, err := p.Interpret(json.RawMessage(`{"result":"ok","startMode":"Manual"}`))
	if err != nil {
		t.Fatalf("ok 不应报错: %v", err)
	}
	if detail["start_type_after"] != "manual" {
		t.Fatalf("改后启动类型 = %v，想要 manual", detail["start_type_after"])
	}
	cases := []struct {
		result, code string
	}{
		{"notFound", CodeServiceNotFound},
		{"denied", CodeServiceAccessDenied},
		{"failed", rsvc.CodeFailed},
	}
	for _, c := range cases {
		t.Run(c.result, func(t *testing.T) {
			_, err := p.Interpret(json.RawMessage(`{"result":"` + c.result + `"}`))
			assertCode(t, err, c.code)
		})
	}
}

// 动作已生效但结果审计写入失败：门面原样返回 *access.AuditOutcomeError，由 IPC 层映射为 auditIncomplete。
func TestWriteAuditOutcomeErrorIsNotSwallowedByFacade(t *testing.T) {
	e := setup(t)
	e.win.writeErr = &access.AuditOutcomeError{Cause: errors.New("disk full")}
	err := e.svc.KillProcess(context.Background(), actor, KillProcessInput{AssetID: e.winDev, PID: 1234, Name: "notepad.exe", StartedAt: writeStartedAt})
	var aoe *access.AuditOutcomeError
	if !errors.As(err, &aoe) {
		t.Fatalf("门面应原样返回 *access.AuditOutcomeError，got %v", err)
	}
}
