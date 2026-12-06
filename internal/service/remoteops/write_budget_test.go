package remoteops

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/winrm"
	"github.com/tzf1003/touchad/internal/service/errs"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
)

// budgetCharClass 是参数名的一种字符形态。UTF-8 字节数与 JSON 转义后的字节数不同，对参数预算的压力也不同。
type budgetCharClass struct {
	label string
	unit  string
}

var budgetCharClasses = []budgetCharClass{
	{"ASCII", "a"},
	{"CJK（3 字节）", "あ"},
	{"emoji（4 字节）", "😀"},
	{"JSON 转义（<，6 字节）", "<"},
}

// arrayCommandLine 复现 winrm.Client.QueryJSONArray 的命令包装；depth 与 rsvc 的 writeDepth（4）一致。
func arrayCommandLine(script string) string {
	return "ConvertTo-Json -InputObject @(& {" + script + "\n}) -Compress -Depth 4"
}

// assertScriptsFit 断言参数经 ParamsScript 之后，预检脚本与写脚本都能被 winrm 编码进命令行上限。
// 超过预算的参数由 ParamsScript 以 ErrParamsTooLong 拒绝，不进入编码；拒绝路径由 TestWriteOverBudgetParamsRefusedBeforeAnyContact 覆盖。
func assertScriptsFit(t *testing.T, label string, params any, precheck, write string) {
	t.Helper()
	prefix, err := rsvc.ParamsScript(params)
	if errors.Is(err, rsvc.ErrParamsTooLong) {
		return
	}
	if err != nil {
		t.Fatalf("%s：参数编码失败：%v", label, err)
	}
	if _, err := winrm.EncodePowerShell(arrayCommandLine(prefix + precheck)); err != nil {
		t.Fatalf("%s：预检脚本超过命令行上限：%v", label, err)
	}
	if _, err := winrm.EncodePowerShell(prefix + write); err != nil {
		t.Fatalf("%s：写脚本超过命令行上限：%v", label, err)
	}
}

// TestWriteScriptsFitCommandLineWithinBudget 穷举每种字符形态与每个允许的长度（进程名 1–260，服务名 1–256）。
// 每个通过预算的参数，预检脚本与全部写脚本都必须能被 winrm 编码进命令行上限；否则发送时才失败，而且会被误报为
// remote.state_unknown（确认之后、远端其实什么都没执行）。
func TestWriteScriptsFitCommandLineWithinBudget(t *testing.T) {
	for _, cl := range budgetCharClasses {
		for n := 1; n <= 260; n++ {
			assertScriptsFit(t, cl.label+" 进程名 "+strconv.Itoa(n),
				killParams{PID: math.MaxUint32, Name: strings.Repeat(cl.unit, n), StartedAt: writeStartedAt},
				killPrecheckScript, killWriteScript)
		}
		for n := 1; n <= 256; n++ {
			name := strings.Repeat(cl.unit, n)
			for _, action := range []string{"start", "stop", "restart"} {
				assertScriptsFit(t, cl.label+" 服务名 "+strconv.Itoa(n)+" 动作 "+action,
					serviceParams{Name: name, Action: action}, servicePrecheckScript, serviceControlScript)
			}
			for _, st := range []string{"automatic", "manual", "disabled"} {
				assertScriptsFit(t, cl.label+" 服务名 "+strconv.Itoa(n)+" 启动类型 "+st,
					serviceParams{Name: name, StartType: st}, servicePrecheckScript, serviceStartTypeScript)
			}
		}
	}
}

// TestWriteBudgetAcceptsLegitimateMaxNames 锁定预算不过度收紧：规格允许的最长常见名字（进程名 260、服务名 256，
// ASCII 与 CJK）必须通过预算。
func TestWriteBudgetAcceptsLegitimateMaxNames(t *testing.T) {
	cases := []struct {
		label  string
		params any
	}{
		{"进程名 260 个 ASCII", killParams{PID: math.MaxUint32, Name: strings.Repeat("a", 260), StartedAt: writeStartedAt}},
		{"进程名 260 个 CJK", killParams{PID: math.MaxUint32, Name: strings.Repeat("あ", 260), StartedAt: writeStartedAt}},
		{"服务名 256 个 ASCII", serviceParams{Name: strings.Repeat("s", 256), Action: "restart"}},
		{"服务名 256 个 CJK", serviceParams{Name: strings.Repeat("服", 256), StartType: "automatic"}},
	}
	for _, c := range cases {
		if _, err := rsvc.ParamsScript(c.params); err != nil {
			t.Fatalf("%s 被预算拒绝：%v", c.label, err)
		}
	}
}

// TestWriteOverBudgetParamsRefusedBeforeAnyContact 超过预算的参数在任何远程接触之前被拒绝：返回 invalid_argument，
// 写一条拒绝审计，后端（预检与写脚本）一次都不调用。
func TestWriteOverBudgetParamsRefusedBeforeAnyContact(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	cases := []struct {
		name   string
		action string
		call   func(asset string) error
	}{
		{"进程名为 260 个 < 字符（JSON 转义后超预算）", access.ActRemoteProcessKill, func(a string) error {
			return e.svc.KillProcess(ctx, actor, KillProcessInput{AssetID: a, PID: 1234, Name: strings.Repeat("<", 260), StartedAt: writeStartedAt})
		}},
		{"服务名为 256 个 emoji，执行启停", access.ActRemoteServiceControl, func(a string) error {
			return e.svc.ControlService(ctx, actor, ServiceControlInput{AssetID: a, Name: strings.Repeat("😀", 256), Action: "restart"})
		}},
		{"服务名为 256 个 emoji，修改启动类型", access.ActRemoteServiceStartType, func(a string) error {
			return e.svc.SetServiceStartType(ctx, actor, ServiceStartTypeInput{AssetID: a, Name: strings.Repeat("😀", 256), StartType: "manual"})
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assertCode(t, c.call(e.winDev), errs.CodeInvalidArgument)
			if e.win.calls != 0 {
				t.Fatalf("超预算参数不应到达后端：后端调用 %d 次", e.win.calls)
			}
			if n := e.denied(t, c.action, e.winDev); n != 1 {
				t.Fatalf("超预算拒绝应写入 1 条拒绝审计，实际 %d 条", n)
			}
		})
	}
}
