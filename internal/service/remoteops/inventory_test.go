package remoteops

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
)

// 进程与服务列表（#31）：行映射、脱敏、受保护标记、启动类型规范化、SSH 拒绝。

func TestProcessesMapsRowsMasksCommandLineAndFlagsProtected(t *testing.T) {
	e := setup(t)
	e.win.rows = `[
	 {"pid":4,"name":"System","user":null,"cpuSeconds":0,"workingSetBytes":0,"startedAt":null,"commandLine":null},
	 {"pid":700,"name":"lsass.exe","user":"NT AUTHORITY\\SYSTEM","cpuSeconds":1.5,"workingSetBytes":1024,"startedAt":"2026-12-01T08:00:00.0000000Z","commandLine":"C:\\Windows\\system32\\lsass.exe"},
	 {"pid":1234,"name":"svc.exe","user":"WL\\alice","cpuSeconds":2,"workingSetBytes":2048,"startedAt":null,"commandLine":"svc.exe --password CANARY-31 --port 5985"},
	 {"pid":88,"name":"SVCHOST.EXE","user":null,"cpuSeconds":0,"workingSetBytes":0,"startedAt":null,"commandLine":null}
	]`

	got, err := e.svc.Processes(context.Background(), actor, e.winDev, "cred-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 4 {
		t.Fatalf("items = %d，想要 4", len(got.Items))
	}
	system := got.Items[0]
	if !system.Protected || system.User != nil || system.CommandLine != nil || system.CommandLineAvailable {
		t.Fatalf("System 进程 = %+v：应受保护，属主与命令行为空且不可用", system)
	}
	lsass := got.Items[1]
	if !lsass.Protected || lsass.User == nil || *lsass.User != `NT AUTHORITY\SYSTEM` || !lsass.CommandLineAvailable {
		t.Fatalf("lsass.exe 进程 = %+v：应受保护，保留属主，命令行可用", lsass)
	}
	svc := got.Items[2]
	if svc.Protected {
		t.Fatalf("svc.exe 不应受保护: %+v", svc)
	}
	if svc.CommandLine == nil || *svc.CommandLine != "svc.exe --password *** --port 5985" {
		t.Fatalf("命令行 = %v，想要脱敏后的 %q", svc.CommandLine, "svc.exe --password *** --port 5985")
	}
	if got.Items[3].Name != "SVCHOST.EXE" || !got.Items[3].Protected {
		t.Fatalf("大小写不同的 SVCHOST.EXE 仍应受保护: %+v", got.Items[3])
	}
	body, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "CANARY-31") {
		t.Fatalf("查询结果泄露了命令行中的口令: %s", body)
	}
	if !e.win.last.ReadOnly || !e.win.last.Spec.PowerShell || e.win.last.CredentialID != "cred-1" {
		t.Fatalf("查询请求 = %+v，想要只读 PowerShell 且带凭据", e.win.last)
	}
}

// 没有进程时列表为 []（不是 null），界面按数组渲染。
func TestProcessesEmptyListIsArrayNotNull(t *testing.T) {
	e := setup(t)
	e.win.rows = `[]`
	got, err := e.svc.Processes(context.Background(), actor, e.winDev, "")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(got)
	if !strings.Contains(string(body), `"items":[]`) {
		t.Fatalf("空列表应序列化为 items:[]，实际 %s", body)
	}
}

func TestServicesNormalizeStartModeAndFlagProtected(t *testing.T) {
	e := setup(t)
	e.win.rows = `[
	 {"name":"WinRM","displayName":"Windows Remote Management (WS-Management)","state":"Running","startMode":"Auto","delayedAutoStart":false,"runAs":"LocalSystem"},
	 {"name":"Spooler","displayName":"打印后台处理程序","state":"Running","startMode":"Auto","delayedAutoStart":true,"runAs":"LocalSystem"},
	 {"name":"Foo","displayName":"Foo","state":"Stopped","startMode":"Manual","delayedAutoStart":false,"runAs":null},
	 {"name":"Bar","displayName":"Bar","state":"Stopped","startMode":"Disabled","delayedAutoStart":false,"runAs":null},
	 {"name":"Baz","displayName":"Baz","state":"Running","startMode":"Boot","delayedAutoStart":false,"runAs":null},
	 {"name":"sshd","displayName":"OpenSSH SSH Server","state":"Running","startMode":"Automatic","delayedAutoStart":false,"runAs":"LocalSystem"}
	]`

	got, err := e.svc.Services(context.Background(), actor, e.winDev, "cred-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 6 {
		t.Fatalf("items = %d，想要 6", len(got.Items))
	}
	wantTypes := []string{"automatic", "automatic", "manual", "disabled", "Boot", "automatic"}
	for i, want := range wantTypes {
		if got.Items[i].StartType != want {
			t.Fatalf("%s 的启动类型 = %q，想要 %q", got.Items[i].Name, got.Items[i].StartType, want)
		}
	}
	if !got.Items[0].Protected || got.Items[1].Protected || got.Items[4].Protected {
		t.Fatalf("受保护标记不对: WinRM=%v Spooler=%v Baz=%v", got.Items[0].Protected, got.Items[1].Protected, got.Items[4].Protected)
	}
	if !got.Items[5].Protected {
		t.Fatalf("小写的 sshd 仍应受保护: %+v", got.Items[5])
	}
	if !got.Items[1].DelayedAutoStart || got.Items[1].DisplayName != "打印后台处理程序" {
		t.Fatalf("延迟自动启动或中文显示名丢失: %+v", got.Items[1])
	}
}

// SSH 设备没有进程与服务查询：在拨号前拒绝，并写拒绝审计。
func TestProcessesAndServicesRefuseSSHBeforeConnecting(t *testing.T) {
	e := setup(t)
	_, err := e.svc.Processes(context.Background(), actor, e.sshDev, "")
	assertCode(t, err, rsvc.CodeUnsupported)
	if n := e.denied(t, access.ActRemoteQuery, e.sshDev); n != 1 {
		t.Fatalf("进程查询的拒绝审计 = %d，想要 1", n)
	}
	_, err = e.svc.Services(context.Background(), actor, e.sshDev, "")
	assertCode(t, err, rsvc.CodeUnsupported)
	if n := e.denied(t, access.ActRemoteQuery, e.sshDev); n != 2 {
		t.Fatalf("两次查询后的拒绝审计 = %d，想要 2", n)
	}
	if e.ssh.connects != 0 || e.win.calls != 0 {
		t.Fatalf("SSH 设备不应拨号或调用 WinRM：connects=%d calls=%d", e.ssh.connects, e.win.calls)
	}
}

// 系统信息输出超过上限：整体失败，不返回任何部分数据。
func TestSystemInfoOverflowGivesNoPartialData(t *testing.T) {
	e := setup(t)
	e.win.stdout = strings.Repeat("x", remote.MaxJSONBytes+1)
	got, err := e.svc.SystemInfo(context.Background(), actor, e.winDev, "cred-1")
	assertCode(t, err, rsvc.CodeOutputTooLarge)
	if got != (Info{}) {
		t.Fatalf("超限时不应返回部分数据: %+v", got)
	}
}
