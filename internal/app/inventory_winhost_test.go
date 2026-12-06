//go:build winhost

package app

// CI windows-latest 本机靶机上的进程与服务只读列表测试（#31，PR-1）：经真实 WinRM 查询 Win32_Process 与 Win32_Service，
// 校验命令行脱敏（口令不出现在任何返回字段里）、受保护标记、时间格式、中文显示名往返与耗时。环境与 remote_winhost_test.go 相同。

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/asset"
	"github.com/tzf1003/touchad/internal/service/deviceconn"
	remotesvc "github.com/tzf1003/touchad/internal/service/remote"
	"github.com/tzf1003/touchad/internal/service/remoteops"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

// inventoryBudget 是进程列表的耗时预算（#31 决策 D6）。逐进程 GetOwner 若超过它，v1 去掉 user 列，并在 PR 里写明实测耗时。
const inventoryBudget = 5 * time.Second

// canary 是放进子进程命令行的敏感选项值：任何返回字段里都不应出现它。
const canary = "CANARY-31"

// winhostInventory 搭起与 TestWinHostRemoteScope 相同的真实链路（台账 → Guard → WinRM 拨号），只为一台已授权的靶机，返回 remoteops 门面与资产 ID。
func winhostInventory(t *testing.T) (*remoteops.Service, string) {
	t.Helper()
	return winhostRemoteOps(t, winhostConfirm{})
}

// winhostRemoteOps 与 winhostInventory 相同，确认框由调用方提供：写操作测试要数弹框次数，并决定回答。
func winhostRemoteOps(t *testing.T, confirm access.Confirmer) (*remoteops.Service, string) {
	t.Helper()
	cfg := winhostFromEnv(t)
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	accesstest.EnableWrites(t, st)
	g := access.NewGuard(st, audit.New(st.Audit()), nil, nil)
	g.SetResolver(winhostResolver{})
	g.SetConfirmer(confirm)
	svc := remotesvc.New(g, remotesvc.Deps{Devices: asset.NewDeviceSource(st), Credentials: winhostCreds{user: cfg.user, pass: cfg.pass}, Dialer: remoteDialer{}}, 0)
	t.Cleanup(svc.Close)

	id, _ := seedWinHostAsset(t, st, "localhost", "127.0.0.1", true)
	dc := deviceconn.New(st, g, svc)
	if _, err := dc.Save(context.Background(), access.Local("tester"), id,
		deviceconn.Input{Protocol: string(remote.ProtocolWinRM), Port: 5985, WinRMAuth: "ntlm"}); err != nil {
		t.Fatalf("保存已授权设备的连接配置：%v", err)
	}
	return remoteops.New(st, g, winRMExec{next: svc}, nil), id
}

// startWinHostSleeper 以本测试二进制运行 TestWinHostSleepHelper，命令行里带 "--password <canary>"。子进程用完即杀。
func startWinHostSleeper(t *testing.T) *exec.Cmd {
	t.Helper()
	return startWinHostSleeperAs(t, "")
}

// startWinHostSleeperAs 同 startWinHostSleeper；name 非空时先把测试二进制复制为 t.TempDir() 下的同名文件再运行，
// 使进程列表里的进程名即为 name（用于验证按名称判定的受保护进程）。复制件随测试结束删除，不影响系统里的任何真实进程。
func startWinHostSleeperAs(t *testing.T, name string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if name != "" {
		exe = winHostCopyBinary(t, exe, name)
	}
	cmd := exec.Command(exe, "-test.run=^TestWinHostSleepHelper$", "--", "--password", canary)
	cmd.Env = append(os.Environ(), "TOUCHAD_WINHOST_SLEEPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd
}

// winHostCopyBinary 把可执行文件 src 复制为 t.TempDir() 下的 name 并返回新路径。
// t.TempDir 先于子进程的 Cleanup 注册，因此 LIFO 顺序下先结束子进程，再删除目录。
func winHostCopyBinary(t *testing.T, src, name string) string {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return dst
}

// TestWinHostSleepHelper 只在 startWinHostSleeper 启动的子进程里运行：睡一会儿，让进程列表能看到它。
func TestWinHostSleepHelper(t *testing.T) {
	if os.Getenv("TOUCHAD_WINHOST_SLEEPER") != "1" {
		t.Skip("仅供 startWinHostSleeper 调用")
	}
	time.Sleep(3 * time.Minute)
}

// TestWinHostProcessesList：子进程的命令行经服务端脱敏，口令不出现在整个返回值里；PID 4 与 RpcSs 类受保护标记正确；耗时写入日志。
func TestWinHostProcessesList(t *testing.T) {
	svc, id := winhostInventory(t)
	child := startWinHostSleeper(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	list, err := svc.Processes(context.Background(), access.Local("tester"), id, winhostCredID)
	took := time.Since(start)
	if err != nil {
		t.Fatalf("查询进程列表：%v", err)
	}
	t.Logf("进程列表耗时 %s，共 %d 行", took.Round(time.Millisecond), len(list.Items))
	if took > inventoryBudget {
		t.Errorf("进程列表耗时 %s，超过 %s 预算：按 D6 降级（去掉 user 列）", took.Round(time.Millisecond), inventoryBudget)
	}

	raw, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(canary)) {
		t.Fatalf("进程列表的返回值含敏感原文 %q", canary)
	}

	var mine, system *remoteops.ProcessItem
	for i := range list.Items {
		p := &list.Items[i]
		switch {
		case p.PID == child.Process.Pid:
			mine = p
		case p.PID == 4:
			system = p
		}
	}
	if mine == nil {
		t.Fatalf("进程列表里没有子进程 PID %d", child.Process.Pid)
	}
	if !strings.EqualFold(mine.Name, filepath.Base(exe)) {
		t.Errorf("子进程名 = %q，想要 %q", mine.Name, filepath.Base(exe))
	}
	if mine.CommandLine == nil || !mine.CommandLineAvailable {
		t.Fatalf("子进程命令行不可读：%+v", mine)
	}
	if !strings.Contains(*mine.CommandLine, "--password") {
		t.Errorf("脱敏后应保留选项名，实际 %q", *mine.CommandLine)
	}
	if mine.WorkingSetBytes <= 0 || mine.CPUSeconds < 0 {
		t.Errorf("子进程数值字段异常：workingSet=%d cpu=%v", mine.WorkingSetBytes, mine.CPUSeconds)
	}
	if mine.StartedAt == nil {
		t.Fatal("子进程 startedAt 为空")
	}
	started, err := time.Parse(time.RFC3339Nano, *mine.StartedAt)
	if err != nil {
		t.Fatalf("startedAt = %q 不是 ISO 8601：%v", *mine.StartedAt, err)
	}
	if d := time.Since(started); d < -time.Minute || d > time.Hour {
		t.Errorf("startedAt = %s 与当前时间相差 %s，不合理", started, d.Round(time.Second))
	}
	if mine.Protected {
		t.Error("测试子进程不应被标为受保护")
	}
	if system == nil || !strings.EqualFold(system.Name, "System") || !system.Protected {
		t.Errorf("PID 4 应为受保护的 System 进程，实际 %+v", system)
	}
}

// TestWinHostServicesList：临时服务的中文显示名经 WinRM 与 JSON 往返保持不变；启动类型规范为 manual；受保护服务有标记。
func TestWinHostServicesList(t *testing.T) {
	svc, id := winhostInventory(t)
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := "touchad-test-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	const display = "TouchAD 中文显示名测试"
	// 只登记、从不启动：binPath 指向本测试二进制，start=demand 对应 Win32_Service 的 Manual。用完即删。
	scCommand(t, "create", name, "binPath=", bin, "start=", "demand", "DisplayName=", display)
	t.Cleanup(func() { _ = exec.Command("sc.exe", "delete", name).Run() })

	start := time.Now()
	list, err := svc.Services(context.Background(), access.Local("tester"), id, winhostCredID)
	took := time.Since(start)
	if err != nil {
		t.Fatalf("查询服务列表：%v", err)
	}
	t.Logf("服务列表耗时 %s，共 %d 行", took.Round(time.Millisecond), len(list.Items))

	var mine, rpc *remoteops.ServiceItem
	for i := range list.Items {
		s := &list.Items[i]
		switch {
		case strings.EqualFold(s.Name, name):
			mine = s
		case strings.EqualFold(s.Name, "RpcSs"):
			rpc = s
		}
	}
	if mine == nil {
		t.Fatalf("服务列表里没有刚登记的 %s", name)
	}
	if mine.DisplayName != display {
		t.Errorf("显示名 = %q，想要 %q（中文应完整往返）", mine.DisplayName, display)
	}
	if mine.StartType != "manual" {
		t.Errorf("启动类型 = %q，想要 manual", mine.StartType)
	}
	if mine.Protected {
		t.Error("测试服务不应被标为受保护")
	}
	if rpc == nil || !rpc.Protected {
		t.Errorf("RpcSs 应存在且被标为受保护，实际 %+v", rpc)
	}
}

// scCommand 运行 sc.exe 并在失败时带上输出。CI 的 runner 是管理员，可以登记服务。
func scCommand(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("sc.exe", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("sc.exe %s：%v：%s", args[0], err, out)
	}
}
