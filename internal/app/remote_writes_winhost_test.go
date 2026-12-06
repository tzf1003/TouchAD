//go:build winhost

package app

// CI windows-latest 本机靶机上的进程与服务写操作测试（#31，PR-2）：经真实 WinRM 链路执行，确认框由测试替身回答。
// 替身的零值是「取消」：守卫失效时宁可拒绝，也不会真的结束 WinRM 承载进程。环境与 remote_winhost_test.go 相同。

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/service/remoteops"
)

// codeConfirmDeclined 是原生确认框被取消时 access.Guard 返回的错误码。
const codeConfirmDeclined = "access.confirm_declined"

// winhostAnswer 是测试用的确认框：记录弹框次数，回答由测试设定；零值即取消。
// onAsk 若设置，在弹框时（回答返回之前）调用，用来在「预检之后、写脚本之前」制造状态变化，例如启动依赖方。
type winhostAnswer struct {
	mu     sync.Mutex
	answer bool
	asked  int
	onAsk  func()
}

// Confirm 实现 access.Confirmer：每次弹框计数，调用 onAsk（若有），并返回当前设定的回答。
func (a *winhostAnswer) Confirm(context.Context, access.ConfirmRequest) (bool, error) {
	a.mu.Lock()
	a.asked++
	hook, answer := a.onAsk, a.answer
	a.mu.Unlock()
	if hook != nil {
		hook()
	}
	return answer, nil
}

func (a *winhostAnswer) setOnAsk(f func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onAsk = f
}

func (a *winhostAnswer) set(v bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.answer = v
}

func (a *winhostAnswer) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asked
}

// winhostFindProcess 在一次进程列表里按 PID 查找。
func winhostFindProcess(t *testing.T, svc *remoteops.Service, id string, pid int) (remoteops.ProcessItem, bool) {
	t.Helper()
	list, err := svc.Processes(context.Background(), access.Local("tester"), id, winhostCredID)
	if err != nil {
		t.Fatalf("查询进程列表：%v", err)
	}
	for _, p := range list.Items {
		if p.PID == pid {
			return p, true
		}
	}
	return remoteops.ProcessItem{}, false
}

// winhostAwaitProcess 轮询进程列表，直到 PID 对应的进程出现且带启动时间；20 秒内没有出现即失败。
func winhostAwaitProcess(t *testing.T, svc *remoteops.Service, id string, pid int) remoteops.ProcessItem {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if p, ok := winhostFindProcess(t, svc, id, pid); ok && p.StartedAt != nil {
			return p
		}
		if time.Now().After(deadline) {
			t.Fatalf("进程 PID %d 没有出现在进程列表里（或缺少启动时间）", pid)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// winhostAwaitCooldown 等待操作员取消后的冷却期（access.DeclineCooldown）过去。冷却期内同一动作再次弹框会被拒绝（access.confirm_rate_limited）。
func winhostAwaitCooldown() {
	time.Sleep(access.DeclineCooldown + 250*time.Millisecond)
}

// winhostServiceRow 在一次服务列表里按名称查找（不区分大小写）；找不到直接失败。
func winhostServiceRow(t *testing.T, svc *remoteops.Service, id, name string) remoteops.ServiceItem {
	t.Helper()
	list, err := svc.Services(context.Background(), access.Local("tester"), id, winhostCredID)
	if err != nil {
		t.Fatalf("查询服务列表：%v", err)
	}
	for _, s := range list.Items {
		if strings.EqualFold(s.Name, name) {
			return s
		}
	}
	t.Fatalf("服务 %s 不在服务列表里", name)
	return remoteops.ServiceItem{}
}

// winhostControl 经服务层执行一次启动、停止或重启（action 为 start、stop、restart），返回原始错误供调用方核对错误码。
func winhostControl(svc *remoteops.Service, id, name, action string) error {
	return svc.ControlService(context.Background(), access.Local("tester"), remoteops.ServiceControlInput{
		AssetID: id, CredentialID: winhostCredID, Name: name, Action: action,
	})
}

// winhostSetStartType 经服务层修改启动类型（startType 为 automatic、manual、disabled）。
func winhostSetStartType(svc *remoteops.Service, id, name, startType string) error {
	return svc.SetServiceStartType(context.Background(), access.Local("tester"), remoteops.ServiceStartTypeInput{
		AssetID: id, CredentialID: winhostCredID, Name: name, StartType: startType,
	})
}

// TestWinHostKillProcess：确认后子进程被结束；取消确认与启动时间不符都不结束进程，且启动时间不符在弹框前拒绝。
func TestWinHostKillProcess(t *testing.T) {
	answer := &winhostAnswer{}
	svc, id := winhostRemoteOps(t, answer)
	child := startWinHostSleeper(t)
	item, ok := winhostFindProcess(t, svc, id, child.Process.Pid)
	if !ok || item.StartedAt == nil {
		t.Fatalf("子进程 PID %d 应出现在进程列表里且带启动时间，实际 %+v", child.Process.Pid, item)
	}
	in := remoteops.KillProcessInput{AssetID: id, CredentialID: winhostCredID, PID: item.PID, Name: item.Name, StartedAt: *item.StartedAt}
	ctx, actor := context.Background(), access.Local("tester")

	if got := errs.CodeOr(svc.KillProcess(ctx, actor, in), ""); got != codeConfirmDeclined {
		t.Fatalf("取消确认后应返回 %s，实际 %q", codeConfirmDeclined, got)
	}
	winhostAwaitCooldown()
	if _, alive := winhostFindProcess(t, svc, id, item.PID); !alive {
		t.Fatal("取消确认后子进程不应被结束")
	}

	stale := in
	stale.StartedAt = "2000-01-01T00:00:00.0000000Z"
	answer.set(true)
	if got := errs.CodeOr(svc.KillProcess(ctx, actor, stale), ""); got != remoteops.CodeProcessChanged {
		t.Fatalf("启动时间不符应返回 %s，实际 %q", remoteops.CodeProcessChanged, got)
	}
	if answer.count() != 1 {
		t.Fatalf("启动时间不符必须在弹框前拒绝：弹框次数应仍为 1，实际 %d", answer.count())
	}
	if _, alive := winhostFindProcess(t, svc, id, item.PID); !alive {
		t.Fatal("启动时间不符时子进程不应被结束")
	}

	if err := svc.KillProcess(ctx, actor, in); err != nil {
		t.Fatalf("确认后结束子进程：%v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- child.Wait() }()
	select {
	case <-exited:
	case <-time.After(30 * time.Second):
		t.Fatal("确认结束后子进程仍在运行")
	}
	if answer.count() != 2 {
		t.Fatalf("弹框应为 2 次（取消一次、确认一次），实际 %d 次", answer.count())
	}
}

// TestWinHostProtectedProcessRefused：名为 wsmprovhost.exe 的进程在列表里标记为受保护，结束请求在弹框前拒绝，进程与 WinRM 会话随后仍可用。
// 进程是测试复制出来的 wsmprovhost.exe：WinRS 会话不一定有真实的 PSRP 宿主进程，受保护判定按进程名做，复制件同样触发。
// 替身保持取消，即使守卫失效也不会结束它。
func TestWinHostProtectedProcessRefused(t *testing.T) {
	answer := &winhostAnswer{}
	svc, id := winhostRemoteOps(t, answer)
	ctx, actor := context.Background(), access.Local("tester")
	child := startWinHostSleeperAs(t, "wsmprovhost.exe")
	host := winhostAwaitProcess(t, svc, id, child.Process.Pid)
	if !host.Protected || !strings.EqualFold(host.Name, "wsmprovhost.exe") {
		t.Fatalf("测试进程应以 wsmprovhost.exe 之名被标记为受保护，实际 %+v", host)
	}
	in := remoteops.KillProcessInput{AssetID: id, CredentialID: winhostCredID, PID: host.PID, Name: host.Name, StartedAt: *host.StartedAt}
	if got := errs.CodeOr(svc.KillProcess(ctx, actor, in), ""); got != remoteops.CodeProcessProtected {
		t.Fatalf("结束受保护进程应返回 %s，实际 %q", remoteops.CodeProcessProtected, got)
	}
	if answer.count() != 0 {
		t.Fatalf("受保护进程必须在弹框前拒绝：实际弹框 %d 次", answer.count())
	}
	if _, alive := winhostFindProcess(t, svc, id, host.PID); !alive {
		t.Fatal("拒绝后受保护进程应仍然存活")
	}
	if _, err := svc.Processes(ctx, actor, id, winhostCredID); err != nil {
		t.Fatalf("拒绝后 WinRM 会话应保持可用：%v", err)
	}
}

// TestWinHostServiceProtectedRefused：停止 WinRM 在弹框前拒绝，服务保持运行，会话随后仍可用。
func TestWinHostServiceProtectedRefused(t *testing.T) {
	answer := &winhostAnswer{}
	svc, id := winhostRemoteOps(t, answer)
	if got := errs.CodeOr(winhostControl(svc, id, "WinRM", "stop"), ""); got != remoteops.CodeServiceProtected {
		t.Fatalf("停止 WinRM 应返回 %s，实际 %q", remoteops.CodeServiceProtected, got)
	}
	if answer.count() != 0 {
		t.Fatalf("受保护服务必须在弹框前拒绝：实际弹框 %d 次", answer.count())
	}
	if st := winhostServiceRow(t, svc, id, "WinRM").State; !strings.EqualFold(st, "Running") {
		t.Fatalf("拒绝后 WinRM 应仍在运行，实际 %q", st)
	}
}
