//go:build winhost

package app

// CI windows-latest 上的测试服务启停测试（#31，PR-2）。测试服务由本测试二进制充当：sc.exe 登记时 binPath 指向 TestWinHostServiceMain，
// 服务名经 "--" 之后的参数传入（SCM 不继承测试环境变量）。显示名带中文，覆盖显示名往返；测试结束时停止并删除服务。
// 文件名带 _windows 后缀：golang.org/x/sys/windows/svc 只在 Windows 上可用。

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/service/remoteops"
	winsvc "golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// winHostTestService 是测试服务的控制处理器：启动后报告运行中，接受停止与关机，收到停止即退出。
type winHostTestService struct{}

// Execute 实现 svc.Handler。
func (winHostTestService) Execute(_ []string, r <-chan winsvc.ChangeRequest, changes chan<- winsvc.Status) (bool, uint32) {
	changes <- winsvc.Status{State: winsvc.StartPending}
	changes <- winsvc.Status{State: winsvc.Running, Accepts: winsvc.AcceptStop | winsvc.AcceptShutdown}
	for c := range r {
		switch c.Cmd {
		case winsvc.Interrogate:
			changes <- c.CurrentStatus
		case winsvc.Stop, winsvc.Shutdown:
			changes <- winsvc.Status{State: winsvc.StopPending}
			return false, 0
		}
	}
	return false, 0
}

// TestWinHostServiceMain 只在 SCM 启动测试服务时运行：把服务名（flag.Args() 的第一个参数）交给 svc.Run；普通测试运行时跳过。
func TestWinHostServiceMain(t *testing.T) {
	isService, err := winsvc.IsWindowsService()
	if err != nil {
		t.Fatal(err)
	}
	if !isService {
		t.Skip("仅由 SCM 启动的测试服务运行")
	}
	args := flag.Args()
	if len(args) != 1 {
		t.Fatalf("测试服务缺少服务名参数：%q", args)
	}
	if err := winsvc.Run(args[0], winHostTestService{}); err != nil {
		t.Fatalf("运行测试服务：%v", err)
	}
}

// winHostServiceName 生成本次运行专用的服务名，避免与残留服务冲突。
func winHostServiceName(prefix string) string {
	return prefix + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
}

// winHostRegisterService 用 sc.exe 登记测试服务（手动启动，登记后处于 Stopped），测试结束时停止并删除它。
// t.Cleanup 按登记的逆序执行：后登记的依赖方先被删除，再删基础服务。
func winHostRegisterService(t *testing.T, name, display string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binPath := fmt.Sprintf(`"%s" -test.run=^TestWinHostServiceMain$ -test.timeout=0 -- %s`, exe, name)
	scCommand(t, "create", name, "binPath=", binPath, "start=", "demand", "DisplayName=", display)
	t.Cleanup(func() {
		_ = exec.Command("sc.exe", "stop", name).Run()
		_ = exec.Command("sc.exe", "delete", name).Run()
	})
}

// winHostExpectService 核对服务列表里的状态与启动类型。状态不区分大小写；启动类型为 automatic、manual、disabled。
func winHostExpectService(t *testing.T, svc *remoteops.Service, id, name, state, startType string) {
	t.Helper()
	got := winhostServiceRow(t, svc, id, name)
	if !strings.EqualFold(got.State, state) || got.StartType != startType {
		t.Fatalf("服务 %s 应为状态 %s、启动类型 %s，实际 %s / %s", name, state, startType, got.State, got.StartType)
	}
}

// TestWinHostServiceLifecycle：测试服务的启动、停止、重启与修改启动类型经确认生效；取消确认时状态与启动类型都不变。
func TestWinHostServiceLifecycle(t *testing.T) {
	answer := &winhostAnswer{}
	svc, id := winhostRemoteOps(t, answer)
	name := winHostServiceName("touchad-lifecycle")
	winHostRegisterService(t, name, "TouchAD 中文服务启停测试")
	winHostExpectService(t, svc, id, name, "Stopped", "manual")

	answer.set(true)
	mustControl := func(action string) {
		t.Helper()
		if err := winhostControl(svc, id, name, action); err != nil {
			t.Fatalf("确认后执行 %s：%v", action, err)
		}
	}
	mustControl("start")
	winHostExpectService(t, svc, id, name, "Running", "manual")

	answer.set(false)
	if got := errs.CodeOr(winhostControl(svc, id, name, "stop"), ""); got != codeConfirmDeclined {
		t.Fatalf("取消确认后停止应返回 %s，实际 %q", codeConfirmDeclined, got)
	}
	winhostAwaitCooldown()
	winHostExpectService(t, svc, id, name, "Running", "manual")

	answer.set(true)
	mustControl("stop")
	winHostExpectService(t, svc, id, name, "Stopped", "manual")
	mustControl("start")
	winHostExpectService(t, svc, id, name, "Running", "manual")
	mustControl("restart")
	winHostExpectService(t, svc, id, name, "Running", "manual")

	if err := winhostSetStartType(svc, id, name, "automatic"); err != nil {
		t.Fatalf("确认后改为自动启动：%v", err)
	}
	winHostExpectService(t, svc, id, name, "Running", "automatic")
	if err := winhostSetStartType(svc, id, name, "manual"); err != nil {
		t.Fatalf("确认后改回手动启动：%v", err)
	}
	winHostExpectService(t, svc, id, name, "Running", "manual")

	answer.set(false)
	if got := errs.CodeOr(winhostSetStartType(svc, id, name, "disabled"), ""); got != codeConfirmDeclined {
		t.Fatalf("取消确认后修改启动类型应返回 %s，实际 %q", codeConfirmDeclined, got)
	}
	winHostExpectService(t, svc, id, name, "Running", "manual")
}

// TestWinHostServiceDependents：基础服务有运行中的依赖时，停止与重启在弹框前被拒绝；不加 -Force，依赖与基础服务都不受影响。
func TestWinHostServiceDependents(t *testing.T) {
	answer := &winhostAnswer{}
	svc, id := winhostRemoteOps(t, answer)
	base := winHostServiceName("touchad-base")
	dep := winHostServiceName("touchad-dep")
	winHostRegisterService(t, base, "TouchAD 中文依赖基础服务")
	winHostRegisterService(t, dep, "TouchAD 中文依赖方服务")
	scCommand(t, "config", dep, "depend=", base)

	answer.set(true)
	for _, name := range []string{base, dep} {
		if err := winhostControl(svc, id, name, "start"); err != nil {
			t.Fatalf("确认后启动 %s：%v", name, err)
		}
		winHostExpectService(t, svc, id, name, "Running", "manual")
	}

	// 替身保持取消：即使依赖判定失效，也只会得到取消，不会真的停止基础服务。
	answer.set(false)
	before := answer.count()
	for _, action := range []string{"stop", "restart"} {
		if got := errs.CodeOr(winhostControl(svc, id, base, action), ""); got != remoteops.CodeServiceDependents {
			t.Fatalf("%s 有运行中依赖的基础服务应返回 %s，实际 %q", action, remoteops.CodeServiceDependents, got)
		}
	}
	if answer.count() != before {
		t.Fatalf("依赖拒绝必须在弹框前完成：弹框次数应仍为 %d，实际 %d", before, answer.count())
	}
	winHostExpectService(t, svc, id, base, "Running", "manual")

	answer.set(true)
	if err := winhostControl(svc, id, dep, "stop"); err != nil {
		t.Fatalf("确认后停止依赖方：%v", err)
	}
	if err := winhostControl(svc, id, base, "stop"); err != nil {
		t.Fatalf("依赖方停止后停止基础服务：%v", err)
	}
	winHostExpectService(t, svc, id, base, "Stopped", "manual")
}

// winHostStartAndWait 启动测试服务并等它进入运行状态；已在运行则直接返回。只用于在确认框替身里安排依赖方启动，不经过被测的写链路。
func winHostStartAndWait(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	deadline := time.Now().Add(30 * time.Second)
	started := false
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == winsvc.Running {
			return nil
		}
		if st.State == winsvc.Stopped && !started {
			if err := s.Start(); err != nil {
				return err
			}
			started = true
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("服务 %s 在 30 秒内没有进入运行状态", name)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestWinHostServiceDependentStartedAfterPrecheck：预检时依赖方还是停止的，弹框期间它被启动，写脚本执行时才出现运行中的依赖。
// 写脚本必须在停止前拒绝：基础服务与依赖方都保持运行。若停止走 ServiceController.Stop()，依赖方会被级联停止，基础服务也会停下。
func TestWinHostServiceDependentStartedAfterPrecheck(t *testing.T) {
	answer := &winhostAnswer{}
	svc, id := winhostRemoteOps(t, answer)
	base := winHostServiceName("touchad-race-base")
	dep := winHostServiceName("touchad-race-dep")
	winHostRegisterService(t, base, "TouchAD 中文竞态基础服务")
	winHostRegisterService(t, dep, "TouchAD 中文竞态依赖方服务")
	scCommand(t, "config", dep, "depend=", base)

	answer.set(true)
	if err := winhostControl(svc, id, base, "start"); err != nil {
		t.Fatalf("确认后启动基础服务：%v", err)
	}
	winHostExpectService(t, svc, id, base, "Running", "manual")
	winHostExpectService(t, svc, id, dep, "Stopped", "manual")

	for _, action := range []string{"stop", "restart"} {
		answer.setOnAsk(func() {
			if err := winHostStartAndWait(dep); err != nil {
				t.Errorf("弹框期间启动依赖方 %s：%v", dep, err)
			}
		})
		if got := errs.CodeOr(winhostControl(svc, id, base, action), ""); got != remoteops.CodeServiceDependents {
			t.Fatalf("%s：确认后出现的运行中依赖应返回 %s，实际 %q", action, remoteops.CodeServiceDependents, got)
		}
		answer.setOnAsk(nil)
		winHostExpectService(t, svc, id, base, "Running", "manual")
		winHostExpectService(t, svc, id, dep, "Running", "manual")

		// 复位：确认后停止依赖方，下一轮从「依赖方停止、基础服务运行」开始。
		if err := winhostControl(svc, id, dep, "stop"); err != nil {
			t.Fatalf("复位：确认后停止依赖方：%v", err)
		}
		winHostExpectService(t, svc, id, dep, "Stopped", "manual")
	}
}
