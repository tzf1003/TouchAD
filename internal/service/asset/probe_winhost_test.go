//go:build winhost

package asset

// 在线探测对 CI windows-latest 本机靶机的真实探测（deploy/windows-ci/setup-winhost.ps1 起 WinRM 5985/5986 与 OpenSSH 22）：
// 授权设备得到真实的 WS-Man 未授权挑战（401）与 SSH 版本行；未授权设备在 Guard 处被拒绝，不触碰端口。
// 环境由 setup-winhost.ps1 准备；未设置 TOUCHAD_WINHOST=1 则跳过。

import (
	"os"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
)

func winhostProbeEnv(t *testing.T) {
	t.Helper()
	if os.Getenv("TOUCHAD_WINHOST") != "1" {
		t.Skip("未设置 TOUCHAD_WINHOST=1；先在可丢弃的 Windows 机器上运行 deploy/windows-ci/setup-winhost.ps1")
	}
}

// 授权的本机设备：WinRM 两个端口应当已识别（未授权挑战 401 即 auth_required，或已可用），SSH 应为 available。
func TestProbeWinHostRealServices(t *testing.T) {
	winhostProbeEnv(t)
	e := probeEnv(t, &scopeConfirm{answer: true})
	dev := manualDevice(t, e, "winhost", true)
	out, err := e.svc.Probe(ctx(), local, []string{dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Error != "" {
		t.Fatalf("探测应成功，实际 %+v", out)
	}
	if out[0].Online == nil || !*out[0].Online {
		t.Fatalf("本机靶机应在线，实际 %+v", out[0])
	}
	states := serviceStatesOf(out[0].Services)
	for _, name := range []string{"winrm_http", "winrm_https"} {
		if s := states[name]; s != "auth_required" && s != "available" {
			t.Fatalf("%s 应为 auth_required 或 available，实际 %q（全部：%v）", name, s, states)
		}
	}
	if states["ssh"] != "available" {
		t.Fatalf("OpenSSH 应为 available，实际 %q（全部：%v）", states["ssh"], states)
	}
}

// 未授权的本机设备：Guard 在放行前拒绝，结果只带错误码，没有在线与服务状态。
func TestProbeWinHostUnauthorizedDeviceRefused(t *testing.T) {
	winhostProbeEnv(t)
	e := probeEnv(t, &scopeConfirm{answer: true})
	dev := manualDevice(t, e, "winhost-unauth", false)
	out, err := e.svc.Probe(ctx(), local, []string{dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Error != access.CodeOutOfScope {
		t.Fatalf("未授权设备应以 %s 被拒绝，实际 %+v", access.CodeOutOfScope, out)
	}
	if out[0].Online != nil || len(out[0].Services) != 0 {
		t.Fatalf("未授权设备不应有在线或服务状态，实际 %+v", out[0])
	}
}
