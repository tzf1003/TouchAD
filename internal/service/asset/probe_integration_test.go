//go:build integration

package asset

// 在线探测对 deploy/ssh-lab 靶场的端到端（计划 §6.4）：真实 TCP 与真实 SSH 版本行，只读 banner，不做密钥交换、不带凭据。
// 计数转发端口挡在靶机前面，直接数「有没有连接」：定时探测关闭时零流量；未授权设备即使定时探测开着也零接触。
// 靶场没起来时跳过；TOUCHAD_REQUIRE_LAB=1（CI）则失败，防止静默没测。
//
//	docker compose -f deploy/ssh-lab/compose.yaml up -d --build --wait
//	go test -tags integration -count=1 -run TestProbeLab ./internal/service/asset/

import (
	"io"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/store"
)

const probeLabSSHPort = 12222 // deploy/ssh-lab 的 ssh-target 在本机的映射端口

func requireProbeLab(t *testing.T) {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(probeLabSSHPort)), 2*time.Second)
	if err != nil {
		if os.Getenv("TOUCHAD_REQUIRE_LAB") == "1" {
			t.Fatalf("SSH 靶机不可达：%v", err)
		}
		t.Skipf("SSH 靶机不可达，跳过：%v", err)
	}
	_ = c.Close()
}

// labForward 在本机开一个转发端口，把每个进来的连接转给靶机并计数：探测若碰了这个设备，计数就会增加。
func labForward(t *testing.T, accepts *atomic.Int64) int {
	t.Helper()
	return listenPort(t, accepts, func(c net.Conn) {
		up, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(probeLabSSHPort)), 2*time.Second)
		if err != nil {
			return
		}
		defer up.Close()
		go func() {
			_, _ = io.Copy(up, c)
			_ = up.Close()
		}()
		_, _ = io.Copy(c, up)
	})
}

// TestProbeLabSSHAndZeroContact：授权设备经转发端口探测到靶机的 SSH 版本行，写入在线状态；
// 定时探测关闭时两台设备都零连接；开启后只有授权设备被连接，未授权设备始终零接触。
func TestProbeLabSSHAndZeroContact(t *testing.T) {
	requireProbeLab(t)
	e := probeEnv(t, &scopeConfirm{answer: true})
	var authorizedHits, unauthorizedHits atomic.Int64
	authorized := manualDevice(t, e, "lab-ssh", true)
	unauthorized := manualDevice(t, e, "lab-ssh-unauth", false)
	e.svc.ports = probePorts{winrmHTTP: closedPort(t), winrmHTTPS: closedPort(t), ssh: probeLabSSHPort}
	for _, d := range []struct {
		id   string
		port int
	}{
		{authorized.ID, labForward(t, &authorizedHits)},
		{unauthorized.ID, labForward(t, &unauthorizedHits)},
	} {
		if err := e.db.DeviceConns().Put(ctx(), store.DeviceConn{ProjectID: store.DefaultProjectID, AssetID: d.id,
			Protocol: "ssh", Port: d.port, UpdatedBy: "tester", UpdatedAt: e.now}); err != nil {
			t.Fatal(err)
		}
	}

	setSwitch := func(enabled bool) {
		t.Helper()
		if err := e.db.ProbeSettings().Put(ctx(), store.ProbeSettings{ProjectID: store.DefaultProjectID, Enabled: enabled,
			IntervalSec: 300, UpdatedAt: e.now}); err != nil {
			t.Fatal(err)
		}
	}
	t0 := e.now
	setSwitch(false)
	last := e.svc.probeTick(ctx(), t0, time.Time{})
	if n := authorizedHits.Load() + unauthorizedHits.Load(); n != 0 {
		t.Fatalf("定时探测关闭时靶场收到了 %d 个连接", n)
	}

	setSwitch(true)
	_ = e.svc.probeTick(ctx(), t0.Add(time.Minute), last)
	if n := unauthorizedHits.Load(); n != 0 {
		t.Fatalf("未授权设备收到了 %d 个连接，应当零接触", n)
	}
	if n := authorizedHits.Load(); n != 1 {
		t.Fatalf("授权设备应被探测一次（1 个连接），实际 %d 个", n)
	}

	a, err := e.svc.Get(ctx(), local, authorized.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a.Probe == nil || a.Probe.Online == nil || !*a.Probe.Online {
		t.Fatalf("授权设备应显示在线，实际 probe = %+v", a.Probe)
	}
	states := serviceStatesOf(a.Probe.Services)
	if states["ssh"] != "available" {
		t.Fatalf("SSH 应识别为 available，实际 %q（全部：%v）", states["ssh"], states)
	}
	if states["winrm_http"] != "closed" || states["winrm_https"] != "closed" {
		t.Fatalf("WinRM 端口未监听应为 closed，实际 %v", states)
	}
	u, err := e.svc.Get(ctx(), local, unauthorized.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u.Probe != nil {
		t.Fatalf("未授权设备不应有探测状态，实际 %+v", u.Probe)
	}
}
