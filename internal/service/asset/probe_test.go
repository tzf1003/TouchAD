package asset

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// probeResolver 让任何主机名都解析到 127.0.0.1：测试不触碰真实 DNS，本机的监听就是「设备」。
type probeResolver struct{}

func (probeResolver) LookupHost(context.Context, string) ([]string, error) {
	return []string{"127.0.0.1"}, nil
}

func (probeResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, errors.New("测试中不解析 SRV")
}

// probeEnv 造一个可探测的环境：解析器换成假的，端口由各个测试用 svc.ports 指定为本机端口。
func probeEnv(t *testing.T, conf *scopeConfirm) *env {
	t.Helper()
	e := scopeEnv(t, conf, true)
	e.svc.guard.SetResolver(probeResolver{})
	e.svc.SetPinSource(fakePins{}) // 默认没有固定指纹；WinRM HTTPS 的信任测试在 probe_trust_test.go 里换成自己的来源
	return e
}

// fakePins 是测试用的证书固定来源：按主机名给出指纹；err 非空时整体失败（fail closed）。
type fakePins struct {
	pins map[string][]string
	err  error
}

func (f fakePins) PinsFor(_ context.Context, host string) ([]string, error) {
	return f.pins[host], f.err
}

// listenPort 在 127.0.0.1 上开一个临时端口：每接收一个连接计数一次，并在独立的 goroutine 里交给 handle。
func listenPort(t *testing.T, accepts *atomic.Int64, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// closedPort 返回一个刚被关闭的本机端口：连接会被拒绝，即服务「关闭」。
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// sshBanner 是 SSH 服务的应答：先发版本行，然后等对方关闭。
func sshBanner(c net.Conn) {
	_, _ = io.WriteString(c, "SSH-2.0-touchad-test\r\n")
	_, _ = io.Copy(io.Discard, c)
}

// blackhole 接收连接但从不应答，直到对方关闭。
func blackhole(c net.Conn) { _, _ = io.Copy(io.Discard, c) }

// winrmChallenge 模拟未认证的 WinRM HTTP：服务在应答，但要求认证（401 与 WWW-Authenticate）。
func winrmChallenge(t *testing.T, accepts *atomic.Int64) int {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", "Negotiate")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			accepts.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().(*net.TCPAddr).Port
}

// manualDevice 建一台手工设备（IP 127.0.0.1）；authorize 为真时经范围预览与确认把它授权。
func manualDevice(t *testing.T, e *env, host string, authorize bool) Asset {
	t.Helper()
	m, err := e.svc.Create(ctx(), local, ManualInput{Hostname: host, IP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Create(%s): %v", host, err)
	}
	if authorize {
		ch := ScopeChange{Op: OpAssetSet, AssetID: m.ID, Authorized: true}
		if _, err := e.svc.SetAuthorized(ctx(), local, m.ID, true, e.previewScope(t, ch).Digest); err != nil {
			t.Fatalf("SetAuthorized(%s): %v", host, err)
		}
	}
	return m
}

// auditHas 报告是否存在指定动作与结果的审计记录。
func auditHas(t *testing.T, e *env, action, result string) bool {
	t.Helper()
	rows, _, err := e.db.Audit().List(ctx(), store.AuditFilter{Action: action, Result: result}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return len(rows) > 0
}

// serviceStatesOf 把探测结果的服务状态转成「名字 → 状态」，便于断言。
func serviceStatesOf(ss []ProbeService) map[string]string {
	m := map[string]string{}
	for _, s := range ss {
		m[s.Name] = s.State
	}
	return m
}

// 未授权的设备不被探测（验收）：Guard 在放行前拒绝，任何端口都收不到连接，拒绝写入审计，也不写探测记录。
func TestProbeNeverContactsUnauthorizedDevice(t *testing.T) {
	e := probeEnv(t, &scopeConfirm{answer: true})
	var contacts atomic.Int64
	e.svc.ports = probePorts{winrmHTTP: listenPort(t, &contacts, sshBanner), winrmHTTPS: listenPort(t, &contacts, sshBanner),
		ssh: listenPort(t, &contacts, sshBanner)}
	m := manualDevice(t, e, "lab01", false)

	out, err := e.svc.Probe(ctx(), local, []string{m.ID})
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Error != access.CodeOutOfScope {
		t.Fatalf("未授权设备的错误码 = %q，要 %q", out[0].Error, access.CodeOutOfScope)
	}
	if out[0].Online != nil || len(out[0].Services) != 0 {
		t.Fatalf("未授权设备不应有探测结果：%+v", out[0])
	}
	if n := contacts.Load(); n != 0 {
		t.Fatalf("未授权设备收到了 %d 个连接", n)
	}
	if _, err := e.db.Assets().LatestProbe(ctx(), store.DefaultProjectID, m.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("未授权设备不应写入探测记录，实际 err = %v", err)
	}
	if !auditHas(t, e, access.ActAssetProbe, store.ResultDenied) {
		t.Fatal("未授权设备的探测被拒绝，但没有拒绝审计")
	}
}

// 授权设备的探测：三个服务各自的状态、在线判断、最近一条记录与资产视图一致。
func TestProbeReportsServiceStatesOfAuthorizedDevice(t *testing.T) {
	e := probeEnv(t, &scopeConfirm{answer: true})
	var sshHits, winrmHits atomic.Int64
	e.svc.ports = probePorts{winrmHTTP: winrmChallenge(t, &winrmHits), winrmHTTPS: closedPort(t), ssh: listenPort(t, &sshHits, sshBanner)}
	m := manualDevice(t, e, "lab01", true)

	out, err := e.svc.Probe(ctx(), local, []string{m.ID})
	if err != nil {
		t.Fatal(err)
	}
	o := out[0]
	if o.Error != "" {
		t.Fatalf("探测出错：%s（%s）", o.Error, o.Message)
	}
	if o.Online == nil || !*o.Online || o.Address != "127.0.0.1" {
		t.Fatalf("在线 = %v，地址 = %q，要在线且地址为 127.0.0.1", o.Online, o.Address)
	}
	want := map[string]string{"winrm_http": "auth_required", "winrm_https": "closed", "ssh": "available"}
	got := serviceStatesOf(o.Services)
	for name, state := range want {
		if got[name] != state {
			t.Errorf("服务 %s 的状态 = %q，要 %q", name, got[name], state)
		}
	}
	if sshHits.Load() != 1 || winrmHits.Load() != 1 {
		t.Fatalf("每个开放端口应收到一次连接，实际 ssh=%d winrm=%d", sshHits.Load(), winrmHits.Load())
	}

	p, err := e.db.Assets().LatestProbe(ctx(), store.DefaultProjectID, m.ID)
	if err != nil || p.Online == nil || !*p.Online {
		t.Fatalf("最近一条探测记录 = %+v, %v，要在线", p, err)
	}
	a, err := e.svc.Get(ctx(), local, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a.Probe == nil || a.Probe.Online == nil || !*a.Probe.Online || a.Probe.Address != "127.0.0.1" || a.Probe.ProbedAt == "" {
		t.Fatalf("资产视图的探测状态 = %+v", a.Probe)
	}
	if serviceStatesOf(a.Probe.Services)["ssh"] != "available" {
		t.Fatalf("资产视图里 ssh 的状态 = %+v", a.Probe.Services)
	}
	if !auditHas(t, e, access.ActAssetProbe, store.ResultOK) {
		t.Fatal("手工探测成功后没有结果审计")
	}
}

// 探测中途取消：只有 SSH 端口在等待，取消后这台设备没有探测记录，结果审计记为取消，事件里标记为已取消。
func TestProbeCancelledDuringIdentifyWritesNoRow(t *testing.T) {
	e := probeEnv(t, &scopeConfirm{answer: true})
	var sshHits atomic.Int64
	e.svc.ports = probePorts{winrmHTTP: closedPort(t), winrmHTTPS: closedPort(t), ssh: listenPort(t, &sshHits, blackhole)}
	m := manualDevice(t, e, "lab01", true)

	cctx, cancel := context.WithCancel(ctx())
	defer cancel()
	done := make(chan []ProbeOutcome, 1)
	go func() {
		out, _ := e.svc.Probe(cctx, local, []string{m.ID})
		done <- out
	}()
	deadline := time.Now().Add(5 * time.Second)
	for sshHits.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("SSH 端口没有收到连接")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	out := <-done
	if out[0].Error != CodeProbeCanceled {
		t.Fatalf("取消后的错误码 = %q，要 %q", out[0].Error, CodeProbeCanceled)
	}
	if _, err := e.db.Assets().LatestProbe(ctx(), store.DefaultProjectID, m.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("取消的探测不应写入记录，实际 err = %v", err)
	}
	if !auditHas(t, e, access.ActAssetProbe, store.ResultCancelled) {
		t.Fatal("取消的探测没有记为取消的结果审计")
	}
}

// 定时探测：关闭时零流量；开启后的第一个周期马上扫描；之后每个间隔扫描一轮；只扫描授权范围内的设备，
// 未授权的设备不进入 Guard，因此不产生拒绝审计。
func TestScheduledProbeFollowsSwitchAndScope(t *testing.T) {
	e := probeEnv(t, &scopeConfirm{answer: true})
	var contacts atomic.Int64
	e.svc.ports = probePorts{winrmHTTP: closedPort(t), winrmHTTPS: closedPort(t), ssh: listenPort(t, &contacts, sshBanner)}
	authorized := manualDevice(t, e, "lab01", true)
	unauthorized := manualDevice(t, e, "lab02", false)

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
	if n := contacts.Load(); n != 0 {
		t.Fatalf("定时探测关闭时收到了 %d 个连接", n)
	}

	setSwitch(true)
	last = e.svc.probeTick(ctx(), t0.Add(time.Minute), last)
	scanned := contacts.Load()
	if scanned != 1 {
		t.Fatalf("开启后的第一个周期应扫描一轮（授权设备 1 个连接），实际 %d 个", scanned)
	}
	if _, err := e.db.Assets().LatestProbe(ctx(), store.DefaultProjectID, authorized.ID); err != nil {
		t.Fatalf("授权设备应有探测记录：%v", err)
	}
	if _, err := e.db.Assets().LatestProbe(ctx(), store.DefaultProjectID, unauthorized.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("未授权设备不应有探测记录，实际 err = %v", err)
	}
	if auditHas(t, e, access.ActAssetProbeScheduled, store.ResultDenied) {
		t.Fatal("定时探测不应为未授权设备产生拒绝审计（它们应在 PartitionInScope 处被筛掉）")
	}

	last = e.svc.probeTick(ctx(), t0.Add(2*time.Minute), last) // 间隔（5 分钟）未到
	if contacts.Load() != scanned {
		t.Fatal("间隔未到却又扫描了一轮")
	}
	_ = e.svc.probeTick(ctx(), t0.Add(7*time.Minute), last) // 间隔已到
	if contacts.Load() == scanned {
		t.Fatal("间隔已到却没有扫描")
	}
}

// 定时探测的拨号被拒绝（解析结果落入排除网段）：不发出连接，拒绝仍然写入审计（允许时定时探测不写审计）。
func TestScheduledProbeDialDenialIsAuditedWithoutContact(t *testing.T) {
	e := probeEnv(t, &scopeConfirm{answer: true})
	var contacts atomic.Int64
	e.svc.ports = probePorts{winrmHTTP: closedPort(t), winrmHTTPS: closedPort(t), ssh: listenPort(t, &contacts, sshBanner)}
	seedWorkstations(t, e)
	e.openDomain(t)
	allow := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	if _, err := e.applyScope(allow, e.previewScope(t, allow).Digest); err != nil {
		t.Fatal(err)
	}
	// WS01 没有台账 IP，所以 Check 看不到地址；解析到的 127.0.0.1 在排除网段里，只在拨号时被拒绝。
	deny := ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindCIDR, Effect: store.ScopeDeny, Pattern: "127.0.0.0/8"}
	if _, err := e.applyScope(deny, e.previewScope(t, deny).Digest); err != nil {
		t.Fatal(err)
	}
	ws := byHost(t, e, "WS01")

	e.svc.probeSweep(ctx())
	if n := contacts.Load(); n != 0 {
		t.Fatalf("拨号被拒绝的设备收到了 %d 个连接", n)
	}
	if !auditHas(t, e, access.ActAssetProbeScheduled, store.ResultDenied) {
		t.Fatal("定时探测的拨号被拒绝，但没有拒绝审计")
	}
	p, err := e.db.Assets().LatestProbe(ctx(), store.DefaultProjectID, ws.ID)
	if err != nil || p.Online != nil {
		t.Fatalf("拨号被拒绝应记为「未能判断」的探测记录，实际 %+v, %v", p, err)
	}
	if byHost(t, e, "WS01").Authorization != store.AuthAuthorized {
		t.Fatal("探测被拒绝不应改变授权状态")
	}
}

// 目录设备：探测到的地址与台账不同时，回填台账 IP（来源为探测）；授权状态不变。
func TestProbeBackfillsDirectoryDeviceIP(t *testing.T) {
	e := probeEnv(t, &scopeConfirm{answer: true})
	var sshHits atomic.Int64
	e.svc.ports = probePorts{winrmHTTP: closedPort(t), winrmHTTPS: closedPort(t), ssh: listenPort(t, &sshHits, sshBanner)}
	seedWorkstations(t, e)
	e.openDomain(t)
	allow := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	if _, err := e.applyScope(allow, e.previewScope(t, allow).Digest); err != nil {
		t.Fatal(err)
	}
	ws := byHost(t, e, "WS01")

	out, err := e.svc.Probe(ctx(), local, []string{ws.ID})
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Error != "" || out[0].Address != "127.0.0.1" {
		t.Fatalf("目录设备的探测结果 = %+v", out[0])
	}
	got := byHost(t, e, "WS01")
	if got.IP != "127.0.0.1" || got.FieldSources["ip"].Source != store.FieldSourceProbe {
		t.Fatalf("台账 IP 应由探测回填：IP = %q，来源 = %+v", got.IP, got.FieldSources["ip"])
	}
	if got.Authorization != store.AuthAuthorized {
		t.Fatal("回填 IP 不应改变授权状态（落入排除网段才会收回）")
	}
}

// 间隔设置的边界与审计：超出 5 分钟到 24 小时的间隔被拒绝，并且记入审计；合法值持久化。
func TestProbeConfigValidatesIntervalAndAudits(t *testing.T) {
	e := probeEnv(t, &scopeConfirm{answer: true})
	cur, err := e.svc.ProbeConfig(ctx(), local)
	if err != nil || !cur.Enabled || cur.IntervalSec != defaultProbeIntervalSec {
		t.Fatalf("默认设置 = %+v, %v，要开启且间隔 1800 秒", cur, err)
	}

	if _, err := e.svc.SetProbeConfig(ctx(), local, ProbeConfig{Enabled: true, IntervalSec: 60}); codeOf(err) != errs.CodeInvalidArgument {
		t.Fatalf("间隔 60 秒的错误码 = %q，要 %q", codeOf(err), errs.CodeInvalidArgument)
	}
	if !auditHas(t, e, access.ActAssetProbeConfig, store.ResultError) {
		t.Fatal("非法间隔被拒绝，但没有记入审计")
	}

	if _, err := e.svc.SetProbeConfig(ctx(), local, ProbeConfig{Enabled: false, IntervalSec: 3600}); err != nil {
		t.Fatal(err)
	}
	cur, err = e.svc.ProbeConfig(ctx(), local)
	if err != nil || cur.Enabled || cur.IntervalSec != 3600 {
		t.Fatalf("保存后的设置 = %+v, %v，要关闭且间隔 3600 秒", cur, err)
	}
}
