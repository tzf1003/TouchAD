//go:build winhost

package app

// CI windows-latest 本机靶机上的服务层端到端测试（plan §9.4）：范围判定 → 真实 WinRM 拨号 → 授权后 hostname 有输出 → 撤销后会话被关闭。
// 环境由 deploy/windows-ci/setup-winhost.ps1 准备（TOUCHAD_WINHOST=1、账号、证书 PEM 文件路径）。
// 设备档案与凭据是测试内的假实现：设备连接配置的正式存储尚未接入，见 PR 说明。台账、Guard、服务与 WinRM 拨号都是真实的。

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	remotesvc "github.com/tzf1003/touchad/internal/service/remote"
	"github.com/tzf1003/touchad/internal/session"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const (
	winhostCredID = "winhost-cred"
	winhostReason = "授权已变更，已断开远程会话"
)

// winhostCfg 从环境变量读取本机靶机的账号与证书。
type winhostCfg struct{ user, pass, certPEM string }

func winhostFromEnv(t *testing.T) winhostCfg {
	t.Helper()
	if os.Getenv("TOUCHAD_WINHOST") != "1" {
		t.Skip("未设置 TOUCHAD_WINHOST=1；先在可丢弃的 Windows 机器上运行 deploy/windows-ci/setup-winhost.ps1")
	}
	c := winhostCfg{user: os.Getenv("TOUCHAD_WINHOST_USER"), pass: os.Getenv("TOUCHAD_WINHOST_PASSWORD")}
	if c.user == "" || c.pass == "" {
		t.Fatal("缺少 TOUCHAD_WINHOST_USER / TOUCHAD_WINHOST_PASSWORD")
	}
	b, err := os.ReadFile(os.Getenv("TOUCHAD_WINHOST_CERT_PEM"))
	if err != nil {
		t.Fatal(err)
	}
	c.certPEM = string(b)
	return c
}

// winhostCreds 是测试内的凭据：账号与口令来自环境变量。
type winhostCreds struct{ user, pass string }

func (c winhostCreds) Info(_ context.Context, id string) (credential.Info, error) {
	return credential.Info{ID: id, Username: c.user}, nil
}

func (c winhostCreds) Resolve(ctx context.Context, id string) (credential.Resolved, error) {
	info, err := c.Info(ctx, id)
	if err != nil {
		return credential.Resolved{}, err
	}
	return credential.Resolved{Info: info, Secret: secret.FromString(c.pass)}, nil
}

// winhostDevices 是测试内的设备档案。
type winhostDevices map[string]remotesvc.Device

func (d winhostDevices) Device(_ context.Context, id string) (remotesvc.Device, error) {
	if v, ok := d[id]; ok {
		return v, nil
	}
	return remotesvc.Device{}, errors.New("设备不存在")
}

// winhostResolver 把任何名字解析到本机回环：靶机就是本机。
type winhostResolver struct{}

func (winhostResolver) LookupHost(context.Context, string) ([]string, error) {
	return []string{"127.0.0.1"}, nil
}

func (winhostResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, errors.New("测试中不解析 SRV")
}

type winhostConfirm struct{}

func (winhostConfirm) Confirm(context.Context, access.ConfirmRequest) (bool, error) {
	return true, nil
}

// countListener 在回环上计数收到的连接并立即关闭。被拒绝的远程请求不应有任何连接到达它（plan §9.4：没有 WS-Man 请求发出）。
type countListener struct {
	ln       net.Listener
	accepted atomic.Int64
}

func newCountListener(t *testing.T) *countListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &countListener{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c.accepted.Add(1)
			_ = conn.Close()
		}
	}()
	return c
}

func (c *countListener) port() int { return c.ln.Addr().(*net.TCPAddr).Port }

func winhostDenyCode(err error) string {
	var de *access.DeniedError
	if errors.As(err, &de) {
		return de.Code
	}
	return ""
}

// seedWinHostAsset 在台账登记一台手工资产；allow 为真时再加一条资产级 allow 规则，返回规则 ID。
func seedWinHostAsset(t *testing.T, st store.Store, host, ip string, allow bool) (asset, rule string) {
	t.Helper()
	ctx := context.Background()
	asset = store.NewID()
	if err := st.Assets().Create(ctx, store.Asset{ID: asset, ProjectID: store.DefaultProjectID,
		Source: store.AssetSourceManual, Hostname: host, IP: ip}); err != nil {
		t.Fatal(err)
	}
	if !allow {
		return asset, ""
	}
	rule = store.NewID()
	if err := st.Scopes().CreateHostScope(ctx, store.HostScope{ID: rule, ProjectID: store.DefaultProjectID,
		Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, AssetID: asset, CreatedBy: string(access.Local("tester"))}); err != nil {
		t.Fatal(err)
	}
	return asset, rule
}

// TestWinHostRemoteScope：HTTPS 与 HTTP + NTLM 各跑一遍。
func TestWinHostRemoteScope(t *testing.T) {
	cfg := winhostFromEnv(t)
	t.Run("HTTP+NTLM", func(t *testing.T) { runWinHostScope(t, cfg, 5985, false) })
	t.Run("HTTPS+NTLM", func(t *testing.T) { runWinHostScope(t, cfg, 5986, true) })
}

func runWinHostScope(t *testing.T, cfg winhostCfg, port int, https bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	g := access.NewGuard(st, audit.New(st.Audit()), nil, nil)
	g.SetResolver(winhostResolver{})
	g.SetConfirmer(winhostConfirm{})

	counter := newCountListener(t)
	outside, _ := seedWinHostAsset(t, st, "outside.touchad.test", "127.0.0.2", false)
	inside, rule := seedWinHostAsset(t, st, "localhost", "127.0.0.1", true)
	devs := winhostDevices{
		outside: {ID: outside, Name: "outside", Protocol: remote.ProtocolWinRM, Port: counter.port(), HTTPS: https, Auth: "ntlm"},
		inside:  {ID: inside, Name: "inside", Protocol: remote.ProtocolWinRM, Port: port, HTTPS: https, Auth: "ntlm", CAPEM: cfg.certPEM},
	}
	svc := remotesvc.New(g, remotesvc.Deps{Devices: devs, Credentials: winhostCreds{user: cfg.user, pass: cfg.pass}, Dialer: remoteDialer{}}, 0)
	var mu sync.Mutex
	var statuses []remotesvc.Status
	svc.SetNotify(func(s remotesvc.Status) { mu.Lock(); statuses = append(statuses, s); mu.Unlock() })
	t.Cleanup(svc.Close)
	op := access.Local("tester")

	// 1. 未授权：范围判定拒绝，计数监听器收不到任何连接。
	if _, err := svc.Connect(ctx, op, outside, winhostCredID, nil); winhostDenyCode(err) != access.CodeOutOfScope {
		t.Fatalf("未授权设备应以 %s 拒绝，实际 %v", access.CodeOutOfScope, err)
	}
	time.Sleep(200 * time.Millisecond)
	if n := counter.accepted.Load(); n != 0 {
		t.Fatalf("被拒绝的设备收到 %d 个连接，应为 0", n)
	}

	// 2. 授权后：hostname 有输出。
	if _, err := svc.Connect(ctx, op, inside, winhostCredID, nil); err != nil {
		t.Fatalf("授权后应能连接：%v", err)
	}
	var out bytes.Buffer
	req := remotesvc.ExecRequest{AssetID: inside, CredentialID: winhostCredID, Spec: remote.Command{Line: "hostname"}, ReadOnly: true}
	res, err := svc.Exec(ctx, op, req, &out, io.Discard)
	if err != nil {
		t.Fatalf("授权后 hostname 应执行：%v", err)
	}
	if res.ExitCode != 0 || strings.TrimSpace(out.String()) == "" {
		t.Fatalf("hostname 应有输出：exit=%d stdout=%q", res.ExitCode, out.String())
	}

	// 3. 撤销：删规则后经资产服务的撤销通知（与 app 里的 remoteRevoker 同一路径）断开会话。
	if err := st.Scopes().DeleteHostScope(ctx, store.DefaultProjectID, rule); err != nil {
		t.Fatal(err)
	}
	if n := (remoteRevoker{s: svc}).RevokeAssets(ctx, store.DefaultProjectID, []string{inside}); n != 1 {
		t.Fatalf("撤销应断开 1 个会话，实际 %d", n)
	}
	if left := svc.Sessions(); len(left) != 0 {
		t.Fatalf("撤销后仍有 %d 个会话", len(left))
	}
	mu.Lock()
	closed := false
	for _, s := range statuses {
		if s.AssetID == inside && s.State == session.StateIdle && s.Reason == winhostReason {
			closed = true
		}
	}
	mu.Unlock()
	if !closed {
		t.Fatal("撤销后应收到 idle 状态事件，并带原因")
	}
	if _, err := svc.Exec(ctx, op, req, io.Discard, io.Discard); winhostDenyCode(err) != access.CodeOutOfScope {
		t.Fatalf("撤销后再执行应以 %s 拒绝，实际 %v", access.CodeOutOfScope, err)
	}
}
