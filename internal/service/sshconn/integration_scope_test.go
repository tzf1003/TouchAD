//go:build integration

package sshconn

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/sshx"
	"github.com/tzf1003/touchad/internal/remote"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
	"github.com/tzf1003/touchad/internal/session"
	"github.com/tzf1003/touchad/internal/store"
)

// countingListener 只计数 Accept，进来的连接立即关闭：当作靶机，证明「拒绝发生在拨号之前」。
type countingListener struct {
	ln       net.Listener
	accepted atomic.Int64
}

func listenCounting(t *testing.T, addr string) *countingListener {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("无法监听 %s：%v", addr, err)
	}
	c := &countingListener{ln: ln}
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

func (c *countingListener) port() int { return c.ln.Addr().(*net.TCPAddr).Port }

// countingResolver 是注入 Guard 的假解析器：返回固定地址并计数，用来证明解析只发生一次。
type countingResolver struct {
	addrs []string
	calls atomic.Int64
}

func (r *countingResolver) LookupHost(context.Context, string) ([]string, error) {
	r.calls.Add(1)
	return r.addrs, nil
}

func (r *countingResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, errors.New("测试中不解析 SRV")
}

// dialSpy 记录每一次拨号（主机密钥抓取与正式连接）的目标地址，返回读取函数。
func dialSpy(e *labEnv) func() []string {
	var mu sync.Mutex
	var seen []string
	record := func(ep sshx.Endpoint) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, net.JoinHostPort(ep.Addr.String(), strconv.Itoa(ep.Port)))
	}
	dial, fetch := e.svc.dial, e.svc.fetch
	e.svc.dial = func(ctx context.Context, ep sshx.Endpoint, auth sshx.Auth, verify sshx.HostKeyVerifier, report diag.Reporter) (remote.Session, error) {
		record(ep)
		return dial(ctx, ep, auth, verify, report)
	}
	e.svc.fetch = func(ctx context.Context, ep sshx.Endpoint) (sshx.HostKey, error) {
		record(ep)
		return fetch(ctx, ep)
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// createScope 直接写入一条范围规则（测试台账；规则写入路径本身由其他用例覆盖）。
func createScope(t *testing.T, st store.Store, s store.HostScope) {
	t.Helper()
	s.ID, s.ProjectID, s.CreatedBy = store.NewID(), store.DefaultProjectID, string(op)
	if err := st.Scopes().CreateHostScope(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

// deniedConnectAudited 审计里是否有一条 remote.ssh_connect 的拒绝记录。
func deniedConnectAudited(t *testing.T, e *labEnv) bool {
	t.Helper()
	recs, _, err := e.rec.List(context.Background(), store.AuditFilter{Action: access.ActRemoteSSHConnect, Result: store.ResultDenied}, store.Page{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	return len(recs) > 0
}

// TestLabScopeAcceptance 是计划 §9.3 的 SSH 靶场验收：靶机登记为手工设备，IP 与端口都是靶场的，没有地址覆盖参数。
func TestLabScopeAcceptance(t *testing.T) {
	ctx := context.Background()

	t.Run("未授权：拒绝发生在拨号之前，靶机零连接，审计有记录", func(t *testing.T) {
		e := labSetup(t, labPort)
		dialed := dialSpy(e)
		target := listenCounting(t, "127.0.0.1:0")
		outside := seedLabAsset(t, e.st, "outside.touchad.test", false)
		_, err := e.svc.Connect(ctx, op, ConnectInput{Target: Target{ProjectID: store.DefaultProjectID, AssetID: outside}, CredentialID: e.pwID})
		if denyCode(err) != access.CodeOutOfScope {
			t.Fatalf("未授权必须以 %s 拒绝：%v", access.CodeOutOfScope, err)
		}
		time.Sleep(200 * time.Millisecond) // 给可能已经到达的连接留出被 Accept 的时间
		if n := target.accepted.Load(); n != 0 || len(dialed()) != 0 {
			t.Fatalf("未授权时靶机收到 %d 个连接，拨号记录 %v", n, dialed())
		}
		if !deniedConnectAudited(t, e) {
			t.Fatal("拒绝必须写入审计")
		}
		// 对照：已授权的资产拨的是同一个端口，证明上面的零连接不是计数器失效造成的。
		control := seedLabAsset(t, e.st, "control.touchad.test", true)
		setSSHPort(t, e.st, control, target.port())
		_, _ = e.svc.Connect(ctx, op, ConnectInput{Target: Target{ProjectID: store.DefaultProjectID, AssetID: control}, CredentialID: e.pwID})
		if target.accepted.Load() == 0 {
			t.Fatal("对照连接没有到达监听器，计数失效")
		}
	})

	t.Run("授权后执行命令；撤销后会话被关闭并带原因，再执行被拒，撤销后仍能删除主机密钥", func(t *testing.T) {
		e := labSetup(t, labPort)
		var mu sync.Mutex
		var statuses []rsvc.Status
		e.svc.pool.SetNotify(func(st rsvc.Status) {
			mu.Lock()
			defer mu.Unlock()
			statuses = append(statuses, st)
		})
		s, err := e.svc.Connect(ctx, op, e.in(e.pwID))
		if err != nil {
			t.Fatal(err)
		}
		if out, code := run(t, s, "id"); code != 0 || !strings.Contains(out, "uid=") {
			t.Fatalf("授权后执行 id 应有输出：退出码 %d，输出 %q", code, out)
		}

		// 撤销与 internal/app/remote.go 的 remoteRevoker 走同一条路径：先删台账里的资产级放行，再按资产回收。
		rules, err := e.st.Scopes().ListHostScopes(ctx, store.DefaultProjectID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			if r.Kind == store.ScopeKindAsset && r.AssetID == e.asset {
				if err := e.st.Scopes().DeleteHostScope(ctx, store.DefaultProjectID, r.ID); err != nil {
					t.Fatal(err)
				}
			}
		}
		const reason = "授权已变更，已断开远程会话"
		if n := e.svc.pool.RevokeAssets(store.DefaultProjectID, []string{e.asset}, reason); n != 1 {
			t.Fatalf("撤销应断开 1 个会话，实际 %d", n)
		}
		mu.Lock()
		got := append([]rsvc.Status(nil), statuses...)
		mu.Unlock()
		closed := false
		for _, st := range got {
			closed = closed || (st.AssetID == e.asset && st.State == session.StateIdle && st.Reason == reason)
		}
		if !closed {
			t.Fatalf("remote:status 应带撤销原因，实际 %+v", got)
		}
		if _, err := s.Exec(ctx, remote.Command{Line: "id"}, remote.Streams{}); denyCode(err) != access.CodeOutOfScope {
			t.Fatalf("撤销后再执行必须以 %s 被拒：%v", access.CodeOutOfScope, err)
		}
		kh, err := e.svc.ListKnownHosts(ctx, store.DefaultProjectID)
		if err != nil || len(kh) != 1 {
			t.Fatalf("应有一条已固定的主机密钥：err=%v 条数=%d", err, len(kh))
		}
		if err := e.svc.ForgetKnownHost(ctx, op, store.DefaultProjectID, kh[0].ID); err != nil {
			t.Fatalf("撤销授权后仍应能删除主机密钥：%v", err)
		}
	})

	t.Run("网段允许规则授权；再加覆盖靶机地址的排除规则：已有会话被关闭，新连接在拨号前被拒", func(t *testing.T) {
		e := labSetup(t, labPort)
		dialed := dialSpy(e)
		cidr := seedLabAsset(t, e.st, "cidr.touchad.test", false)
		setSSHPort(t, e.st, cidr, labPort)
		in := ConnectInput{Target: Target{ProjectID: store.DefaultProjectID, AssetID: cidr}, CredentialID: e.pwID}
		createScope(t, e.st, store.HostScope{Kind: store.ScopeKindCIDR, Effect: store.ScopeAllow, Pattern: "127.0.0.0/8"})
		s, err := e.svc.Connect(ctx, op, in)
		if err != nil {
			t.Fatalf("网段允许规则应放行靶机地址：%v", err)
		}
		createScope(t, e.st, store.HostScope{Kind: store.ScopeKindCIDR, Effect: store.ScopeDeny, Pattern: "127.0.0.1/32"})
		e.svc.pool.SweepOutOfScope(ctx)
		if n := e.svc.pool.CountByAssets(store.DefaultProjectID, []string{cidr}); n != 0 {
			t.Fatalf("排除规则生效后已有会话应被关闭，仍有 %d 个", n)
		}
		_ = s.Close()
		before := len(dialed())
		if _, err := e.svc.Connect(ctx, op, in); denyCode(err) != access.CodeOutOfScope {
			t.Fatalf("排除规则之后的新连接必须以 %s 拒绝：%v", access.CodeOutOfScope, err)
		}
		if n := len(dialed()); n != before {
			t.Fatalf("被排除的新连接不应拨号，多出 %d 次", n-before)
		}
	})

	t.Run("假解析器：解析到另一台机器则拒绝且零连接；解析只一次，拨的是判定通过的地址", func(t *testing.T) {
		e := labSetup(t, labPort)
		dialed := dialSpy(e)
		decoy := listenCounting(t, net.JoinHostPort("127.0.0.2", strconv.Itoa(labPort)))
		probe := seedLabAsset(t, e.st, "probe.touchad.test", true)
		setSSHPort(t, e.st, probe, labPort)
		in := ConnectInput{Target: Target{ProjectID: store.DefaultProjectID, AssetID: probe}, CredentialID: e.pwID}

		e.svc.guard.SetResolver(&countingResolver{addrs: []string{"127.0.0.2"}})
		if _, err := e.svc.Connect(ctx, op, in); denyCode(err) != access.CodeOutOfScope {
			t.Fatalf("解析结果不含登记 IP 时必须以 %s 拒绝：%v", access.CodeOutOfScope, err)
		}
		time.Sleep(200 * time.Millisecond)
		if n := decoy.accepted.Load(); n != 0 || len(dialed()) != 0 {
			t.Fatalf("另一个监听器收到 %d 个连接，拨号记录 %v", n, dialed())
		}

		res := &countingResolver{addrs: []string{labIP, "127.0.0.2"}}
		e.svc.guard.SetResolver(res)
		s, err := e.svc.Connect(ctx, op, in)
		if err != nil {
			t.Fatalf("解析结果含登记 IP 时应可连接：%v", err)
		}
		_ = s.Close()
		if n := res.calls.Load(); n != 1 {
			t.Fatalf("解析应只发生一次，实际 %d 次", n)
		}
		want := net.JoinHostPort(labIP, strconv.Itoa(labPort))
		for _, a := range dialed() {
			if a != want {
				t.Fatalf("只应拨判定通过的地址 %s，实际拨了 %s", want, a)
			}
		}
		if n := decoy.accepted.Load(); n != 0 {
			t.Fatalf("另一个监听器不应收到连接，实际 %d 个", n)
		}
	})
}
