package winrm

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mwinrm "github.com/masterzen/winrm"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
)

// 口令所有权（#103 评审 B1）：调用方在 New 之后清零自己的口令（服务层 Dial 返回后即如此），
// Client 之后的所有请求——主连接、旁路 Signal/Delete、Kerberos 重建用的同一份 Target——仍要带着正确口令。
// 用「核对 Basic 口令的 HTTPS 假 WinRS 服务端」证明：口令被清零则 401。

const secretTestPassword = "s3cret-pw!"

type httpsFake struct {
	srv       *httptest.Server
	fake      *fakeTransport
	authFails atomic.Int64
	hits      atomic.Int64 // 到达服务端的请求总数（含认证失败的）
	target    Target
}

func newHTTPSFake(t *testing.T, f *fakeTransport) *httpsFake {
	t.Helper()
	h := &httpsFake{fake: f}
	h.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits.Add(1)
		u, p, ok := r.BasicAuth()
		if !ok || u != "u" || p != secretTestPassword {
			h.authFails.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		resp, err := f.respond(string(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(resp))
	}))
	h.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	h.srv.StartTLS()
	t.Cleanup(h.srv.Close)
	host, portS, _ := net.SplitHostPort(h.srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portS)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.srv.Certificate().Raw}))
	h.target = Target{
		Host: host, Addr: loopbackAddr(), HTTPS: true, Port: port, Auth: AuthBasic, Username: "u",
		Password: secret.FromString(secretTestPassword), TLS: TLSOptions{CAPEM: pemText}, OperationTimeout: 2 * time.Second,
	}
	return h
}

// New 之后调用方清零自己的口令：同一 Client 上连续两次 Exec 仍然成功。
func TestHTTPSExecSurvivesCallerZeroingPassword(t *testing.T) {
	h := newHTTPSFake(t, &fakeTransport{finished: true})
	orig := h.target.Password
	c, err := New(h.target)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	orig.Zero() // 服务层 Dial 返回后的 defer res.Secret.Zero()

	for i := 0; i < 2; i++ {
		if _, err := c.Run(context.Background(), "x", io.Discard, io.Discard); err != nil {
			t.Fatalf("第 %d 次 Run 失败（口令被清零？）: %v", i+1, err)
		}
	}
	if n := h.authFails.Load(); n != 0 {
		t.Fatalf("服务端见到 %d 次错误口令", n)
	}
}

// 取消 → 旁路连接发 Signal；Signal 无效 → killGrace 后经旁路删除 shell。旁路是 Client 后建的连接，口令同样不能为零。
func TestHTTPSKillPathUsesPasswordAfterCallerZeroes(t *testing.T) {
	old := killGrace
	killGrace = 100 * time.Millisecond
	defer func() { killGrace = old }()

	f := &fakeTransport{chunk: []byte("tick"), ignoreSignal: true}
	h := newHTTPSFake(t, f)
	orig := h.target.Password
	c, err := New(h.target)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	orig.Zero()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// 等命令已在远端跑起来（OpenShell、ExecuteCommand、首个 Receive 都到达）再取消；
	// 固定延时在负载高时可能先于启动触发，Run 在建 shell 阶段就被取消，根本不会发 Signal（N3 偶发失败的原因）。
	go func() {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			f.mu.Lock()
			n := f.requests
			f.mu.Unlock()
			if n >= 3 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
	}()
	_ = within(t, 15*time.Second, "Run(取消+强杀)", func() error {
		_, err := c.Run(ctx, "x", io.Discard, io.Discard)
		_ = err
		return nil
	})
	f.mu.Lock()
	signals, deletes := f.signals, f.deletes
	f.mu.Unlock()
	if signals == 0 {
		t.Fatal("取消后应经旁路发 Signal")
	}
	if deletes == 0 {
		t.Fatal("Signal 无效时应经旁路删除 shell")
	}
	if n := h.authFails.Load(); n != 0 {
		t.Fatalf("旁路连接带了错误口令：服务端见到 %d 次 401", n)
	}
}

// 连接被重建（Kerberos 的 renewLocked 与此同路径）后，新连接仍带原口令。
func TestRenewLockedKeepsPassword(t *testing.T) {
	h := newHTTPSFake(t, &fakeTransport{finished: true})
	orig := h.target.Password
	c, err := New(h.target)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	orig.Zero()

	c.main.pmu.Lock()
	err = c.main.renewLocked()
	c.main.pmu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(context.Background(), "x", io.Discard, io.Discard); err != nil {
		t.Fatalf("重建连接后 Run 失败: %v", err)
	}
	if n := h.authFails.Load(); n != 0 {
		t.Fatalf("重建后的连接带了错误口令：%d 次 401", n)
	}
}

// Client 自己的副本在 Close 时清零（不再把口令留在内存里）。
func TestClientCloseZeroesPasswordCopy(t *testing.T) {
	h := newHTTPSFake(t, &fakeTransport{finished: true})
	c, err := New(h.target)
	if err != nil {
		t.Fatal(err)
	}
	held := c.target.Password.Reveal()
	_ = c.Close()
	for _, b := range held {
		if b != 0 {
			t.Fatal("Close 后 Client 持有的口令副本应已清零")
		}
	}
	if len(h.target.Password.Reveal()) == 0 {
		t.Fatal("Close 不应清零调用方的原件")
	}
}

// 评审 B2：Run 在途时 Close——不得有数据竞争（-race），Run 返回，口令副本最终清零。
func TestCloseDuringRunNoRaceAndZeroes(t *testing.T) {
	release := make(chan struct{})
	h := newHTTPSFake(t, &fakeTransport{holdReceive: release})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	c, err := New(h.target)
	if err != nil {
		t.Fatal(err)
	}
	held := c.main.pwbufs[0]
	done := make(chan error, 1)
	go func() {
		_, err := c.Run(context.Background(), "x", io.Discard, io.Discard)
		done <- err
	}()
	// 等 Receive 长轮询到达服务端
	deadline := time.Now().Add(5 * time.Second)
	for h.hits.Load() < 3 && time.Now().Before(deadline) { // OpenShell、ExecuteCommand、Receive
		time.Sleep(10 * time.Millisecond)
	}
	_ = c.Close()
	_ = within(t, 10*time.Second, "Run(Close 之后)", func() error {
		if err := <-done; err == nil {
			t.Error("Close 打断了在途 Run，应返回错误")
		}
		return nil
	})
	// 最后一个在途请求退出后清零
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c.main.mu.Lock()
		n := c.main.inflight
		c.main.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.main.mu.Lock()
	defer c.main.mu.Unlock()
	for _, b := range held {
		if b != 0 {
			t.Fatal("在途请求退出后口令副本应已清零")
		}
	}
	if h.authFails.Load() != 0 {
		t.Fatalf("Close 过程中出现了错误口令的认证：%d 次", h.authFails.Load())
	}
}

// Close 之后：post 与 renew 直接返回 ErrClosed，不向服务端发任何请求（也就不会带全 0 口令认证）。
func TestPostAndRenewAfterCloseSendNothing(t *testing.T) {
	h := newHTTPSFake(t, &fakeTransport{finished: true})
	c, err := New(h.target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(context.Background(), "x", io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	before := h.hits.Load()
	_ = c.Close()
	_ = c.Close() // 可重复

	c.main.pmu.Lock()
	rerr := c.main.renewLocked()
	c.main.pmu.Unlock()
	if !errors.Is(rerr, ErrClosed) {
		t.Fatalf("Close 后 renew 应返回 ErrClosed，实际 %v", rerr)
	}
	if _, perr := c.main.post(context.Background(), mwinrm.NewOpenShellRequest(c.main.uri, c.params(time.Second))); !errors.Is(perr, ErrClosed) {
		t.Fatalf("Close 后 post 应返回 ErrClosed，实际 %v", perr)
	}
	if _, err := c.Run(context.Background(), "x", io.Discard, io.Discard); !errors.Is(err, ErrClosed) {
		t.Fatalf("Close 后 Run 应返回 ErrClosed，实际 %v", err)
	}
	if _, err := c.sideConn(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Close 后旁路连接应返回 ErrClosed，实际 %v", err)
	}
	if n := h.hits.Load(); n != before {
		t.Fatalf("Close 之后不应再有任何请求到达服务端：%d → %d", before, n)
	}
}

// Exec 在会话关闭后给出结构化错误码。
func TestExecAfterCloseIsCoded(t *testing.T) {
	h := newHTTPSFake(t, &fakeTransport{finished: true})
	c, err := New(h.target)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	_, err = c.Exec(context.Background(), remote.Command{Line: "x"}, remote.Streams{})
	var de *diag.Error
	if !errors.As(err, &de) || de.Code != CodeSessionClosed || !errors.Is(err, ErrClosed) {
		t.Fatalf("应为 %s，实际 %v", CodeSessionClosed, err)
	}
}

// New 失败路径清零 Client 的副本（调用方原件不动）。
func TestNewFailureZeroesCopy(t *testing.T) {
	pw := secret.FromString("s3cret")
	tg := Target{Host: "h", Addr: loopbackAddr(), HTTPS: true, Auth: AuthBasic, Username: "u", Password: pw, TLS: TLSOptions{CAPEM: "not a pem"}}
	owned := tg
	owned.Password = secret.New(tg.Password.Reveal())
	held := owned.Password.Reveal()
	if _, err := newOwned(owned); err == nil {
		t.Fatal("无效 CA 应使 New 失败")
	}
	for _, b := range held {
		if b != 0 {
			t.Fatal("New 失败后口令副本应已清零")
		}
	}
	if string(pw.Reveal()) != "s3cret" {
		t.Fatal("调用方原件不应被清零")
	}
	if _, err := New(tg); err == nil {
		t.Fatal("无效 CA 应使 New 失败")
	}
	if string(pw.Reveal()) != "s3cret" {
		t.Fatal("New 失败后调用方原件不应被清零")
	}
}

// 口令副本在「最后一个在途请求退出」之后才清零：Close 时仍有在途请求就不能提前清零（评审 B2）。
func TestConnZeroesPasswordOnlyAfterLastInflightEnds(t *testing.T) {
	m, err := buildConn(Target{Host: "h", Addr: loopbackAddr(), HTTPS: true, Auth: AuthBasic, Username: "u", Password: secret.FromString("pw"), TLS: TLSOptions{SkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	held := m.pwbufs[0]
	if err := m.begin(); err != nil {
		t.Fatal(err)
	}
	m.Close()
	if string(held) != "pw" {
		t.Fatalf("在途请求还在读口令，Close 不能提前清零：%q", held)
	}
	if err := m.begin(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Close 后不再接受新请求，实际 %v", err)
	}
	m.end()
	for _, b := range held {
		if b != 0 {
			t.Fatal("最后一个在途请求退出后应清零")
		}
	}
}

// -race：多个 Run 并发进行时随机 Close，不得有数据竞争，也不得出现错误口令的认证。
func TestCloseRacesWithManyRuns(t *testing.T) {
	for round := 0; round < 5; round++ {
		h := newHTTPSFake(t, &fakeTransport{finished: true})
		c, err := New(h.target)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 20; j++ {
					if _, err := c.Run(context.Background(), "x", io.Discard, io.Discard); err != nil {
						return
					}
				}
			}()
		}
		time.Sleep(time.Duration(round) * 3 * time.Millisecond)
		_ = c.Close()
		wg.Wait()
		if n := h.authFails.Load(); n != 0 {
			t.Fatalf("round %d：Close 竞争中出现 %d 次错误口令认证", round, n)
		}
	}
}
