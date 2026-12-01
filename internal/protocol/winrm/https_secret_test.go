package winrm

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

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
	target    Target
}

func newHTTPSFake(t *testing.T, f *fakeTransport) *httpsFake {
	t.Helper()
	h := &httpsFake{fake: f}
	h.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		Host: host, HTTPS: true, Port: port, Auth: AuthBasic, Username: "u",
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
	time.AfterFunc(200*time.Millisecond, cancel)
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
