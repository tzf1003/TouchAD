package svcprobe

import (
	"context"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/certpin"
)

func loopback(t *testing.T) dialaddr.Addr {
	t.Helper()
	return dialaddr.Authorized(netip.MustParseAddr("127.0.0.1"))
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func probe(name Name, port int) Probe {
	return Probe{Name: name, Port: port, Host: "127.0.0.1", ConnectTimeout: 2 * time.Second, IdentifyTimeout: 3 * time.Second}
}

// 靶机：SSH 版本行由真实 TCP 监听提供；WinRM 由 httptest 提供真实 HTTP 与 TLS 应答。
func TestSSHBannerIsAvailable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	}()
	r, err := Check(context.Background(), probe(SSH, portOf(t, ln.Addr().String())), []dialaddr.Addr{loopback(t)})
	if err != nil {
		t.Fatal(err)
	}
	if r.State != Available {
		t.Fatalf("SSH 状态 = %s，期望 available（%s）", r.State, r.Detail)
	}
}

func TestSSHNonSSHServiceIsUnidentified(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	}()
	r, err := Check(context.Background(), probe(SSH, portOf(t, ln.Addr().String())), []dialaddr.Addr{loopback(t)})
	if err != nil {
		t.Fatal(err)
	}
	if r.State != Unidentified {
		t.Fatalf("非 SSH 服务状态 = %s，期望 unidentified", r.State)
	}
}

// WinRM 识别必须不带认证信息：服务端若看到 Authorization 头就说明本次探测在发送凭据，测试直接失败。
func TestWinRMIdentifySendsNoCredentials(t *testing.T) {
	var sawAuth bool
	var sawIdentify bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization") != ""
		body, _ := io.ReadAll(r.Body)
		sawIdentify = strings.Contains(string(body), "wsmid:Identify")
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = w.Write([]byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><wsmid:IdentifyResponse xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"/></s:Body></s:Envelope>`))
	}))
	defer srv.Close()

	r, err := Check(context.Background(), probe(WinRMHTTP, portOf(t, srv.Listener.Addr().String())), []dialaddr.Addr{loopback(t)})
	if err != nil {
		t.Fatal(err)
	}
	if r.State != Available {
		t.Fatalf("WinRM 状态 = %s，期望 available（%s）", r.State, r.Detail)
	}
	if sawAuth {
		t.Fatal("WinRM 识别请求携带了 Authorization 头：探测不得发送凭据")
	}
	if !sawIdentify {
		t.Fatal("服务端没有收到 WS-Man Identify 请求")
	}
}

func TestWinRMChallengeMeansAuthRequired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("WWW-Authenticate", "Negotiate")
		w.Header().Add("WWW-Authenticate", "NTLM")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	r, err := Check(context.Background(), probe(WinRMHTTP, portOf(t, srv.Listener.Addr().String())), []dialaddr.Addr{loopback(t)})
	if err != nil {
		t.Fatal(err)
	}
	if r.State != AuthRequired {
		t.Fatalf("状态 = %s，期望 auth_required", r.State)
	}
	if r.Detail != "需要认证：Negotiate, NTLM" {
		t.Fatalf("说明 = %q，应只列认证方案名", r.Detail)
	}
}

// tlsWinRM 起一个 TLS 的 WinRM 端点：计数收到的请求；未认证时回 401，与 TestWinRMChallengeMeansAuthRequired 同理。
func tlsWinRM(t *testing.T, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Add("WWW-Authenticate", "Negotiate")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func serverPEM(srv *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

// httpsCheck 以 name 作为证书校验名探测 srv 的 WinRM HTTPS；拨号地址是本机回环（视为已授权）。
func httpsCheck(t *testing.T, srv *httptest.Server, name string, pins []string, caPEM string) Result {
	t.Helper()
	p := probe(WinRMHTTPS, portOf(t, srv.Listener.Addr().String()))
	p.Host, p.Pins, p.CAPEM = name, pins, caPEM
	r, err := Check(context.Background(), p, []dialaddr.Addr{loopback(t)})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// 设备 CA 信任该证书：校验通过后才发送一次未认证的 Identify。
func TestWinRMHTTPSTrustedByDeviceCA(t *testing.T) {
	var hits atomic.Int64
	srv := tlsWinRM(t, &hits)
	r := httpsCheck(t, srv, "127.0.0.1", nil, serverPEM(srv))
	if r.State != AuthRequired {
		t.Fatalf("状态 = %s，期望 auth_required（%s）", r.State, r.Detail)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("校验通过后应发送一次识别请求，实际 %d 次", n)
	}
}

// 没有任何信任材料时，证书不受系统根信任：记为 untrusted_cert（仍视为在线），且一个请求都不发送。
func TestWinRMHTTPSUntrustedSendsNothing(t *testing.T) {
	var hits atomic.Int64
	srv := tlsWinRM(t, &hits)
	r := httpsCheck(t, srv, "127.0.0.1", nil, "")
	if r.State != UntrustedCert || !r.State.Answered() {
		t.Fatalf("状态 = %s，期望 untrusted_cert 且视为有应答（%s）", r.State, r.Detail)
	}
	if r.Detail != "证书不受系统根证书或设备 CA 信任" {
		t.Fatalf("说明 = %q", r.Detail)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("证书不受信时不得发送任何请求，实际 %d 次", n)
	}
}

// 有固定指纹时只认该 SPKI，匹配即通过。
func TestWinRMHTTPSPinnedSPKI(t *testing.T) {
	var hits atomic.Int64
	srv := tlsWinRM(t, &hits)
	pin := certpin.Describe(srv.Certificate()).SPKISHA256
	r := httpsCheck(t, srv, "127.0.0.1", []string{pin}, "")
	if r.State != AuthRequired {
		t.Fatalf("状态 = %s，期望 auth_required（%s）", r.State, r.Detail)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("指纹匹配后应发送一次识别请求，实际 %d 次", n)
	}
}

// 指纹不符时不回退到 CA：即使设备 CA 信任该证书，也不得通过，且不发送任何请求。
// httptest 的证书是固定的（另起的服务器与它同指纹），所以这里用一个不可能匹配的指纹。
func TestWinRMHTTPSPinMismatchDoesNotFallBackToCA(t *testing.T) {
	var hits atomic.Int64
	srv := tlsWinRM(t, &hits)
	r := httpsCheck(t, srv, "127.0.0.1", []string{strings.Repeat("ab", 32)}, serverPEM(srv))
	if r.State != UntrustedCert || r.Detail != "证书公钥与已固定的指纹不符" {
		t.Fatalf("状态 = %s（%s），期望 untrusted_cert 且说明为指纹不符", r.State, r.Detail)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("指纹不符时不得发送任何请求，实际 %d 次", n)
	}
}

// 证书与校验名不符：即使 CA 信任它也不通过，且不发送任何请求。
func TestWinRMHTTPSHostnameMismatch(t *testing.T) {
	var hits atomic.Int64
	srv := tlsWinRM(t, &hits)
	r := httpsCheck(t, srv, "other.test", nil, serverPEM(srv))
	if r.State != UntrustedCert || r.Detail != "证书与主机名不符" {
		t.Fatalf("状态 = %s（%s），期望 untrusted_cert 且说明为主机名不符", r.State, r.Detail)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("主机名不符时不得发送任何请求，实际 %d 次", n)
	}
}

func TestRefusedPortIsClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := portOf(t, ln.Addr().String())
	ln.Close() // 端口释放后未监听：连接得到 RST
	r, err := Check(context.Background(), probe(SSH, port), []dialaddr.Addr{loopback(t)})
	if err != nil {
		t.Fatal(err)
	}
	if r.State != Closed || !r.State.Answered() {
		t.Fatalf("状态 = %s，期望 closed 且视为有应答", r.State)
	}
}

func TestCancelReturnsContextError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		time.Sleep(5 * time.Second) // 不发版本行，等探测被取消
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err = Check(ctx, probe(SSH, portOf(t, ln.Addr().String())), []dialaddr.Addr{loopback(t)})
	if err == nil || ctx.Err() == nil {
		t.Fatalf("取消时应返回 ctx 错误，得到 %v", err)
	}
}

func TestNoAddressIsAnError(t *testing.T) {
	if _, err := Check(context.Background(), probe(SSH, 22), nil); err != ErrNoAddress {
		t.Fatalf("err = %v，期望 ErrNoAddress", err)
	}
}
