package svcprobe

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/dialaddr"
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

func TestWinRMHTTPSIdentifyOverTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<wsmid:IdentifyResponse/>`))
	}))
	defer srv.Close()

	r, err := Check(context.Background(), probe(WinRMHTTPS, portOf(t, srv.Listener.Addr().String())), []dialaddr.Addr{loopback(t)})
	if err != nil {
		t.Fatal(err)
	}
	if r.State != Available {
		t.Fatalf("WinRM HTTPS 状态 = %s，期望 available（%s）", r.State, r.Detail)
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
