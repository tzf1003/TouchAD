package netprobe

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/diag"
)

func listen(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln, ln.Addr().(*net.TCPAddr).Port
}

func code(err error) string {
	if e, ok := diag.As(err); ok {
		return e.Code
	}
	return "<non-diag>"
}

// 端口无人监听 → 拒绝连接；已取消的 ctx 必须失败。两者都只走已授权的地址。
func TestConnectAddrErrors(t *testing.T) {
	ln, port := listen(t)
	ln.Close()
	addr := dialaddr.Authorized(netip.MustParseAddr("127.0.0.1"))
	if _, err := ConnectAddr(context.Background(), addr, port, time.Second, nil); code(err) != "net.tcp.refused" {
		t.Errorf("TCP 拒绝：%s", code(err))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ConnectAddr(ctx, addr, port, time.Second, nil); err == nil {
		t.Error("已取消的 ctx 应失败")
	}
}

// DNS 失败的分类（域服务解析名字失败时复用）：不存在与超时是两种码。
func TestClassifyDNS(t *testing.T) {
	if e := ClassifyDNS(&net.DNSError{Err: "no such host", Name: "x.test", IsNotFound: true}, "x.test"); e.Code != "net.dns.failed" {
		t.Errorf("解析失败：%s", e.Code)
	}
	if e := ClassifyDNS(&net.DNSError{Err: "i/o timeout", Name: "x.test", IsTimeout: true}, "x.test"); e.Code != "net.dns.timeout" {
		t.Errorf("解析超时：%s", e.Code)
	}
}
