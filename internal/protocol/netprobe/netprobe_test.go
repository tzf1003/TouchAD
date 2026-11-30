package netprobe

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/diag"
)

type fakeResolver struct {
	addrs []string
	err   error
}

func (f fakeResolver) LookupHost(context.Context, string) ([]string, error) { return f.addrs, f.err }
func (fakeResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, errors.New("unused")
}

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

func TestConnectOKReportsDNSAndTCP(t *testing.T) {
	_, port := listen(t)
	var stages []diag.StageResult
	res, err := Connect(context.Background(), fakeResolver{addrs: []string{"127.0.0.1"}}, Target{Host: "dc.test", Port: port, Timeout: 2 * time.Second},
		func(s diag.StageResult) { stages = append(stages, s) })
	if err != nil {
		t.Fatal(err)
	}
	res.Conn.Close()
	if len(stages) != 2 || stages[0].Stage != diag.StageDNS || stages[1].Stage != diag.StageTCP || stages[1].Status != diag.StatusOK {
		t.Fatalf("阶段上报不符：%+v", stages)
	}
}

func TestConnectAddrOverrideSkipsDNS(t *testing.T) {
	_, port := listen(t)
	res, err := Connect(context.Background(), fakeResolver{err: errors.New("must not be called")}, Target{Host: "dc.test", Addr: net.JoinHostPort("127.0.0.1", itoa(port))}, nil)
	if err != nil {
		t.Fatalf("指定 Addr 时不应做 DNS：%v", err)
	}
	res.Conn.Close()
}

func TestConnectErrors(t *testing.T) {
	if _, err := Connect(context.Background(), fakeResolver{err: &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}}, Target{Host: "x.test", Port: 389}, nil); code(err) != "net.dns.failed" {
		t.Errorf("DNS 失败：%s", code(err))
	}
	ln, port := listen(t)
	ln.Close() // 端口无人监听 → 拒绝连接
	if _, err := Connect(context.Background(), fakeResolver{addrs: []string{"127.0.0.1"}}, Target{Host: "x.test", Port: port, Timeout: time.Second}, nil); code(err) != "net.tcp.refused" {
		t.Errorf("TCP 拒绝：%s", code(err))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Connect(ctx, fakeResolver{addrs: []string{"127.0.0.1"}}, Target{Host: "x.test", Port: 389}, nil); err == nil {
		t.Error("已取消的 ctx 应失败")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
