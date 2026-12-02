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

// 零地址（未经 Guard 放行）必须在任何网络活动之前失败：监听端不应收到连接。
func TestConnectAddrZeroAddrSendsNothing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, aerr := ln.Accept(); aerr == nil {
			c.Close()
			accepted <- struct{}{}
		}
	}()

	var stages []diag.StageResult
	_, err = ConnectAddr(context.Background(), dialaddr.Addr{}, ln.Addr().(*net.TCPAddr).Port, time.Second,
		func(s diag.StageResult) { stages = append(stages, s) })
	if code(err) != "net.addr.unauthorized" {
		t.Fatalf("零地址应返回 net.addr.unauthorized，实际 %s", code(err))
	}
	if len(stages) != 1 || stages[0].Status != diag.StatusFailed {
		t.Fatalf("应只上报一个失败的 DNS 阶段：%+v", stages)
	}
	select {
	case <-accepted:
		t.Fatal("零地址不应发起任何 TCP 连接")
	case <-time.After(100 * time.Millisecond):
	}
}

// 已授权地址直接拨号，不做 DNS：DNS 阶段标记为 skipped，TCP 阶段成功。nil reporter 也必须可用（FetchCert 的用法）。
func TestConnectAddrDialsAuthorizedAddressWithoutDNS(t *testing.T) {
	_, port := listen(t)
	addr := dialaddr.Authorized(netip.MustParseAddr("127.0.0.1"))

	var stages []diag.StageResult
	res, err := ConnectAddr(context.Background(), addr, port, 2*time.Second,
		func(s diag.StageResult) { stages = append(stages, s) })
	if err != nil {
		t.Fatal(err)
	}
	res.Conn.Close()
	if len(stages) != 2 || stages[0].Stage != diag.StageDNS || stages[0].Status != diag.StatusSkipped ||
		stages[1].Stage != diag.StageTCP || stages[1].Status != diag.StatusOK {
		t.Fatalf("阶段上报不符：%+v", stages)
	}

	res, err = ConnectAddr(context.Background(), addr, port, 2*time.Second, nil)
	if err != nil {
		t.Fatalf("nil reporter 应可用：%v", err)
	}
	res.Conn.Close()
}
