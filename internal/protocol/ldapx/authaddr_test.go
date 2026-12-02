package ldapx

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
)

// 测试辅助：测试里写的 "ip" 或 "ip:port" 相当于 access.Guard 已经放行的地址与端口。
// 产品代码只能经 Guard 拿到 dialaddr.Addr；dialaddr.Authorized 在测试文件里可以直接调用（archtest 只检查非测试文件）。

// withAddr 把 hp 设为 ep 的放行地址；hp 带端口时同时设置 ep.Port。
func withAddr(ep Endpoint, hp string) Endpoint {
	host, port := splitHP(hp)
	ep.Addr = dialaddr.Authorized(netip.MustParseAddr(host))
	if port != 0 {
		ep.Port = port
	}
	return ep
}

// kdcsOf 返回单个放行 KDC 的列表；hp 为 "ip" 或 "ip:port"（未指定端口时用 88）。
func kdcsOf(hp string) []kerb.KDC {
	host, port := splitHP(hp)
	return []kerb.KDC{{Addr: dialaddr.Authorized(netip.MustParseAddr(host)), Port: port}}
}

// 放行地址优先于主机名：Host 是一个不存在的名字，拨号仍只发往放行的 Addr（没有解析 Host）。
// 监听端收到 TCP 连接即证明拨号目标是 Addr；之后的 LDAP 步骤必然失败（对端不是 LDAP），这里不关心。
func TestDialConnectsToAuthorizedAddrNotHost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, aerr := ln.Accept(); aerr == nil {
			accepted <- struct{}{}
			c.Close()
		}
	}()
	h, p := splitHP(ln.Addr().String())
	ep := withAddr(Endpoint{Host: "no-such-host.invalid", Port: p, Transport: TransportLDAP, Timeout: 3 * time.Second}, h)
	conn, derr := NetDialer{}.Dial(context.Background(), ep, Auth{Kind: AuthAnonymous}, nil)
	if conn != nil {
		conn.Close()
	}
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatalf("TCP 连接没有到达放行地址（Dial: %v）", derr)
	}
}

func splitHP(hp string) (string, int) {
	host, p, err := net.SplitHostPort(hp)
	if err != nil {
		return hp, 0
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		panic("ldapx 测试：端口无效 " + hp)
	}
	return host, n
}
