// Package netprobe 做 TCP 连通性探测，并把失败翻译成可读诊断。
//
// 拨号只接受已授权的地址（dialaddr.Addr）：本包不做按主机名的解析与拨号（PR-A2 删除了 Connect 与 Resolver）。
// 名字到地址的放行由 access.Guard 完成（§3.5），协议层拿到的已经是放行后的地址。
package netprobe

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"time"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// Result 是一次成功探测的结果。
type Result struct {
	Conn net.Conn
	Addr string
	TCP  time.Duration
}

// ConnectAddr 只拨已授权的地址：不做 DNS，直接 TCP 连接 addr:port。
// 地址零值（未经 access.Guard 放行）时直接报错，不发任何包；report 可为 nil。
func ConnectAddr(ctx context.Context, addr dialaddr.Addr, port int, timeout time.Duration, report diag.Reporter) (*Result, error) {
	if !addr.Valid() {
		e := diag.New(diag.StageDNS, diag.CodeAddrUnauthorized, "没有已授权的地址可以连接",
			"连接地址必须先经过授权检查：确认资产已授权，或域的服务器、KDC 已在域设置里配置", false, nil)
		report.Report(diag.Fail(diag.StageDNS, 0, e))
		return nil, e
	}
	hostPort := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	report.Report(diag.Skipped(diag.StageDNS, "使用已授权的地址 "+hostPort))
	return dialTCP(ctx, hostPort, timeout, report)
}

// dialTCP 是拨号的 TCP 阶段：成功返回已建立的连接，失败返回已分类的诊断。
func dialTCP(ctx context.Context, hostPort string, timeout time.Duration, report diag.Reporter) (*Result, error) {
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	c, derr := d.DialContext(ctx, "tcp", hostPort)
	tcp := time.Since(start)
	if derr != nil {
		e := classifyDial(derr, hostPort)
		report.Report(diag.Fail(diag.StageTCP, tcp, e))
		return nil, e
	}
	report.Report(diag.OK(diag.StageTCP, tcp, "已连接 "+hostPort))
	return &Result{Conn: c, Addr: hostPort, TCP: tcp}, nil
}

// ClassifyDNS 把主机名解析失败翻译成 DNS 阶段的诊断，供 access.Guard 解析名字后的服务层使用。
func ClassifyDNS(err error, host string) *diag.Error {
	return classifyDNS(err, host)
}

func classifyDNS(err error, host string) *diag.Error {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsTimeout {
		return diag.New(diag.StageDNS, "net.dns.timeout", "解析 "+host+" 超时", "检查 DNS 服务器是否可达；也可以在域设置里手工填写服务器 IP", true, err)
	}
	return diag.New(diag.StageDNS, "net.dns.failed", "无法解析主机名 "+host,
		"检查主机名拼写与本机 DNS 设置（域控的 DNS 通常需要指向域内 DNS）；也可以在域设置里手工填写服务器 IP", false, err)
}

// CodeRefused 是对端明确拒绝连接（RST）的诊断码：主机有应答、端口未开放。在线探测据此把「端口关闭」与「超时」区分开（#25）。
const CodeRefused = "net.tcp.refused"

func classifyDial(err error, addr string) *diag.Error {
	var ne net.Error
	switch {
	case isRefused(err):
		return diag.New(diag.StageTCP, CodeRefused, addr+" 拒绝连接", "端口未监听或被防火墙拒绝；确认端口与协议（389/636/3268/3269）", false, err)
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return diag.New(diag.StageTCP, "net.tcp.timeout", "连接 "+addr+" 超时", "网络不通或被防火墙丢弃；检查路由、VPN 与防火墙", true, err)
	case errors.Is(err, context.Canceled):
		return diag.New(diag.StageTCP, "net.cancelled", "连接已取消", "", false, err)
	case errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH):
		return diag.New(diag.StageTCP, "net.tcp.unreachable", addr+" 不可达", "检查网络、路由与 VPN", true, err)
	}
	return diag.New(diag.StageTCP, "net.tcp.failed", "无法连接 "+addr, "检查网络与防火墙", true, err)
}

// wsaeConnRefused 是 Windows 的 WSAECONNREFUSED。Windows 上 Go 返回的是这个 Winsock 错误码，
// 而不是 syscall.ECONNREFUSED，errors.Is 对不上；CI 的 windows-latest 上实测过这一点。
const wsaeConnRefused syscall.Errno = 10061

func isRefused(err error) bool {
	var errno syscall.Errno
	return errors.Is(err, syscall.ECONNREFUSED) || (errors.As(err, &errno) && errno == wsaeConnRefused)
}
