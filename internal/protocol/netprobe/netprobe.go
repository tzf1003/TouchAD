// Package netprobe 做 DNS 解析与 TCP 连通性探测，并把失败翻译成可读诊断。
package netprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// Resolver 是 DNS 解析的最小接口（*net.Resolver 满足）。
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
}

// Target 是一个要连接的端点。Addr 非空时直接连接它（跳过 DNS），Host 仍用于 TLS 校验与 SPN。
type Target struct {
	Host    string
	Addr    string // 可选 "ip:port" 或 "ip"，覆盖 DNS 结果
	Port    int
	Timeout time.Duration
}

// Result 是一次成功探测的结果。
type Result struct {
	Conn  net.Conn
	Addr  string
	DNS   time.Duration
	TCP   time.Duration
	Peers []string
}

// Connect 依次执行 dns、tcp 阶段并上报。成功返回已建立的 TCP 连接，调用方负责关闭。
func Connect(ctx context.Context, r Resolver, t Target, report diag.Reporter) (*Result, error) {
	if r == nil {
		r = net.DefaultResolver
	}
	res := &Result{}
	hostPort, ips, err := resolve(ctx, r, t, res, report)
	if err != nil {
		return nil, err
	}
	_ = ips

	d := net.Dialer{Timeout: t.Timeout}
	start := time.Now()
	c, derr := d.DialContext(ctx, "tcp", hostPort)
	res.TCP = time.Since(start)
	if derr != nil {
		e := classifyDial(derr, hostPort)
		report.Report(diag.Fail(diag.StageTCP, res.TCP, e))
		return nil, e
	}
	res.Conn, res.Addr = c, hostPort
	report.Report(diag.OK(diag.StageTCP, res.TCP, "已连接 "+hostPort))
	return res, nil
}

func resolve(ctx context.Context, r Resolver, t Target, res *Result, report diag.Reporter) (string, []string, error) {
	port := strconv.Itoa(t.Port)
	if t.Addr != "" {
		hostPort := t.Addr
		if _, _, err := net.SplitHostPort(t.Addr); err != nil {
			hostPort = net.JoinHostPort(t.Addr, port)
		}
		report.Report(diag.Skipped(diag.StageDNS, "使用手工指定的地址 "+hostPort))
		return hostPort, nil, nil
	}
	if ip := net.ParseIP(t.Host); ip != nil {
		report.Report(diag.Skipped(diag.StageDNS, "主机名已是 IP 地址"))
		return net.JoinHostPort(t.Host, port), []string{t.Host}, nil
	}
	start := time.Now()
	rctx := ctx
	if t.Timeout > 0 {
		var cancel context.CancelFunc
		rctx, cancel = context.WithTimeout(ctx, t.Timeout)
		defer cancel()
	}
	addrs, err := r.LookupHost(rctx, t.Host)
	res.DNS = time.Since(start)
	if err != nil || len(addrs) == 0 {
		e := classifyDNS(err, t.Host)
		report.Report(diag.Fail(diag.StageDNS, res.DNS, e))
		return "", nil, e
	}
	res.Peers = addrs
	report.Report(diag.OK(diag.StageDNS, res.DNS, fmt.Sprintf("%s → %v", t.Host, addrs)))
	return net.JoinHostPort(addrs[0], port), addrs, nil
}

func classifyDNS(err error, host string) *diag.Error {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsTimeout {
		return diag.New(diag.StageDNS, "net.dns.timeout", "解析 "+host+" 超时", "检查 DNS 服务器是否可达；也可以在域设置里手工填写服务器 IP", true, err)
	}
	return diag.New(diag.StageDNS, "net.dns.failed", "无法解析主机名 "+host,
		"检查主机名拼写与本机 DNS 设置（域控的 DNS 通常需要指向域内 DNS）；也可以在域设置里手工填写服务器 IP", false, err)
}

func classifyDial(err error, addr string) *diag.Error {
	var ne net.Error
	switch {
	case isRefused(err):
		return diag.New(diag.StageTCP, "net.tcp.refused", addr+" 拒绝连接", "端口未监听或被防火墙拒绝；确认端口与协议（389/636/3268/3269）", false, err)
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
