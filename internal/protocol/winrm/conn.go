package winrm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	mwinrm "github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"

	"github.com/tzf1003/touchad/internal/protocol/kerb"
	"github.com/tzf1003/touchad/internal/secret"
)

// conn 是一条独立的 WS-Man 连接：自己的 TCP 连接与认证/加密上下文。
// 同一条 conn 上的请求被底层传输串行化（NTLM/Kerberos 的消息序号是有状态的）；
// 所以取消用「旁路连接」发 Signal（见 Client.Run），不排在 Receive 长轮询后面。
type conn struct {
	client  *mwinrm.Client
	tr      mwinrm.Transporter
	uri     string
	t       Target
	stop    context.CancelFunc // 取消 HTTPS 传输上的在途请求
	cleanup []func()

	// pmu 让 Kerberos 的请求逐个发送：masterzen 的 Kerberos 传输本就按请求串行，但 Fault 之后要换新上下文，
	// 必须保证换的时候没有别的请求在途，也不让排队的请求落在已错位的旧上下文上。
	pmu  sync.Mutex
	mu   sync.Mutex
	dead bool // 有请求被放弃（ctx 到期时底层仍阻塞）：传输的互斥/序号状态不可再信，不再复用

	// 口令所有权：每条连接持有口令的私有副本（c.t.Password 与 pwbufs 指向同一批字节；renew 会新增一份）。
	// Close 之后不再发起任何请求（含重建与认证），并在最后一个在途请求退出后才清零，
	// 所以清零不会与传输层读口令并发（评审 B2）。
	closed   bool
	inflight int // 在途请求数（含排队等待 pmu 的）
	pwbufs   [][]byte
}

// errConnDead：这条连接上曾放弃过在途请求，不能再复用。
var errConnDead = errors.New("winrm: connection abandoned after a canceled request")

// ErrClosed：会话/连接已关闭，之后的请求一律直接返回它，不会再向服务端发起认证。
var ErrClosed = errors.New("winrm: session closed")

// buildConn 构造一条连接；不发网络请求，首次 post 时才认证。
//
// 连接持有 t.Password 的私有副本（见 conn.pwbufs）；失败路径同样清零。
func buildConn(t Target) (*conn, error) { return buildConnWith(t, http.ProxyFromEnvironment) }

// buildConnWith 是 buildConn 的可注入版本（代理查询函数由调用方给出；生产只经 buildConn 传标准库函数）。
func buildConnWith(t Target, proxyFn proxyFunc) (*conn, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	if !t.HTTPS {
		if err := checkProxy(t, proxyFn); err != nil {
			return nil, err
		}
	}
	t.Password = secret.New(t.Password.Reveal())
	c := &conn{t: t, pwbufs: [][]byte{t.Password.Reveal()}}
	// 底层 HTTP 库只连已授权的地址：HTTP 路径用 IP 字面量（不做 DNS）；HTTPS 的传输自己拨 t.Addr（见 https.go），URL 仍用名字（SNI、Host 头）。
	host := t.Host
	if !t.HTTPS {
		host = t.Addr.String()
	}
	params := mwinrm.NewParameters("PT"+strconv.Itoa(int(t.opTimeout().Seconds()))+"S", "en-US", 153600)
	pw := string(t.Password.Reveal())

	var tr mwinrm.Transporter
	switch {
	case t.HTTPS:
		// HTTPS：自己的传输（TLS 走 certpin：固定/CA/跳过的判定顺序与 LDAP 一致）；NTLM 用 go-ntlmssp、Basic 直接带头。
		base, stop := context.WithCancel(context.Background())
		h, err := newHTTPSTransporter(base, t)
		if err != nil {
			stop()
			c.Close()
			return nil, err
		}
		c.stop = stop
		tr = h
	case t.Auth == AuthNTLM:
		// HTTP：必须做 NTLM 消息级加密（Windows 默认 AllowUnencrypted=false，也不能把业务数据明文发出去）。
		// 要求 128 位密钥交换（零值会接受服务端协商出的任何强度，含 40/56 位）；封装本身不可关闭。
		e, err := mwinrm.NewEncryptionWithSettings("ntlm", ntlmSettings())
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("winrm: %w", err)
		}
		tr = e
	case t.Auth == AuthKerberos:
		// KrbRealm 是凭据 realm（default_realm）；资产所在域的 realm 通过 krb5.conf [domain_realm] 映射（T17）。
		krbConf, err := kerb.KrbConf(t.Realm, t.kerbRealms(), t.DomainRealms)
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("winrm: %w", err)
		}
		confPath, err := writeKrb5Conf(krbConf)
		if err != nil {
			c.Close()
			return nil, err
		}
		c.cleanup = append(c.cleanup, func() { _ = os.Remove(confPath) })
		st := &mwinrm.Settings{
			WinRMUsername: t.Username, WinRMPassword: pw, WinRMHost: host, WinRMPort: t.port(), WinRMProto: "http",
			KrbRealm: t.krbRealm(), KrbConfig: confPath, KrbSpn: "HTTP/" + strings.ToLower(strings.TrimSuffix(t.Host, ".")),
			WinRMMessageEncryption: true,
		}
		e, err := mwinrm.NewEncryptionWithSettings("kerberos", st)
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("winrm: %w", err)
		}
		tr = e
	default:
		c.Close()
		return nil, errors.New("winrm: unsupported target")
	}
	params.TransportDecorator = func() mwinrm.Transporter { return tr }
	ep := mwinrm.NewEndpoint(host, t.port(), t.HTTPS, false, nil, nil, nil, 0)
	inner, err := mwinrm.NewClientWithParameters(ep, t.Username, pw, params)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("winrm: %w", err)
	}
	c.client, c.tr = inner, tr
	scheme := "http"
	if t.HTTPS {
		scheme = "https"
	}
	c.uri = scheme + "://" + net.JoinHostPort(host, strconv.Itoa(t.port())) + "/wsman"
	return c, nil
}

// proxyFunc 与 http.ProxyFromEnvironment 同形；生产只传标准库函数，测试可注入。
type proxyFunc func(*http.Request) (*url.URL, error)

// checkProxy 拒绝 HTTP（非 HTTPS）路径经系统代理出去（plan §3.5）。
// 标准库按 proxyFn（生产中即 http.ProxyFromEnvironment）选代理；一旦配置了 HTTP_PROXY 等变量，已授权地址的流量会先交给代理，
// 这不是本包能审计的路径，所以直接拒绝。检查用的是实际要连的 IP 字面量（NO_PROXY 按名字配置时对 IP 不生效，所以不能只信名字）。
// 回环地址不走代理（标准库行为），本机测试不受影响。
func checkProxy(t Target, proxyFn proxyFunc) error {
	u := &url.URL{Scheme: "http", Host: net.JoinHostPort(t.Addr.String(), strconv.Itoa(t.port())), Path: "/wsman"}
	p, err := proxyFn(&http.Request{URL: u})
	if err != nil {
		return fmt.Errorf("winrm: 代理环境变量无效，拒绝发送：%w", err)
	}
	if p != nil {
		return errors.New("winrm: HTTP 路径不经过系统代理；请清除 HTTP_PROXY/HTTPS_PROXY 等环境变量，或改用 HTTPS")
	}
	return nil
}

// renewLocked 用同一份 Target 重建底层传输与认证上下文（新的 TCP 连接、新的 Kerberos GSS 上下文），原地替换。
// 只在持有 pmu（Kerberos 的逐请求串行锁）且持有在途计数（post 里）时调用：前者保证此刻这条连接上没有别的在途请求，
// 后者保证口令此刻不会被清零。连接已关闭则直接返回 ErrClosed，不重建、不认证。
// 原因：Kerberos 的 OperationTimeout Fault 是 HTTP 500 + 加密正文，masterzen 的传输不会解封它，
// GSS 序号随之错位、之后所有响应都解不开；换一条新上下文即可继续轮询（shell/命令是服务端状态，与 HTTP 连接无关）。
func (c *conn) renewLocked() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	t := c.t
	c.mu.Unlock()
	nc, err := buildConn(t)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.closed { // 重建期间被关闭：丢弃新连接
		c.mu.Unlock()
		nc.Close()
		return ErrClosed
	}
	oldStop, oldCleanup := c.stop, c.cleanup
	c.client, c.tr, c.stop, c.cleanup = nc.client, nc.tr, nc.stop, nc.cleanup
	c.t.Password = nc.t.Password // 之后的重建读新副本；旧副本仍在 pwbufs，关闭时一并清零
	c.pwbufs = append(c.pwbufs, nc.pwbufs...)
	c.mu.Unlock()
	if oldStop != nil {
		oldStop()
	}
	for _, f := range oldCleanup {
		f()
	}
	return nil
}

// sealedTimeout 判断 Kerberos 的错误是不是 OperationTimeout Fault（HTTP 500 + 加密正文，无法直接读）：
// 只在 Kerberos 下，且错误恰好在轮询期限附近出现（真故障如 shell 不存在会立刻返回）才算。
func (c *conn) sealedTimeout(err error, elapsed time.Duration) bool {
	if c.t.Auth != AuthKerberos {
		return false
	}
	var he *HTTPError
	if !strings.Contains(err.Error(), "kerberos request returned HTTP 500") && !(errors.As(err, &he) && he.Status == 500) {
		return false
	}
	return elapsed >= c.t.opTimeout()*8/10
}

// sealedTimeoutErr 表示 Kerberos 的 OperationTimeout Fault 已被识别并换了新上下文：按「长轮询到期」处理。
type sealedTimeoutErr struct{}

func (sealedTimeoutErr) Error() string {
	return "winrm: kerberos OperationTimeout fault; security context renewed"
}
func (sealedTimeoutErr) Timeout() bool { return true }

// releaseTransport 释放临时文件，并取消 HTTPS 传输上仍在途的请求（连接本身仍可被判为 dead 后丢弃）。
func (c *conn) releaseTransport() {
	c.mu.Lock()
	stop, cleanup := c.stop, c.cleanup
	c.cleanup = nil
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
	for _, f := range cleanup {
		f()
	}
}

// Close 关闭连接：此后 post/renew 一律返回 ErrClosed，不再发起任何请求；取消 HTTPS 在途请求；
// 口令副本在最后一个在途请求退出后清零（没有在途请求则立即清零）。可重复调用。
func (c *conn) Close() {
	c.mu.Lock()
	c.closed = true
	if c.inflight == 0 {
		c.zeroLocked()
	}
	c.mu.Unlock()
	c.releaseTransport()
}

func (c *conn) zeroLocked() {
	for _, b := range c.pwbufs {
		for i := range b {
			b[i] = 0
		}
	}
	c.pwbufs = nil
}

// begin 登记一个在途请求；连接已关闭或已放弃则拒绝。
func (c *conn) begin() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.closed:
		return ErrClosed
	case c.dead:
		return errConnDead
	}
	c.inflight++
	return nil
}

// end 注销在途请求；连接已关闭且这是最后一个时清零口令。
func (c *conn) end() {
	c.mu.Lock()
	c.inflight--
	if c.closed && c.inflight == 0 {
		c.zeroLocked()
	}
	c.mu.Unlock()
}

func (c *conn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *conn) isDead() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dead
}

// post 发一次 WS-Man 请求。底层 Transporter.Post 不带 ctx：这里在 goroutine 里发，ctx 到期就放弃等待
// （连接标记为 dead，不再复用）；调用方要让在途 Receive 提前返回应走 Signal，而不是靠放弃。
func (c *conn) post(ctx context.Context, msg *soap.SoapMessage) (string, error) {
	if err := c.begin(); err != nil {
		return "", err
	}
	type result struct {
		body string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		defer c.end()
		if c.t.Auth == AuthKerberos && !c.t.HTTPS {
			c.pmu.Lock()
			defer c.pmu.Unlock()
		}
		c.mu.Lock()
		tr, client := c.tr, c.client
		closed := c.closed
		c.mu.Unlock()
		if closed { // 排队等 pmu 期间被关闭：不再发请求（也就不会再认证）
			ch <- result{err: ErrClosed}
			return
		}
		start := time.Now()
		body, err := tr.Post(client, msg)
		if err != nil && c.sealedTimeout(err, time.Since(start)) {
			if rerr := c.renewLocked(); rerr != nil {
				err = rerr
			} else {
				err = sealedTimeoutErr{}
			}
		}
		ch <- result{body, err}
	}()
	select {
	case r := <-ch:
		return r.body, r.err
	case <-ctx.Done():
		c.mu.Lock()
		c.dead = true
		c.mu.Unlock()
		c.releaseTransport() // 取消 HTTPS 在途请求；NTLM/Kerberos 传输没有 ctx，靠服务端 OperationTimeout 自行返回
		return "", ctx.Err()
	}
}
