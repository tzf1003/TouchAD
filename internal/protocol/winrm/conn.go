package winrm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	mwinrm "github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"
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
}

// errConnDead：这条连接上曾放弃过在途请求，不能再复用。
var errConnDead = errors.New("winrm: connection abandoned after a canceled request")

// buildConn 构造一条连接；不发网络请求，首次 post 时才认证。
func buildConn(t Target) (*conn, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	c := &conn{t: t}
	host := t.Host
	if t.Addr != "" {
		host = t.Addr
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
			return nil, err
		}
		c.stop = stop
		tr = h
	case t.Auth == AuthNTLM:
		// HTTP：必须做 NTLM 消息级加密（Windows 默认 AllowUnencrypted=false，也不能把业务数据明文发出去）。
		// 要求 128 位密钥交换（零值会接受服务端协商出的任何强度，含 40/56 位）；封装本身不可关闭。
		e, err := mwinrm.NewEncryptionWithSettings("ntlm", ntlmSettings())
		if err != nil {
			return nil, fmt.Errorf("winrm: %w", err)
		}
		tr = e
	case t.Auth == AuthKerberos:
		confPath, err := writeKrb5Conf(t.Realm, t.KDCs)
		if err != nil {
			return nil, err
		}
		c.cleanup = append(c.cleanup, func() { _ = os.Remove(confPath) })
		st := &mwinrm.Settings{
			WinRMUsername: t.Username, WinRMPassword: pw, WinRMHost: host, WinRMPort: t.port(), WinRMProto: "http",
			KrbRealm: strings.ToUpper(t.Realm), KrbConfig: confPath, KrbSpn: "HTTP/" + strings.TrimSuffix(t.Host, "."),
			WinRMMessageEncryption: true,
		}
		e, err := mwinrm.NewEncryptionWithSettings("kerberos", st)
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("winrm: %w", err)
		}
		tr = e
	default:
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

// renewLocked 用同一份 Target 重建底层传输与认证上下文（新的 TCP 连接、新的 Kerberos GSS 上下文），原地替换。
// 只在持有 pmu（Kerberos 的逐请求串行锁）时调用，保证此刻这条连接上没有别的在途请求。
// 原因：Kerberos 的 OperationTimeout Fault 是 HTTP 500 + 加密正文，masterzen 的传输不会解封它，
// GSS 序号随之错位、之后所有响应都解不开；换一条新上下文即可继续轮询（shell/命令是服务端状态，与 HTTP 连接无关）。
func (c *conn) renewLocked() error {
	nc, err := buildConn(c.t)
	if err != nil {
		return err
	}
	c.Close()
	c.mu.Lock()
	c.client, c.tr, c.stop, c.cleanup = nc.client, nc.tr, nc.stop, nc.cleanup
	c.mu.Unlock()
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

// Close 释放临时文件，并取消 HTTPS 传输上仍在途的请求。
func (c *conn) Close() {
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

func (c *conn) isDead() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dead
}

// post 发一次 WS-Man 请求。底层 Transporter.Post 不带 ctx：这里在 goroutine 里发，ctx 到期就放弃等待
// （连接标记为 dead，不再复用）；调用方要让在途 Receive 提前返回应走 Signal，而不是靠放弃。
func (c *conn) post(ctx context.Context, msg *soap.SoapMessage) (string, error) {
	if c.isDead() {
		return "", errConnDead
	}
	type result struct {
		body string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		if c.t.Auth == AuthKerberos && !c.t.HTTPS {
			c.pmu.Lock()
			defer c.pmu.Unlock()
		}
		c.mu.Lock()
		tr, client := c.tr, c.client
		c.mu.Unlock()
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
		c.Close() // 取消 HTTPS 在途请求；NTLM/Kerberos 传输没有 ctx，靠服务端 OperationTimeout 自行返回
		return "", ctx.Err()
	}
}
