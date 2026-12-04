package winrm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Azure/go-ntlmssp"
	mwinrm "github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"

	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/netprobe"
)

// httpsTransporter 是 HTTPS 上的 WinRM 传输：TLS 校验走 certpin（固定 → 仅比对 SPKI；否则 CA 链；显式跳过），
// 认证为 Basic 或 NTLM（HTTPS 已提供机密性，无需消息级加密）。
type httpsTransporter struct {
	t      Target
	client *http.Client
	base   context.Context // Client.Close 时取消：winrm.Transporter.Post 没有 ctx 参数，在途请求靠它中止
}

// newHTTPSTransporter：base 取消后所有在途 Post 立刻返回（Transporter 接口不带 ctx，单次调用的取消走 WinRS Signal，见 Client.Run）。
func newHTTPSTransporter(base context.Context, t Target) (*httpsTransporter, error) {
	cfg, err := tlsConfig(t)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig: cfg,
		// 只拨已授权的地址（plan §3.5）：URL 里的名字只给 SNI 与 Host 头用，这里忽略它，不做 DNS；Proxy 留空，不走系统代理。
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			r, err := netprobe.ConnectAddr(ctx, t.Addr, t.port(), 30*time.Second, nil)
			if err != nil {
				return nil, err
			}
			if tc, ok := r.Conn.(*net.TCPConn); ok {
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(30 * time.Second)
			}
			return r.Conn, nil
		},
		ResponseHeaderTimeout: t.opTimeout() + 30*time.Second,
		TLSHandshakeTimeout:   30 * time.Second,
		// NTLM 的三次握手必须在同一条 TCP 连接上完成。
		MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1,
	}
	var rt http.RoundTripper = tr
	if t.Auth == AuthNTLM {
		rt = ntlmssp.Negotiator{RoundTripper: tr}
	}
	return &httpsTransporter{t: t, client: &http.Client{Transport: rt}, base: base}, nil
}

// Transport 实现 winrm.Transporter：无需再配置（TLS 已在构造时定好）。
func (h *httpsTransporter) Transport(*mwinrm.Endpoint) error { return nil }

// Post 实现 winrm.Transporter。
func (h *httpsTransporter) Post(c *mwinrm.Client, msg *soap.SoapMessage) (string, error) {
	host := h.t.Host
	url := "https://" + net.JoinHostPort(host, fmt.Sprint(h.t.port())) + "/wsman"
	req, err := http.NewRequestWithContext(h.base, http.MethodPost, url, strings.NewReader(msg.String()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req.SetBasicAuth(h.t.Username, string(h.t.Password.Reveal()))
	resp, err := h.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("winrm: https post: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return "", fmt.Errorf("winrm: read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", &HTTPError{Status: resp.StatusCode, Body: truncate(strings.TrimSpace(string(body)), 300)}
	}
	return string(body), nil
}

// tlsConfig 构造 HTTPS 的 TLS 配置。校验顺序与 LDAP 一致（ARCHITECTURE.md §6.1）：
// 有 pin → 只认叶证书 SPKI（certpin.Apply 覆盖其余校验，不符即中止，不回退 CA 链、不跳过）；
// 否则 CA 链（系统根 + 额外 CA）；仅在调用方显式选择（已过 Guard/原生确认）时才跳过校验。
func tlsConfig(t Target) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: t.Host}
	if t.TLS.SkipVerify {
		cfg.InsecureSkipVerify = true //nolint:gosec // 调用方显式选择且已过 Guard/原生确认；有 pin 时 certpin.Apply 会覆盖
	}
	if t.TLS.CAPEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(t.TLS.CAPEM)) {
			return nil, errors.New("winrm: no valid certificate in CA PEM")
		}
		cfg.RootCAs = pool
	}
	certpin.Apply(cfg, t.Host, t.TLS.Pins, t.TLS.Observer)
	return cfg, nil
}

// ClientTLSConfig 是无凭据识别（protocol/svcprobe）使用的 TLS 配置：忽略 o.SkipVerify，始终校验。
// 信任规则与 HTTPS 传输相同（§6.1）：有 pin 时只比对叶证书 SPKI，不回退 CA 链；否则系统根加 o.CAPEM。
// 校验不通过时握手失败，调用方不得在该连接上发送任何请求。
func ClientTLSConfig(host string, o TLSOptions) (*tls.Config, error) {
	o.SkipVerify = false
	return tlsConfig(Target{Host: host, TLS: o})
}
