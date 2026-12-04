// Package svcprobe 判断远程管理服务（WinRM、SSH）在已授权地址上的状态（#25）。
//
// 只做握手识别：不发送凭据、不猜口令、不建立会话。WinRM 发一条未认证的 WS-Man Identify，
// SSH 只读服务端的版本行（不发送任何客户端数据，不做密钥交换）。拨号只经 netprobe.ConnectAddr，
// 地址必须是 Guard.AuthorizeDial 放行的地址；本包不解析主机名，也不接受调用方给的地址字符串。
package svcprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/netprobe"
	"github.com/tzf1003/touchad/internal/protocol/winrm"
)

// Name 是被探测的服务。
type Name string

const (
	WinRMHTTP  Name = "winrm_http"  // WS-Man over HTTP，默认 5985
	WinRMHTTPS Name = "winrm_https" // WS-Man over HTTPS，默认 5986
	SSH        Name = "ssh"         // 默认 22，设备连接配置可改
)

// State 是一个服务的探测结论。
type State string

const (
	Available     State = "available"      // 识别到服务
	AuthRequired  State = "auth_required"  // WinRM 要求认证（401 + WWW-Authenticate）：服务存在，本次不提供凭据
	Unidentified  State = "unidentified"   // TCP 已连上，但不是可识别的握手（或握手超时）
	UntrustedCert State = "untrusted_cert" // 监听中但证书不受信（固定指纹、CA 或主机名校验未通过）：未发送任何请求，仍视为有应答
	Closed        State = "closed"         // 对端明确拒绝连接（RST）：主机有应答，端口未开放
	Filtered      State = "filtered"       // 超时或不可达：没有应答，不能判断服务是否存在
)

// Answered 报告对端是否给出了应答：TCP 建立，或对端明确拒绝。只有 Filtered 表示没有应答。
func (s State) Answered() bool { return s != Filtered }

// Probe 是对一个服务的一次探测参数。
type Probe struct {
	Name            Name
	Port            int
	Host            string        // WinRM 的 Host 头与证书校验名（FQDN 或 IP）；SSH 不用
	ConnectTimeout  time.Duration // TCP 建连超时
	IdentifyTimeout time.Duration // 建连之后握手读写的总时限
	Pins            []string      // WinRM HTTPS：设备域已固定的叶证书 SPKI（SHA-256）；有则只认它，不回退 CA
	CAPEM           string        // WinRM HTTPS：设备配置的 CA（PEM）；没有 pin 时与系统根一起校验
}

// Result 是一个服务的探测结论。
type Result struct {
	Name    Name
	Port    int
	State   State
	Addr    netip.Addr // 给出应答的地址；Filtered 时为零值
	Elapsed time.Duration
	Detail  string // 面向人的短说明，不含服务端返回的任意正文
}

// Check 依次尝试已授权的地址（顺序即 AuthorizeDial 的返回顺序）；第一个给出应答的地址决定结论。
// 所有地址都超时或不可达时返回 Filtered。ctx 取消时返回 ctx.Err()。
func Check(ctx context.Context, p Probe, addrs []dialaddr.Addr) (Result, error) {
	if len(addrs) == 0 {
		return Result{Name: p.Name, Port: p.Port}, ErrNoAddress
	}
	start := time.Now()
	last := Result{Name: p.Name, Port: p.Port, State: Filtered, Detail: filteredDetail}
	for _, a := range addrs {
		r, err := probeAddr(ctx, p, a)
		if err != nil {
			last.Elapsed = time.Since(start)
			return last, err
		}
		if r.State.Answered() {
			r.Elapsed = time.Since(start)
			return r, nil
		}
		last = r
	}
	last.Elapsed = time.Since(start)
	return last, nil
}

// ErrNoAddress 表示没有可用的已授权地址；调用方应先经 Guard.AuthorizeDial 取得地址。
var ErrNoAddress = errors.New("svcprobe: 没有已授权的地址")

const filteredDetail = "连接超时或不可达"

func probeAddr(ctx context.Context, p Probe, a dialaddr.Addr) (Result, error) {
	start := time.Now()
	r := Result{Name: p.Name, Port: p.Port, State: Filtered, Detail: filteredDetail}
	nr, err := netprobe.ConnectAddr(ctx, a, p.Port, p.ConnectTimeout, nil)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return r, ctxErr
		}
		if d, ok := diag.As(err); ok && d.Code == netprobe.CodeRefused {
			r.State, r.Addr, r.Detail = Closed, a.IP(), "端口拒绝连接"
		}
		r.Elapsed = time.Since(start)
		return r, nil
	}
	defer nr.Conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = nr.Conn.Close() })
	defer stop()

	r.Addr = a.IP()
	r.State, r.Detail = Unidentified, "已连接，未识别到服务"
	_ = nr.Conn.SetDeadline(time.Now().Add(p.IdentifyTimeout))
	switch p.Name {
	case SSH:
		r.State, r.Detail = identifySSH(nr.Conn)
	case WinRMHTTP:
		r.State, r.Detail = identifyWinRM(nr.Conn, p)
	case WinRMHTTPS:
		r.State, r.Detail = identifyWinRMTLS(ctx, nr.Conn, p)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return r, ctxErr
	}
	r.Elapsed = time.Since(start)
	return r, nil
}

// sshBannerLines 限制读取的行数：RFC 4253 §4.2 允许服务端在版本行之前发送若干其它行，超过这个数仍不是 SSH 即判为未识别。
const sshBannerLines = 8

// identifySSH 读取服务端的版本行（RFC 4253 §4.2，单行不超过 255 字节）。不发送任何数据，不做密钥交换。
func identifySSH(c net.Conn) (State, string) {
	br := bufio.NewReaderSize(c, 256)
	for i := 0; i < sshBannerLines; i++ {
		line, err := br.ReadSlice('\n')
		if bytes.HasPrefix(line, []byte("SSH-")) {
			return Available, "SSH 版本行"
		}
		if err != nil {
			break
		}
	}
	return Unidentified, "已连接，未收到 SSH 版本行"
}

// identifyEnvelope 是未认证的 WS-Man Identify（DMTF WS-Management Identity）：不含任何凭据，只返回服务的身份信息。
const identifyEnvelope = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>`

// identifyBodyMax 限制读取的应答正文，防止对端返回超大内容耗尽内存。
const identifyBodyMax = 64 << 10

func identifyWinRM(c net.Conn, p Probe) (State, string) {
	return exchangeWinRM(c, p)
}

// identifyWinRMTLS 先按 §6.1 校验证书，通过后才在该连接上发送未认证的 Identify。
// 证书不受信（指纹、CA 或主机名不符）记为 UntrustedCert 且不发送任何请求：主机在监听，但不与它交换任何内容。
func identifyWinRMTLS(ctx context.Context, c net.Conn, p Probe) (State, string) {
	if p.Host == "" {
		return Unidentified, "缺少证书校验的主机名"
	}
	cfg, err := winrm.ClientTLSConfig(p.Host, winrm.TLSOptions{CAPEM: p.CAPEM, Pins: p.Pins})
	if err != nil {
		return Unidentified, "设备配置的 CA 不是有效证书"
	}
	tc := tls.Client(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		if why := certFailure(err); why != "" {
			return UntrustedCert, why
		}
		return Unidentified, "TLS 握手失败"
	}
	return exchangeWinRM(tc, p)
}

// certFailure 把证书校验失败归为面向人的说明；不是证书问题（网络错误、非 TLS 应答等）时返回空串。
func certFailure(err error) string {
	var mismatch *certpin.MismatchError
	if errors.As(err, &mismatch) {
		return "证书公钥与已固定的指纹不符"
	}
	var verr *tls.CertificateVerificationError
	if !errors.As(err, &verr) {
		return ""
	}
	var hostErr x509.HostnameError
	var authErr x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &hostErr):
		return "证书与主机名不符"
	case errors.As(err, &authErr):
		return "证书不受系统根证书或设备 CA 信任"
	case errors.As(err, &invalid):
		return "证书已过期、未生效或无效"
	default:
		return "证书校验失败"
	}
}

// exchangeWinRM 发送未认证的 WS-Man Identify 并解读应答：200 且含 IdentifyResponse 为 Available；
// 401 且带 WWW-Authenticate 为 AuthRequired（服务在，但需要凭据）；其它一律未识别。
func exchangeWinRM(conn io.ReadWriter, p Probe) (State, string) {
	req := &http.Request{
		Method:        http.MethodPost,
		URL:           &url.URL{Path: "/wsman"},
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"application/soap+xml;charset=UTF-8"}},
		Host:          net.JoinHostPort(p.Host, strconv.Itoa(p.Port)),
		Body:          io.NopCloser(strings.NewReader(identifyEnvelope)),
		ContentLength: int64(len(identifyEnvelope)),
		Close:         true,
	}
	if err := req.Write(conn); err != nil {
		return Unidentified, "发送 WS-Man 请求失败"
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return Unidentified, "没有 HTTP 应答"
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, identifyBodyMax))
	switch {
	case resp.StatusCode == http.StatusOK && bytes.Contains(body, []byte("IdentifyResponse")):
		return Available, "WS-Man 识别应答"
	case resp.StatusCode == http.StatusUnauthorized && resp.Header.Get("WWW-Authenticate") != "":
		return AuthRequired, "需要认证：" + authSchemes(resp.Header.Values("WWW-Authenticate"))
	default:
		return Unidentified, "HTTP " + strconv.Itoa(resp.StatusCode) + "，不是 WS-Man 应答"
	}
}

// authSchemes 只取认证方案名（如 Negotiate、NTLM、Basic），不回显挑战参数。
func authSchemes(values []string) string {
	seen := map[string]bool{}
	var out []string
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			f := strings.Fields(part)
			if len(f) == 0 || !isToken(f[0]) || seen[f[0]] {
				continue
			}
			seen[f[0]] = true
			out = append(out, f[0])
		}
	}
	if len(out) == 0 {
		return "未知方案"
	}
	return strings.Join(out, ", ")
}

func isToken(s string) bool {
	for _, r := range s {
		if !(r == '-' || r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return s != ""
}
