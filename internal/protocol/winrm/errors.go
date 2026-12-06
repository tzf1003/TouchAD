package winrm

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
)

// 错误码（稳定；界面经 i18n 的 err.<code> 取中英文文案，缺失时回退到下面的中文 Message）。
const (
	CodeDNSFailed        = "winrm.dns.failed"
	CodeDNSTimeout       = "winrm.dns.timeout"
	CodeTCPRefused       = "winrm.tcp.refused"
	CodeTCPTimeout       = "winrm.tcp.timeout"
	CodeTCPUnreach       = "winrm.tcp.unreachable"
	CodeTCPFailed        = "winrm.tcp.failed"
	CodeTLSPin           = "winrm.tls.pin_mismatch"
	CodeTLSUnknownCA     = "winrm.tls.unknown_authority"
	CodeTLSHostname      = "winrm.tls.hostname_mismatch"
	CodeTLSExpired       = "winrm.tls.cert_expired"
	CodeTLSTimeout       = "winrm.tls.timeout"
	CodeTLSFailed        = "winrm.tls.handshake_failed"
	CodeAuthRejected     = "winrm.auth.rejected"
	CodeAuthFailed       = "winrm.auth.failed"
	CodeKrbSalt          = "winrm.kerberos.salt_unsupported"
	CodeShellNotWSMan    = "winrm.shell.not_wsman"
	CodeShellFault       = "winrm.shell.fault"
	CodeShellTimeout     = "winrm.shell.timeout"
	CodeShellFailed      = "winrm.shell.failed"
	CodeExecTimeout      = "winrm.exec_timeout"
	CodeExecExitMissing  = "winrm.exec.exit_missing"
	CodeWriterFailed     = "winrm.output_write_failed"
	CodeStdinUnsupported = "winrm.stdin_unsupported"
	CodeSessionClosed    = "winrm.session_closed"
	CodeCancelled        = "winrm.cancelled"
	CodeUnverified       = "winrm.cancel_unverified"
	CodeOutputTooBig     = "winrm.output_too_large"
)

// HTTPError 是 WinRM 端点返回的非 200 响应（正文已截断、去二进制，尚未脱敏——展示前必须过 redact）。
type HTTPError struct {
	Status int
	Body   string
}

func (e *HTTPError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("winrm: http %d", e.Status)
	}
	return fmt.Sprintf("winrm: http %d: %s", e.Status, e.Body)
}

// 底层库（masterzen 的 NTLM/Kerberos 传输）把状态码只写进错误文本，这里取回。
var httpStatusText = regexp.MustCompile(`(?i)(?:\bHTTP |http |got )(\d{3})\b`)

func httpStatus(err error) int {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Status
	}
	if m := httpStatusText.FindStringSubmatch(err.Error()); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// wsaeConnRefused 是 Windows 的 WSAECONNREFUSED：Windows 上 Go 返回这个 Winsock 码而不是 syscall.ECONNREFUSED。
const wsaeConnRefused syscall.Errno = 10061

func isRefused(err error) bool {
	var errno syscall.Errno
	return errors.Is(err, syscall.ECONNREFUSED) || (errors.As(err, &errno) && errno == wsaeConnRefused)
}

func portOf(t Target) string {
	scheme := "HTTP"
	if t.HTTPS {
		scheme = "HTTPS"
	}
	return fmt.Sprintf("%s %d", scheme, t.port())
}

// Classify 把一次 WinRM 操作的失败翻译成带阶段与错误码的诊断（阶段：dns / tcp / tls / auth / shell）。
// 已经是 *diag.Error 的原样返回；ctx 取消/超时、输出超限等非失败类原因返回 nil 以外的专用码，调用方可再按 errors.Is 区分。
// 绝不在 Message/Hint 里放凭据或服务器返回的原文；原文留在 Err 里，展示/记录前须经 redact。
func Classify(err error, t Target) *diag.Error {
	if err == nil {
		return nil
	}
	if e, ok := diag.As(err); ok {
		return e
	}
	host := t.Host
	addr := net.JoinHostPort(host, strconv.Itoa(t.port()))
	text := err.Error()
	has := func(s string) bool { return strings.Contains(text, s) }

	switch {
	// 未确认退出优先于超限：超限触发的取消若没能确认远端已退出，远端进程可能仍在运行，这比「输出超限」更需要操作员处理。
	case errors.Is(err, ErrCancelUnverified):
		return diag.New(diag.StageShell, CodeUnverified, "已请求终止远端命令，但没能确认远端进程已退出",
			"到目标主机上核对进程是否仍在运行；本连接已放弃", false, err)
	case errors.Is(err, ErrOutputTooLarge):
		return diag.New(diag.StageShell, CodeOutputTooBig, "远端输出超过上限，已终止命令", "缩小查询范围或分页", false, err)
	case errors.Is(err, context.Canceled):
		return diag.New(diag.StageShell, CodeCancelled, "操作已取消", "", false, err)
	}

	// TLS：固定模式的 pin 不符优先于一切，不给「跳过校验」的退路。
	var me *certpin.MismatchError
	if errors.As(err, &me) || (t.TLS.Observer != nil && t.TLS.Observer.Mismatched()) {
		return diag.New(diag.StageTLS, CodeTLSPin, "服务器证书的公钥与已固定的指纹不一致，连接已中止，未发送任何凭据",
			"可能是证书正常轮换，也可能是中间人攻击。请带外核对新证书指纹；确认无误后替换固定，或导入签发它的 CA", false, err)
	}
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	switch {
	case errors.As(err, &ua), has("x509: certificate signed by unknown authority"):
		return diag.New(diag.StageTLS, CodeTLSUnknownCA, "服务器证书不受信任（颁发者未知）",
			"导入签发该证书的 CA，或在确认指纹后固定该证书；不建议关闭证书校验", false, err)
	case errors.As(err, &hn), has("x509: certificate is valid for"), has("x509: certificate is not valid for"):
		return diag.New(diag.StageTLS, CodeTLSHostname, "服务器证书与主机名 "+host+" 不匹配",
			"用证书里列出的主机名（FQDN）连接，而不是 IP；IP 连接时请固定证书指纹", false, err)
	case errors.As(err, &ci) && ci.Reason == x509.Expired, has("x509: certificate has expired"):
		return diag.New(diag.StageTLS, CodeTLSExpired, "服务器证书已过期或尚未生效", "更换 WinRM HTTPS 监听器的证书；同时检查本机时间", false, err)
	case has("tls: "), has("remote error: tls"):
		return diag.New(diag.StageTLS, CodeTLSFailed, "TLS 握手失败", "确认 "+portOf(t)+" 确实是 WinRM HTTPS 监听器（winrm enumerate winrm/config/listener）", false, err)
	}

	// 网络：区分 DNS / TCP。
	var dnsErr *net.DNSError
	var ne net.Error
	switch {
	case errors.As(err, &dnsErr):
		if dnsErr.IsTimeout {
			return diag.New(diag.StageDNS, CodeDNSTimeout, "解析 "+host+" 超时", "检查 DNS 服务器是否可达", true, err)
		}
		return diag.New(diag.StageDNS, CodeDNSFailed, "无法解析主机名 "+host, "检查主机名拼写与本机 DNS 设置；也可以手工指定 IP", false, err)
	case isRefused(err):
		return diag.New(diag.StageTCP, CodeTCPRefused, addr+" 拒绝连接",
			"目标主机没有监听 WinRM（"+portOf(t)+"）：确认已在目标上启用 WinRM（Enable-PSRemoting / winrm quickconfig）且防火墙放行该端口", false, err)
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return diag.New(diag.StageTCP, CodeTCPUnreach, addr+" 不可达", "检查网络、路由与 VPN", true, err)
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout() && isDialError(err):
		return diag.New(diag.StageTCP, CodeTCPTimeout, "连接 "+addr+" 超时", "网络不通或被防火墙丢弃；检查路由、VPN 与防火墙", true, err)
	case isDialError(err):
		return diag.New(diag.StageTCP, CodeTCPFailed, "无法连接 "+addr, "检查网络与防火墙", true, err)
	}

	// Kerberos 取票据/封装阶段的错误（gokrb5 的文本）。
	if strings.Contains(text, "KDC_ERR_") || strings.Contains(text, "KRB_AP_ERR") || strings.Contains(text, "communicating with KDC") {
		d := kerb.Classify(err, t.krbRealm())
		d.Stage = diag.StageAuth // 对 WinRM 来说取票据属于认证阶段
		return d
	}

	switch status := httpStatus(err); {
	case status == 401 || status == 403:
		hint := "核对用户名与口令；账号需要有远程管理权限（本机 Administrators 或 Remote Management Users 组）"
		if t.Auth == AuthBasic {
			hint += "；Basic 仅适用于本地账号，且目标须允许 Basic（AllowBasic）"
		}
		return diag.New(diag.StageAuth, CodeAuthRejected, "目标拒绝了认证（HTTP "+strconv.Itoa(status)+"）", hint, false, err)
	case status == 404 || status == 405 || status == 400 || status == 502 || status == 503:
		return diag.New(diag.StageShell, CodeShellNotWSMan, "端口有响应，但不像 WinRM 服务（HTTP "+strconv.Itoa(status)+"）",
			"确认连的是 WinRM 端口，且目标上 WinRM 服务已启动（Get-Service WinRM）、监听器路径为 /wsman", false, err)
	}
	if has("ntlm: negotiation") || has("NTLM negotiation") || has("kerberos negotiation") || has("kerberos request returned") {
		return diag.New(diag.StageAuth, CodeAuthFailed, "认证协商失败", "核对账号、认证方式与目标的 WinRM 认证设置（Negotiate/Kerberos/Basic）", false, err)
	}
	if has("OperationTimeout") || errors.Is(err, context.DeadlineExceeded) {
		return diag.New(diag.StageShell, CodeShellTimeout, "目标没有在限定时间内响应", "目标主机可能负载过高或首次启动 WinRS 较慢；稍后重试", true, err)
	}
	if has("WSManFault") || has("<s:Fault") || has("Fault") {
		return diag.New(diag.StageShell, CodeShellFault, "目标返回了 WinRM 错误，未能创建/运行 shell", "查看本地日志获取脱敏后的详情", false, err)
	}
	return diag.New(diag.StageShell, CodeShellFailed, "WinRM 操作失败", "查看本地日志获取详情", false, err)
}

// isDialError：错误来自建立连接（net.OpError 的 dial 操作）而不是已建立连接上的读写。
func isDialError(err error) bool {
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "dial"
}
