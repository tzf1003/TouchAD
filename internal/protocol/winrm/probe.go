package winrm

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
)

// Probe 分阶段检查到目标 WinRM 的连通性并实时上报：dns → tcp → tls（仅 HTTPS）→ auth → shell。
// 它只做「连通 + 认证 + 创建并删除一个空 shell」，不执行任何命令。失败返回 *diag.Error（阶段已定位），其后的阶段不再执行。
// HTTPS 的证书校验与 pin 语义同 Run；有 pin 时不符即在 tls 阶段中止，不会发送任何凭据。
func Probe(ctx context.Context, t Target, report diag.Reporter) error {
	if err := t.Validate(); err != nil {
		e := diag.New(diag.StageAuth, "winrm.config.invalid", "WinRM 连接配置不合法："+err.Error(), "检查认证方式、端口与协议的组合", false, err)
		report.Report(diag.Fail(diag.StageAuth, 0, e))
		return e
	}
	fail := func(stage diag.Stage, start time.Time, err error) error {
		e := Classify(err, t)
		report.Report(diag.Fail(stage, time.Since(start), e))
		return e
	}

	// dns
	host := t.Host
	start := time.Now()
	switch {
	case t.Addr != "":
		host = t.Addr
		report.Report(diag.Skipped(diag.StageDNS, "使用手工指定的地址 "+t.Addr))
	case net.ParseIP(t.Host) != nil:
		report.Report(diag.Skipped(diag.StageDNS, "主机名已是 IP 地址"))
	default:
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		addrs, err := net.DefaultResolver.LookupHost(rctx, t.Host)
		cancel()
		if err != nil || len(addrs) == 0 {
			if err == nil {
				err = &net.DNSError{Err: "no such host", Name: t.Host, IsNotFound: true}
			}
			return fail(diag.StageDNS, start, err)
		}
		host = addrs[0]
		report.Report(diag.OK(diag.StageDNS, time.Since(start), t.Host+" → "+addrs[0]))
	}

	// tcp
	addr := net.JoinHostPort(host, strconv.Itoa(t.port()))
	start = time.Now()
	d := net.Dialer{Timeout: 10 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fail(diag.StageTCP, start, err)
	}
	report.Report(diag.OK(diag.StageTCP, time.Since(start), "已连接 "+addr))

	// tls
	if t.HTTPS {
		start = time.Now()
		cfg, err := tlsConfig(t)
		if err != nil {
			_ = raw.Close()
			return fail(diag.StageTLS, start, err)
		}
		tc := tls.Client(raw, cfg)
		hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = tc.HandshakeContext(hctx)
		cancel()
		_ = raw.Close()
		if err != nil {
			return fail(diag.StageTLS, start, err)
		}
		report.Report(diag.OK(diag.StageTLS, time.Since(start), "TLS 握手成功"))
	} else {
		_ = raw.Close()
		report.Report(diag.Skipped(diag.StageTLS, "HTTP 传输，由 "+string(t.Auth)+" 消息级加密保护"))
	}

	// auth（Kerberos 先取票据，失败时给出精确的 KDC 诊断）
	start = time.Now()
	if t.Auth == AuthKerberos {
		sess, err := kerb.Login(ctx, kerb.Config{Realm: t.krbRealm(), Username: t.Username, Password: t.Password, KDCs: t.KDCs, Timeout: 10 * time.Second}, nil)
		if err != nil {
			e, ok := diag.As(err)
			if !ok {
				e = kerb.Classify(err, t.krbRealm())
			}
			e.Stage = diag.StageAuth
			report.Report(diag.Fail(diag.StageAuth, time.Since(start), e))
			return e
		}
		sess.Close()
	}
	c, err := New(t)
	if err != nil {
		return fail(diag.StageAuth, start, err)
	}
	defer c.Close()
	shellID, err := c.openShell(ctx, c.main)
	if err != nil {
		e := Classify(err, t)
		if k := krbSaltDiag(err, t); k != nil {
			e = k
		}
		if e.Stage == diag.StageAuth || e.Stage == diag.StageTLS || e.Stage == diag.StageTCP || e.Stage == diag.StageDNS {
			report.Report(diag.Fail(e.Stage, time.Since(start), e))
			return e
		}
		// 认证已通过（服务器处理了请求），失败在 shell 创建。
		report.Report(diag.OK(diag.StageAuth, time.Since(start), string(t.Auth)))
		report.Report(diag.Fail(diag.StageShell, time.Since(start), e))
		return e
	}
	report.Report(diag.OK(diag.StageAuth, time.Since(start), string(t.Auth)))
	if err := c.deleteShell(shellID); err != nil {
		e := Classify(err, t)
		report.Report(diag.Fail(diag.StageShell, time.Since(start), e))
		return e
	}
	report.Report(diag.OK(diag.StageShell, time.Since(start), "已创建并删除 WinRS shell"))
	return nil
}

// krbSaltDiag：Kerberos 下 shell 创建时仍报 KDC_ERR_PREAUTH_FAILED，而上一步 kerb.Login（读取 KDC 返回的盐）已经成功，
// 说明口令没错——是传输库写死默认盐（AssumePreAuthentication）造成的，典型是账号在升级为域控前设过口令（盐非默认，如内置 Administrator）。
// 不要让用户去怀疑口令。仅在 Probe 已确认取票据成功之后调用。
func krbSaltDiag(err error, t Target) *diag.Error {
	if t.Auth != AuthKerberos || !strings.Contains(err.Error(), "KDC_ERR_PREAUTH_FAILED") {
		return nil
	}
	return diag.New(diag.StageAuth, CodeKrbSalt, "口令正确，但该账号的 Kerberos 盐不是默认值，当前 WinRM 传输无法登录",
		"换用 Negotiate/NTLM（HTTPS 更好），或重设一次该账号口令（重设后盐恢复默认）", false, err)
}
