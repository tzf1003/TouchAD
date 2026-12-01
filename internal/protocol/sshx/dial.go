package sshx

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/netprobe"
)

// Dial 依次执行 dns、tcp、handshake、hostkey、auth 阶段并经 report 上报，成功返回已认证的 Client。
//
// 凭据只在 verify 返回 nil（主机密钥已被信任）之后才会被发送：x/crypto/ssh 在密钥交换完成、主机密钥回调通过后才开始认证。
// verify 为 nil 一律拒绝连接（不提供「跳过主机密钥校验」的开关）。
func Dial(ctx context.Context, ep Endpoint, auth Auth, verify HostKeyVerifier, report diag.Reporter) (*Client, error) {
	if verify == nil {
		return nil, errConfig("未提供主机密钥校验，拒绝连接")
	}
	if strings.TrimSpace(ep.Host) == "" {
		return nil, errConfig("主机名为空")
	}
	if auth.Username == "" {
		return nil, errConfig("用户名为空")
	}
	methods, aerr := authMethods(auth)
	if aerr != nil {
		report.Report(diag.Fail(StageAuth, 0, aerr))
		return nil, aerr
	}

	var (
		hostKeyChecked bool
		verr           error
		kexDone        time.Time
		started        = time.Now()
	)
	cfg := &ssh.ClientConfig{
		User:              auth.Username,
		Auth:              methods,
		ClientVersion:     clientVersion,
		HostKeyAlgorithms: ep.hostKeyAlgorithms(),
		Timeout:           ep.timeout(),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			kexDone = time.Now()
			report.Report(diag.OK(StageHandshake, kexDone.Sub(started), "密钥交换完成"))
			if !supportedHostKey(key) {
				verr = errHostKeyUnsupported(key.Type())
				report.Report(diag.Fail(StageHostKey, 0, verr.(*diag.Error)))
				return verr
			}
			hk := hostKeyOf(ep, key)
			t := time.Now()
			if err := verify(ctx, hk); err != nil {
				verr = err
				if de, ok := diag.As(err); ok {
					report.Report(diag.Fail(StageHostKey, time.Since(t), de))
				}
				return err
			}
			hostKeyChecked = true
			report.Report(diag.OK(StageHostKey, time.Since(t), hk.Type+" "+hk.Fingerprint))
			return nil
		},
	}

	authStart := time.Now()
	client, err := dialSSH(ctx, ep, cfg, report)
	if err != nil {
		e := classify(ctx, err, hostKeyChecked, verr, len(ep.HostKeyAlgorithms) > 0)
		switch {
		case e.Stage == StageAuth:
			report.Report(diag.Fail(StageAuth, time.Since(authStart), e))
		case e.Stage == StageHandshake:
			report.Report(diag.Fail(StageHandshake, time.Since(started), e))
		case e.Code == CodeHostKeyChanged: // 协商阶段就判定为「已变更」，校验回调未被调用，这里补报 hostkey 阶段
			report.Report(diag.Fail(StageHostKey, time.Since(started), e))
		}
		return nil, e
	}
	report.Report(diag.OK(StageAuth, time.Since(authStart), "已认证为 "+auth.Username))
	return newClient(client, ep), nil
}

// dialSSH 做 dns/tcp 与 SSH 握手（含认证，若 cfg 里有 Auth）。ctx 取消会关闭连接。
func dialSSH(ctx context.Context, ep Endpoint, cfg *ssh.ClientConfig, report diag.Reporter) (*ssh.Client, error) {
	probe, err := netprobe.Connect(ctx, ep.Resolver, netprobe.Target{Host: ep.Host, Addr: ep.Addr, Port: ep.port(), Timeout: ep.timeout()}, report)
	if err != nil {
		return nil, fixNetHint(err)
	}
	conn := probe.Conn
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	// 握手与认证整体限时，防止服务器卡在中途。
	_ = conn.SetDeadline(time.Now().Add(ep.timeout() * 2))
	c, chans, reqs, err := ssh.NewClientConn(conn, probe.Addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

// fixNetHint 把 netprobe 里面向 LDAP 端口的提示换成 SSH 的。
func fixNetHint(err error) error {
	if de, ok := diag.As(err); ok && de.Code == "net.tcp.refused" {
		return diag.New(de.Stage, de.Code, de.Message, "端口未监听或被防火墙拒绝；确认 SSH 服务已启动且端口正确（默认 22）", de.Retryable, de.Err)
	}
	return err
}

// classify 把握手/认证错误归类。pinned 表示调用方把主机密钥算法限制在了「已固定的类型」上。
func classify(ctx context.Context, err error, hostKeyChecked bool, verr error, pinned bool) *diag.Error {
	if de, ok := diag.As(err); ok {
		return de // netprobe 的 dns/tcp 错误
	}
	if verr != nil {
		if de, ok := diag.As(verr); ok {
			return de
		}
		return diag.New(StageHostKey, CodeHostKeyFailed, "主机密钥校验失败", "", false, verr)
	}
	if ctx.Err() != nil {
		stage := StageHandshake
		if hostKeyChecked {
			stage = StageAuth
		}
		return diag.New(stage, CodeCancelled, "连接已取消", "", false, ctx.Err())
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		stage := StageHandshake
		if hostKeyChecked {
			stage = StageAuth
		}
		return diag.New(stage, "net.tcp.timeout", "SSH 握手或认证超时", "服务器没有在限定时间内响应；检查网络与服务器负载", true, err)
	}
	if hostKeyChecked && strings.Contains(err.Error(), "unable to authenticate") {
		return errAuth(err)
	}
	if hostKeyChecked {
		// 主机密钥通过之后连接才断开，多半是认证被服务器拒绝后关连接（MaxAuthTries、账户锁定等）。
		return diag.New(StageAuth, CodeAuthFailed, "SSH 认证失败：服务器在认证过程中断开了连接", "核对用户名与凭据；服务器可能限制了认证尝试次数", false, err)
	}
	// 已固定了某类型的主机密钥，而服务器不再提供该类型：与「密钥内容变了」同样必须阻断，
	// 不能当成普通握手失败让操作者去重试或放宽算法。
	var ane *ssh.AlgorithmNegotiationError
	if pinned && errors.As(err, &ane) && ane.What == "host key" {
		return errHostKeyTypeGone(ane.RequestedAlgorithms)
	}
	return errHandshake(err)
}

func authMethods(a Auth) ([]ssh.AuthMethod, *diag.Error) {
	switch a.Kind {
	case AuthPassword:
		if a.Secret.IsEmpty() {
			return nil, errConfig("口令为空")
		}
		pw := func() (string, error) { return string(a.Secret.Reveal()), nil }
		ki := func(_, _ string, questions []string, _ []bool) ([]string, error) {
			// 只应答「单个口令提示」；多轮/多提示（OTP 等）无法自动应答，视为认证失败。
			answers := make([]string, len(questions))
			if len(questions) == 0 {
				return answers, nil
			}
			if len(questions) != 1 {
				return nil, errors.New("keyboard-interactive: unsupported prompts")
			}
			answers[0] = string(a.Secret.Reveal())
			return answers, nil
		}
		return []ssh.AuthMethod{ssh.PasswordCallback(pw), ssh.KeyboardInteractive(ki)}, nil
	case AuthPrivateKey:
		signer, err := signerFrom(a.Secret)
		if err != nil {
			de, _ := diag.As(err)
			return nil, de
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	return nil, errConfig("未知的认证方式")
}
