package winrm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	mwinrm "github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"
)

// Client 是到一台 Windows 主机的 WinRM 客户端。它不持有长连接：每次 Run 开一个 WinRS shell/命令，结束即删。
// 同一 Client 上的请求在传输层被串行化（NTLM/Kerberos 的消息加密序号是有状态的），并发执行请用多个 Client（见 spike 报告 §并发）。
type Client struct {
	target  Target
	inner   *mwinrm.Client
	cleanup []func()
}

// New 校验目标并构造客户端；不发网络请求，首次 Run 时才认证。
func New(t Target) (*Client, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	c := &Client{target: t}
	host := t.Host
	if t.Addr != "" {
		host = t.Addr
	}
	params := mwinrm.NewParameters("PT"+strconv.Itoa(int(t.opTimeout().Seconds()))+"S", "en-US", 153600)
	pw := string(t.Password.Reveal())

	switch {
	case t.HTTPS:
		// HTTPS：自己的传输（TLS 走 certpin：固定/CA/跳过的判定顺序与 LDAP 一致）；NTLM 用 go-ntlmssp、Basic 直接带头。
		tr, err := newHTTPSTransporter(t)
		if err != nil {
			return nil, err
		}
		params.TransportDecorator = func() mwinrm.Transporter { return tr }
	case t.Auth == AuthNTLM:
		// HTTP：必须做 NTLM 消息级加密（Windows 默认 AllowUnencrypted=false，也不能把业务数据明文发出去）。
		params.TransportDecorator = func() mwinrm.Transporter {
			e, err := mwinrm.NewEncryption("ntlm")
			if err != nil {
				return failedTransport{err}
			}
			return e
		}
	case t.Auth == AuthKerberos:
		confPath, err := writeKrb5Conf(t.Realm, t.KDCs)
		if err != nil {
			return nil, err
		}
		c.cleanup = append(c.cleanup, func() { _ = os.Remove(confPath) })
		realm, user := strings.ToUpper(t.Realm), t.Username
		st := &mwinrm.Settings{
			WinRMUsername: user, WinRMPassword: pw, WinRMHost: host, WinRMPort: t.port(), WinRMProto: "http",
			KrbRealm: realm, KrbConfig: confPath, KrbSpn: "HTTP/" + strings.TrimSuffix(t.Host, "."),
			WinRMMessageEncryption: true,
		}
		params.TransportDecorator = func() mwinrm.Transporter {
			e, err := mwinrm.NewEncryptionWithSettings("kerberos", st)
			if err != nil {
				return failedTransport{err}
			}
			return e
		}
	default:
		return nil, errors.New("winrm: unsupported target")
	}

	ep := mwinrm.NewEndpoint(host, t.port(), t.HTTPS, false, nil, nil, nil, 0)
	// 用户名：Kerberos 由 SPNEGO 自己带；NTLM/Basic 经 HTTP 认证头，直接用调用方给的形式。
	user := t.Username
	inner, err := mwinrm.NewClientWithParameters(ep, user, pw, params)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("winrm: %w", err)
	}
	c.inner = inner
	return c, nil
}

// Close 释放临时文件（Kerberos 配置）。
func (c *Client) Close() {
	for _, f := range c.cleanup {
		f()
	}
	c.cleanup = nil
}

// Run 在远端用 cmd.exe 执行 command，stdout/stderr 流式写入；返回退出码。
// ctx 取消 → 发送 WS-Man Signal(terminate) 终止远端命令；取消延迟见 Target.OperationTimeout。
func (c *Client) Run(ctx context.Context, command string, stdout, stderr io.Writer) (int, error) {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	code, err := c.inner.RunWithContext(ctx, command, stdout, stderr)
	return code, cleanErr(err)
}

// cleanErr 把底层库的错误压成一行可读文本：底层在认证/加密失败时会把整个（可能是二进制的）响应体塞进错误里。
func cleanErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	var ece *mwinrm.ExecuteCommandError
	if errors.As(err, &ece) {
		if f := faultText(ece.Body); f != "" {
			msg += ": " + f
		}
	}
	var b strings.Builder
	for _, r := range msg {
		if b.Len() >= 300 {
			b.WriteString("…")
			break
		}
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if r < 0x20 || r == 0xFFFD {
			continue
		}
		b.WriteRune(r)
	}
	return errors.New("winrm: " + b.String())
}

// RunPowerShell 把脚本以 -EncodedCommand（UTF-16LE base64）交给 powershell.exe 执行。
func (c *Client) RunPowerShell(ctx context.Context, script string, stdout, stderr io.Writer) (int, error) {
	cmd := mwinrm.Powershell(script)
	if cmd == "" {
		return 1, errors.New("winrm: cannot encode script")
	}
	return c.Run(ctx, cmd, stdout, stderr)
}

// QueryJSON 执行脚本并把 stdout 当 JSON 解出来（脚本应以 `| ConvertTo-Json -Compress` 结尾）。
// 非零退出码、stderr 非空且无 stdout 时返回带 stderr 摘要的错误。
func (c *Client) QueryJSON(ctx context.Context, script string, out any) error {
	var so, se bytes.Buffer
	code, err := c.RunPowerShell(ctx, script, &so, &se)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("winrm: powershell exit %d: %s", code, truncate(strings.TrimSpace(se.String()), 300))
	}
	if err := json.Unmarshal(bytes.TrimSpace(so.Bytes()), out); err != nil {
		return fmt.Errorf("winrm: parse powershell output as JSON: %w", err)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

type failedTransport struct{ err error }

func (f failedTransport) Post(*mwinrm.Client, *soap.SoapMessage) (string, error) { return "", f.err }
func (f failedTransport) Transport(*mwinrm.Endpoint) error                       { return f.err }

// writeKrb5Conf 写一份仅含 realm/KDC 的 krb5.conf 到 0600 临时文件（底层库只接受文件路径）；不含任何口令。
func writeKrb5Conf(realm string, kdcs []string) (string, error) {
	realm = strings.ToUpper(strings.TrimSpace(realm))
	var b strings.Builder
	b.WriteString("[libdefaults]\n  default_realm = " + realm + "\n  dns_lookup_kdc = false\n  dns_lookup_realm = false\n  udp_preference_limit = 1\n  forwardable = true\n  rdns = false\n")
	b.WriteString("[realms]\n  " + realm + " = {\n")
	for _, k := range kdcs {
		if !strings.Contains(k, ":") {
			k += ":88"
		}
		b.WriteString("    kdc = " + k + "\n")
	}
	b.WriteString("  }\n")
	f, err := os.CreateTemp("", "touchad-krb5-*.conf")
	if err != nil {
		return "", fmt.Errorf("winrm: write krb5.conf: %w", err)
	}
	defer f.Close()
	if err := os.Chmod(f.Name(), 0o600); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	if _, err := f.WriteString(b.String()); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

var faultRE = regexp.MustCompile(`<(?:[A-Za-z0-9]+:)?(?:Text|Message|WSManFault)\b[^>]*>([^<]{1,400})<`)

// faultText 从 WS-Man SOAP Fault 里取出人能读的原因（Text/Message 节点），取不到返回空。
func faultText(body string) string {
	if m := faultRE.FindStringSubmatch(body); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}
