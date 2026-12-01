package winrm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	mwinrm "github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"
)

// Client 是到一台 Windows 主机的 WinRM 客户端。它不持有长连接：每次 Run 开一个 WinRS shell/命令，结束即删。
// 同一 Client 上的请求在传输层被串行化（NTLM/Kerberos 的消息加密序号是有状态的），并发执行请用多个 Client（见 spike 报告 §并发）。
type Client struct {
	target  Target
	inner   *mwinrm.Client
	cleanup []func()
	stop    context.CancelFunc // 取消 HTTPS 传输的在途请求（Close 时调用）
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
		base, stop := context.WithCancel(context.Background())
		tr, err := newHTTPSTransporter(base, t)
		if err != nil {
			stop()
			return nil, err
		}
		c.stop = stop
		params.TransportDecorator = func() mwinrm.Transporter { return tr }
	case t.Auth == AuthNTLM:
		// HTTP：必须做 NTLM 消息级加密（Windows 默认 AllowUnencrypted=false，也不能把业务数据明文发出去）。
		params.TransportDecorator = func() mwinrm.Transporter {
			// 要求 128 位密钥交换（零值会接受服务端协商出的任何强度，含 40/56 位）；封装本身不可关闭。
			e, err := mwinrm.NewEncryptionWithSettings("ntlm", &mwinrm.Settings{NTLMKeyExchangeOptions: mwinrm.NTLMKeyExchangeOptions{MinimumKeyBits: ntlmMinKeyBits}})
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

// ntlmMinKeyBits：NTLM 会话密钥的最低强度（SEAL/SIGN 必须协商出 128 位）。
const ntlmMinKeyBits = 128

// Close 释放临时文件（Kerberos 配置），并取消 HTTPS 传输上仍在途的请求。
func (c *Client) Close() {
	if c.stop != nil {
		c.stop()
	}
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
// 返回的错误保留原错误链（errors.Is/As 仍可判断 x509 未知签发者等），但 Error() 只含清洗后的文本。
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
	// TODO(#27)：产品化时 SOAP Fault 原文（可能含命令行/EncodedCommand）必须先经 internal/redact 再进日志与界面。
	return &cleanedError{msg: "winrm: " + b.String(), err: err}
}

type cleanedError struct {
	msg string
	err error
}

func (e *cleanedError) Error() string { return e.msg }
func (e *cleanedError) Unwrap() error { return e.err }

// maxCommandLine：WinRS 经 cmd.exe 起进程，命令行上限约 8191 个字符；留出余量。
// -EncodedCommand 是 UTF-16LE 的 base64，约膨胀到原文的 2.67 倍，所以脚本本身要控制在约 2.9KB 以内。
// 更长的脚本（#29）的做法：① 先把脚本分块（每块 ≤ 3KB 的 base64 解码后内容）经多次 Run 追加写到远端临时文件，再 `powershell -File`；
// 或 ② 经 stdin 传入（`powershell -NoProfile -NonInteractive -Command -`，WinRS 支持 Send stdin）。本原型只做长度检查，不做分块。
const maxCommandLine = 8000

// ErrScriptTooLong：编码后的命令行超过 cmd.exe 的上限。
var ErrScriptTooLong = errors.New("winrm: encoded powershell command exceeds the command-line limit (~8191); split the script or send it via stdin")

// preamble 在每个脚本前：不显示进度条（会被当成 stderr）、stdout 用 UTF-8。
const preamble = "$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"

// EncodePowerShell 返回 `powershell.exe -NoProfile -NonInteractive -EncodedCommand <base64 UTF-16LE>`。
// -NoProfile：不执行目标机上的 profile（会污染输出、执行任意代码）；-NonInteractive：交互提示直接失败而不是挂住。
// 编码本身不会造成命令注入；风险在调用方把参数拼进脚本：必须用 PSQuote 转义，或把参数整体 JSON/base64 后在脚本里解码。
func EncodePowerShell(script string) (string, error) {
	u := utf16.Encode([]rune(preamble + script))
	buf := make([]byte, 2*len(u))
	for i, v := range u {
		buf[2*i], buf[2*i+1] = byte(v), byte(v>>8)
	}
	cmd := "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + base64.StdEncoding.EncodeToString(buf)
	if len(cmd) > maxCommandLine {
		return "", ErrScriptTooLong
	}
	return cmd, nil
}

// PSQuote 把任意字符串变成 PowerShell 的单引号字符串字面量（'→”；单引号字符串不展开 $ 和反引号）。
// 同时把 PowerShell 视为引号的弯引号（‘ ’ ‚ ‛）一并加倍，否则它们能提前结束字面量。
func PSQuote(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\'', '\u2018', '\u2019', '\u201A', '\u201B':
			b.WriteRune(r)
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}

// RunPowerShell 把脚本以 -EncodedCommand（UTF-16LE base64，-NoProfile -NonInteractive）交给 powershell.exe 执行。
func (c *Client) RunPowerShell(ctx context.Context, script string, stdout, stderr io.Writer) (int, error) {
	cmd, err := EncodePowerShell(script)
	if err != nil {
		return 1, err
	}
	return c.Run(ctx, cmd, stdout, stderr)
}

// MaxJSONBytes：QueryJSON 接收的 stdout 上限（超出即中止，防止恶意/失控的远端把内存撑爆）。
const MaxJSONBytes = 8 << 20

// ErrOutputTooLarge：远端输出超过上限。
var ErrOutputTooLarge = errors.New("winrm: remote output exceeds the size limit")

// limitedBuffer 写满上限后返回 ErrOutputTooLarge（让底层中止读取）。
type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		return 0, ErrOutputTooLarge
	}
	return l.buf.Write(p)
}

var bom = []byte{0xEF, 0xBB, 0xBF}

// decodeJSON 去掉 BOM/空白后严格解析 JSON（只允许一个值，拒绝尾随内容）。
func decodeJSON(raw []byte, out any) error {
	raw = bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(raw), bom))
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("winrm: parse powershell output as JSON: %w", err)
	}
	if dec.More() {
		return errors.New("winrm: parse powershell output as JSON: trailing data")
	}
	return nil
}

var clixmlRE = regexp.MustCompile(`<S S="Error">([^<]*)</S>`)

// stripCLIXML 把 PowerShell 经 stderr 返回的 `#< CLIXML` 序列化错误还原成纯文本（非 CLIXML 原样返回）。
func stripCLIXML(s string) string {
	if !strings.Contains(s, "#< CLIXML") {
		return s
	}
	var b strings.Builder
	for _, m := range clixmlRE.FindAllStringSubmatch(s, -1) {
		t := strings.NewReplacer("_x000D__x000A_", "\n", "_x000D_", "", "_x000A_", "\n", "&lt;", "<", "&gt;", ">", "&amp;", "&", "&quot;", `"`, "&apos;", "'").Replace(m[1])
		b.WriteString(t)
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

// QueryJSON 执行脚本并把 stdout 当 JSON 解出来（脚本应以 `| ConvertTo-Json -Compress -Depth N` 结尾；脚本前缀已把输出设为 UTF-8）。
// 注意 ConvertTo-Json 会把只有一个元素的集合展开成对象：需要数组语义时用 QueryJSONArray。
// stdout 上限 MaxJSONBytes；非零退出码时返回带 stderr 摘要（已还原 CLIXML）的错误。
func (c *Client) QueryJSON(ctx context.Context, script string, out any) error {
	so := &limitedBuffer{max: MaxJSONBytes}
	se := &limitedBuffer{max: 64 << 10}
	code, err := c.RunPowerShell(ctx, script, so, se)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("winrm: powershell exit %d: %s", code, truncate(strings.TrimSpace(stripCLIXML(se.buf.String())), 300))
	}
	return decodeJSON(so.buf.Bytes(), out)
}

// QueryJSONArray 把脚本的输出收成数组再序列化（单元素/空/多元素都得到 JSON 数组），out 应是切片。depth 为 ConvertTo-Json 的 -Depth。
func (c *Client) QueryJSONArray(ctx context.Context, script string, depth int, out any) error {
	if depth < 1 || depth > 10 {
		depth = 4
	}
	return c.QueryJSON(ctx, "ConvertTo-Json -InputObject @(& {"+script+"\n}) -Compress -Depth "+strconv.Itoa(depth), out)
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
