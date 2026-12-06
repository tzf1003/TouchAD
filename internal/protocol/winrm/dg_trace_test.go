//go:build winhost || winlab

package winrm

// DIAG(#121)：临时诊断，定位后删除。逐条记录 WS-Man 请求与响应；复刻 masterzen Encryption.Post 的
// 逐次尝试（PrepareRequest → PrepareEncryptedRequest，401 重新认证时重试一次）。dgManual 手工执行
// Create/Command/Receive/Delete，以便控制 Receive 的时机，观察「Done 缺少 End 标记」是否随时间变化。

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mwinrm "github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"
)

const dgReauth = "NTLM re-authentication required"

// dgPrematureN 统计「Done 但 stdout/stderr 缺少 End 标记」的 Receive 次数。
var dgPrematureN atomic.Int64

type dgTransport struct {
	t     *testing.T
	inner mwinrm.Transporter
	enc   *mwinrm.Encryption
	uri   string
	seq   atomic.Int64
	mu    sync.Mutex // 与 masterzen Encryption.mu 等价：串行化每一次 Post（含 NTLM 握手）
}

var (
	dgAction   = regexp.MustCompile(`<(?:\w+:)?Action[^>]*>([^<]+)</`)
	dgMsgID    = regexp.MustCompile(`MessageID[^>]*>([^<]+)</`)
	dgRelates  = regexp.MustCompile(`RelatesTo[^>]*>([^<]+)</`)
	dgCmdAttr  = regexp.MustCompile(`CommandId="([^"]+)"`)
	dgShellSel = regexp.MustCompile(`Name="ShellId"[^>]*>([^<]+)</`)
	dgIDElem   = regexp.MustCompile(`<(?:\w+:)?(ShellId|CommandId)>([^<]*)</`)
	dgCmdState = regexp.MustCompile(`(?s)<(?:\w+:)?CommandState\b[^>]*?(?:/>|>.*?</(?:\w+:)?CommandState>)`)
	dgEndOut   = regexp.MustCompile(`<(?:\w+:)?Stream Name="stdout"[^>]*End="true"`)
	dgEndErr   = regexp.MustCompile(`<(?:\w+:)?Stream Name="stderr"[^>]*End="true"`)
	dgNSShort  = strings.NewReplacer("http://schemas.microsoft.com/wbem/wsman/1/windows/shell/", "shell:")
)

// dgWaits：首个 Done 缺少 End 标记后，对同一 CommandId 追加 Receive 前的等待（依次为相对上一次的间隔）。
var dgWaits = []time.Duration{0, 250 * time.Millisecond, time.Second, 3 * time.Second}

func dgFind(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return "-"
}

// dgPremature 报告一个 Done 响应是否缺少 stdout 与 stderr 的 End 标记（正常完成的响应两者都有）。
func dgPremature(body string) bool {
	return strings.Contains(body, "CommandState/Done") && !(dgEndOut.MatchString(body) && dgEndErr.MatchString(body))
}

func dgCmdSnip(req string) string {
	i := strings.Index(req, "CommandLine")
	if i < 0 {
		return "-"
	}
	return fmt.Sprintf("%q", req[i:min(i+200, len(req))])
}

// dgWrap 把连接的 Transporter 换成诊断包装；NTLM 加密时保留 *Encryption 以复刻 Post。
func dgWrap(t *testing.T, c *conn) {
	enc, _ := c.tr.(*mwinrm.Encryption)
	c.tr = &dgTransport{t: t, inner: c.tr, enc: enc, uri: c.uri}
}

func (d *dgTransport) Transport(ep *mwinrm.Endpoint) error { return d.inner.Transport(ep) }

func dgResult(err error) string {
	if err == nil {
		return "ok"
	}
	return "err(" + err.Error() + ")"
}

// postLocked 复刻 masterzen Encryption.Post：每次 Post 先 PrepareRequest，再 PrepareEncryptedRequest；401 重新认证时重试一次。调用方须持有 d.mu。
func (d *dgTransport) postLocked(client *mwinrm.Client, msg *soap.SoapMessage) (string, string, error) {
	if d.enc == nil {
		body, err := d.inner.Post(client, msg)
		return body, "passthrough", err
	}
	var notes []string
	try := func(i int) (string, error) {
		st := time.Now()
		if err := d.enc.PrepareRequest(client, d.uri); err != nil {
			notes = append(notes, fmt.Sprintf("t%d:prepare_err(%v)", i, err))
			return "", err
		}
		body, err := d.enc.PrepareEncryptedRequest(client, d.uri, []byte(msg.String()))
		notes = append(notes, fmt.Sprintf("t%d:%s[%s]", i, dgResult(err), time.Since(st).Round(time.Millisecond)))
		return body, err
	}
	body, err := try(1)
	if err != nil && err.Error() == dgReauth {
		body, err = try(2)
	}
	return body, strings.Join(notes, " "), err
}

func (d *dgTransport) Post(client *mwinrm.Client, msg *soap.SoapMessage) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := d.seq.Add(1)
	req := msg.String()
	act := path.Base(dgFind(dgAction, req))
	line := fmt.Sprintf("DGTRACE #%03d req=%s msgid=%s shell=%s cmd=%s", n, act, dgFind(dgMsgID, req), dgFind(dgShellSel, req), dgFind(dgCmdAttr, req))
	if act == "Command" {
		line += " cmdline=" + dgCmdSnip(req)
	}
	start := time.Now()
	body, notes, err := d.postLocked(client, msg)
	line += fmt.Sprintf(" dur=%s attempts={%s}", time.Since(start).Round(time.Millisecond), notes)
	if err != nil {
		d.t.Logf("%s | err=%v", line, err)
		return body, err
	}
	line += fmt.Sprintf(" | relates_ok=%t len=%d", dgFind(dgRelates, body) == dgFind(dgMsgID, req), len(body))
	for _, m := range dgIDElem.FindAllStringSubmatch(body, -1) {
		line += fmt.Sprintf(" rsp.%s=%s", m[1], m[2])
	}
	for _, st := range dgCmdState.FindAllString(body, -1) {
		line += " state=" + dgNSShort.Replace(st)
	}
	d.t.Log(line)
	if act == "Receive" {
		d.t.Logf("DGFULL #%03d %s", n, dgNSShort.Replace(body))
		if dgPremature(body) {
			dgPrematureN.Add(1)
			d.t.Logf("DGPREMATURE #%03d", n)
		}
	}
	return body, nil
}

// dgManual 手工执行 Create → Command → Receive（首个 Done 缺少 End 时按 dgWaits 追加 Receive）→ Delete，
// 不经过 receiveLoop。prefix 为真时先在同一连接上执行一次 echo。各类结果计数后输出到日志（DGMAN）。
type dgOpts struct {
	label   string
	cmd     string
	prefix  bool
	iters   int
	preRecv time.Duration // Command 之后、首个 Receive 之前等待
	postDel time.Duration // 上一轮 Delete 之后、下一轮 Create 之前等待
}

func dgManual(ctx context.Context, t *testing.T, c *Client, o dgOpts) {
	m := c.main
	cmd := o.cmd
	stats := map[string]int{}
	for i := 0; i < o.iters; i++ {
		if o.prefix {
			var o, e bytes.Buffer
			if _, err := c.Run(ctx, "echo hello-winrm & whoami", &o, &e); err != nil {
				stats["echo_err"]++
			}
		}
		time.Sleep(o.postDel)
		shell, err := c.openShell(ctx, m)
		if err != nil {
			stats["open_err"]++
			continue
		}
		cmdID, err := c.startCommand(ctx, m, shell, cmd)
		if err != nil {
			stats["command_err"]++
			_ = c.deleteShell(shell)
			continue
		}
		time.Sleep(o.preRecv)
		recv := func() (string, error) {
			return m.post(context.Background(), mwinrm.NewGetOutputRequest(m.uri, shell, cmdID, "stdout stderr", mwinrm.NewParameters("PT2S", "en-US", 153600)))
		}
		if body, err := recv(); err != nil {
			stats["recv_err"]++
		} else if !dgPremature(body) {
			fin, exit, _ := mwinrm.ParseSlurpOutputErrResponse(body, io.Discard, io.Discard)
			stats[fmt.Sprintf("first_ok:fin=%t,exit=%d", fin, exit)]++
		} else {
			_, exit, _ := mwinrm.ParseSlurpOutputErrResponse(body, io.Discard, io.Discard)
			stats[fmt.Sprintf("first_premature:exit=%d", exit)]++
			recovered := false
			for _, w := range dgWaits {
				time.Sleep(w)
				fb, err := recv()
				if err != nil {
					stats["follow_err"]++
					break
				}
				if !dgPremature(fb) {
					_, ex, _ := mwinrm.ParseSlurpOutputErrResponse(fb, io.Discard, io.Discard)
					stats[fmt.Sprintf("recovered:wait=%s,exit=%d", w, ex)]++
					recovered = true
					break
				}
			}
			if !recovered {
				stats["persistent"]++
			}
		}
		if err := c.deleteShell(shell); err != nil {
			stats["delete_err"]++
		}
	}
	t.Logf("DGMAN %s (cmd=%q prefix=%t iters=%d preRecv=%s postDel=%s): %v", o.label, cmd, o.prefix, o.iters, o.preRecv, o.postDel, stats)
}

// dgEvents 在出现过缺失 End 标记的 Done 之后，转储目标端 WinRM 与系统错误日志（DGEVT）。
func dgEvents(ctx context.Context, t *testing.T, c *Client) {
	script := `$ErrorActionPreference = 'SilentlyContinue'
$since = (Get-Date).AddMinutes(-15)
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WinRM/Operational'; StartTime=$since} -MaxEvents 60 | ForEach-Object { $m = ($_.Message -replace '\s+', ' '); '{0} {1} {2} {3}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), $_.Id, $_.LevelDisplayName, $m.Substring(0, [Math]::Min(240, $m.Length)) }
Get-WinEvent -FilterHashtable @{LogName='System','Application'; Level=1,2,3; StartTime=$since} -MaxEvents 30 | ForEach-Object { $m = ($_.Message -replace '\s+', ' '); '{0} {1} {2} {3} {4}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), $_.LogName, $_.Id, $_.LevelDisplayName, $m.Substring(0, [Math]::Min(240, $m.Length)) }`
	var o, e bytes.Buffer
	code, err := c.RunPowerShell(ctx, script, &o, &e)
	t.Logf("DGEVT code=%d err=%v stderr=%q\n%s", code, err, e.String(), o.String())
}
