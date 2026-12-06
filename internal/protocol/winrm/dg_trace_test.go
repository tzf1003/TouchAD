//go:build winhost || winlab

package winrm

// DIAG(#121)：临时诊断，定位后删除。逐条记录 WS-Man 请求与响应；复刻 masterzen Encryption.Post 的
// 逐次尝试（PrepareRequest → PrepareEncryptedRequest，401 重新认证时重试一次）。对「Done 但 stdout/stderr 未 End」
// 的 Receive，额外对同一 CommandId 追加最多 3 次 Receive 并记录，观察服务端状态是否变化。被测返回值不受影响。

import (
	"fmt"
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

// followUp 对同一 CommandId 追加 Receive（不重新执行命令），只用于观察服务端状态。
func (d *dgTransport) followUp(client *mwinrm.Client, n int64, req string) {
	shell, cmd := dgFind(dgShellSel, req), dgFind(dgCmdAttr, req)
	if shell == "-" || cmd == "-" {
		return
	}
	for k := 1; k <= 3; k++ {
		fm := mwinrm.NewGetOutputRequest(d.uri, shell, cmd, "stdout stderr", mwinrm.NewParameters("PT2S", "en-US", 153600))
		st := time.Now()
		fb, notes, err := d.postLocked(client, fm)
		d.t.Logf("DGFOLLOW of #%03d k=%d dur=%s attempts={%s} err=%v", n, k, time.Since(st).Round(time.Millisecond), notes, err)
		if err != nil {
			return
		}
		d.t.Logf("DGFOLLOWFULL of #%03d k=%d %s", n, k, dgNSShort.Replace(fb))
		if !dgPremature(fb) {
			return
		}
	}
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
			d.t.Logf("DGPREMATURE #%03d: Done 但 stdout/stderr 缺少 End 标记", n)
			d.followUp(client, n, req)
		}
	}
	return body, nil
}
