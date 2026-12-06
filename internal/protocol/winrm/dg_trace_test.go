//go:build winhost || winlab

package winrm

// DIAG(#121)：临时诊断，定位后删除。逐条记录 WS-Man 请求与响应；复刻 masterzen Encryption.Post 的
// 逐次尝试（PrepareRequest → PrepareEncryptedRequest，401 重新认证时重试一次），记录每次尝试的结果。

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
	dgCmdText  = regexp.MustCompile(`<(?:\w+:)?Command\b[^>]*>([^<]*)</`)
	dgIDElem   = regexp.MustCompile(`<(?:\w+:)?(ShellId|CommandId)>([^<]*)</`)
	dgCmdState = regexp.MustCompile(`(?s)<(?:\w+:)?CommandState\b[^>]*?(?:/>|>.*?</(?:\w+:)?CommandState>)`)
	dgNSShort  = strings.NewReplacer("http://schemas.microsoft.com/wbem/wsman/1/windows/shell/", "shell:")
)

func dgFind(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return "-"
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

// postTraced 复刻 masterzen Encryption.Post：每次 Post 先 PrepareRequest，再 PrepareEncryptedRequest；401 重新认证时重试一次。
func (d *dgTransport) postTraced(client *mwinrm.Client, msg *soap.SoapMessage) (string, string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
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
	n := d.seq.Add(1)
	req := msg.String()
	act := path.Base(dgFind(dgAction, req))
	line := fmt.Sprintf("DGTRACE #%03d req=%s msgid=%s shell=%s cmd=%s", n, act, dgFind(dgMsgID, req), dgFind(dgShellSel, req), dgFind(dgCmdAttr, req))
	if act == "Command" {
		line += fmt.Sprintf(" cmdline=%q", dgFind(dgCmdText, req))
	}
	start := time.Now()
	body, notes, err := d.postTraced(client, msg)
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
	}
	return body, nil
}
