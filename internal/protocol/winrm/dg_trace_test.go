//go:build winhost || winlab

package winrm

// DIAG(#121)：临时诊断，定位后删除。逐条记录 WS-Man 请求与响应的关联（MessageID ↔ RelatesTo、ShellId/CommandId），
// 以及 CommandState 原始片段；不记录输出流内容。

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mwinrm "github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"
)

type dgTransport struct {
	t     *testing.T
	inner mwinrm.Transporter
	seq   atomic.Int64
}

var (
	dgAction   = regexp.MustCompile(`<a:Action[^>]*>([^<]+)</a:Action>`)
	dgMsgID    = regexp.MustCompile(`MessageID[^>]*>([^<]+)</`)
	dgRelates  = regexp.MustCompile(`RelatesTo[^>]*>([^<]+)</`)
	dgCmdAttr  = regexp.MustCompile(`CommandId="([^"]+)"`)
	dgShellSel = regexp.MustCompile(`Name="ShellId"[^>]*>([^<]+)</`)
	dgCmdText  = regexp.MustCompile(`<(?:\w+:)?Command>([^<]*)</`)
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

func (d *dgTransport) Transport(ep *mwinrm.Endpoint) error { return d.inner.Transport(ep) }

func (d *dgTransport) Post(client *mwinrm.Client, msg *soap.SoapMessage) (string, error) {
	n := d.seq.Add(1)
	req := msg.String()
	act := path.Base(dgFind(dgAction, req))
	line := fmt.Sprintf("DGTRACE #%03d req=%s msgid=%s shell=%s cmd=%s", n, act, dgFind(dgMsgID, req), dgFind(dgShellSel, req), dgFind(dgCmdAttr, req))
	if act == "Command" {
		line += fmt.Sprintf(" cmdline=%q", dgFind(dgCmdText, req))
	}
	start := time.Now()
	body, err := d.inner.Post(client, msg)
	line += fmt.Sprintf(" dur=%s", time.Since(start).Round(time.Millisecond))
	if err != nil {
		d.t.Logf("%s err=%v", line, err)
		return body, err
	}
	relates := dgFind(dgRelates, body)
	line += fmt.Sprintf(" | relates=%s relates_ok=%t len=%d", relates, relates == dgFind(dgMsgID, req), len(body))
	for _, m := range dgIDElem.FindAllStringSubmatch(body, -1) {
		line += fmt.Sprintf(" rsp.%s=%s", m[1], m[2])
	}
	for _, st := range dgCmdState.FindAllString(body, -1) {
		s := dgNSShort.Replace(st)
		if len(s) > 400 {
			s = s[:400] + "…"
		}
		line += " state=" + s
	}
	d.t.Log(line)
	return body, nil
}
