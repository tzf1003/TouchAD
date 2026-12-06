package winrm

import (
	"encoding/xml"
	"errors"
	"strconv"
	"strings"

	"github.com/masterzen/winrm/soap"

	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// commandDone 与 masterzen 判定命令结束的状态串一致（response.go 的 ParseSlurpOutputErrResponse）。
const commandDone = soap.NS_WIN_SHELL + "/CommandState/Done"

// receiveDoc 只取 Receive 响应里与输出流结束和命令状态有关的部分。元素按本地名匹配，与 masterzen 的 XPath 一样不看前缀。
type receiveDoc struct {
	Body struct {
		Receive struct {
			Streams []stream       `xml:"Stream"`
			States  []commandState `xml:"CommandState"`
		} `xml:"ReceiveResponse"`
	} `xml:"Body"`
}

// stream 的 End="true" 表示该输出流（stdout 或 stderr）已经结束。
type stream struct {
	Name string `xml:"Name,attr"`
	End  string `xml:"End,attr"`
}

// commandState 的 ExitCode 用指针：要能区分「没有 ExitCode 元素」与「ExitCode 为 0」。
// masterzen 的 ParseSlurpOutputErrResponse 对这两种情况都返回 0，所以退出码不能直接用它的返回值。
type commandState struct {
	State    string  `xml:"State,attr"`
	ExitCode *string `xml:"ExitCode"`
}

// 已观察到的 WinRS 行为（#121）：命令在首个 Receive 到达服务端之前就已退出、且没有输出时，服务端返回
// CommandState Done、ExitCode 为 0，但 stdout 与 stderr 都没有 End="true" 的 Stream 元素；之后的 Receive 重复同样的状态，
// 轮询拿不到真实退出码。因此只有 Done 同时满足「输出流已结束」与「ExitCode 可解析」时才采信退出码。
//
// outputEnds 记录 stdout、stderr 是否已以 End 标记结束。可跨帧累计：结束标记可能出现在 Done 之前的帧里。
type outputEnds struct{ stdout, stderr bool }

// absorb 读入一条 Receive 响应里的输出流结束标记。响应带有 Done 状态时 done 为真，code 为退出码；
// 只有输出流已全部结束且 ExitCode 可解析时才可信，否则 why 说明缺了什么（不回显目标返回的原文）。
func (e *outputEnds) absorb(resp string) (done bool, code int, why string) {
	var doc receiveDoc
	if err := xml.Unmarshal([]byte(resp), &doc); err != nil {
		return true, -1, "响应不是有效的 XML"
	}
	for _, s := range doc.Body.Receive.Streams {
		if ended, _ := strconv.ParseBool(strings.TrimSpace(s.End)); !ended {
			continue
		}
		switch s.Name {
		case "stdout":
			e.stdout = true
		case "stderr":
			e.stderr = true
		}
	}
	for _, st := range doc.Body.Receive.States {
		if st.State != commandDone {
			continue
		}
		if !e.stdout || !e.stderr {
			return true, -1, "输出流尚未全部结束（缺少 stdout 或 stderr 的 End 标记）"
		}
		if st.ExitCode == nil {
			return true, -1, "没有 ExitCode 元素"
		}
		v, err := strconv.Atoi(strings.TrimSpace(*st.ExitCode))
		if err != nil {
			return true, -1, "ExitCode 不是整数"
		}
		return true, v, ""
	}
	return false, -1, ""
}

// exitMissingError 表示远端命令已结束（观察到 Done），但没有拿到可信的退出码。与 sshx 的 ssh.exec.exit_missing 对应。
func exitMissingError(why string) error {
	return diag.New(diag.StageShell, CodeExecExitMissing, "命令已结束，但没有拿到可信的退出码",
		"命令可能被异常终止，结果不可信；请到目标主机核对后再决定是否重新执行", false,
		errors.New("Done 状态："+why))
}
