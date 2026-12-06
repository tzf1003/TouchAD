package winrm

import (
	"encoding/xml"
	"errors"
	"strconv"
	"strings"

	"github.com/masterzen/winrm/soap"

	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// exitCodeWaits：观察到 Done 状态却取不到可用退出码之后，最多再发出的 Receive 次数（超时也计入，不空等）。
// 退出码可能在后续帧里才给出；仍取不到就报 CodeExecExitMissing，绝不当作 0（#121）。
const exitCodeWaits = 3

// commandDone 与 masterzen 判定命令结束的状态串一致（response.go 的 ParseSlurpOutputErrResponse）。
const commandDone = soap.NS_WIN_SHELL + "/CommandState/Done"

// receiveDoc 只取 Receive 响应里与命令状态有关的部分。元素按本地名匹配，与 masterzen 的 XPath 一样不看前缀。
type receiveDoc struct {
	Body struct {
		Receive struct {
			States []commandState `xml:"CommandState"`
		} `xml:"ReceiveResponse"`
	} `xml:"Body"`
}

// commandState 的 ExitCode 用指针：要能区分「没有 ExitCode 元素」与「ExitCode 为 0」。
// masterzen 的 ParseSlurpOutputErrResponse 对这两种情况都返回 0，所以退出码不能直接用它的返回值。
type commandState struct {
	State    string  `xml:"State,attr"`
	ExitCode *string `xml:"ExitCode"`
}

// reportedExitCode 取出 Done 状态的 CommandState 里的退出码。ok 为假时 why 说明缺了什么（不回显目标返回的原文）。
func reportedExitCode(resp string) (code int, ok bool, why string) {
	var doc receiveDoc
	if err := xml.Unmarshal([]byte(resp), &doc); err != nil {
		return -1, false, "响应不是有效的 XML"
	}
	for _, st := range doc.Body.Receive.States {
		if st.State != commandDone {
			continue
		}
		if st.ExitCode == nil {
			return -1, false, "Done 状态里没有 ExitCode 元素"
		}
		v, err := strconv.Atoi(strings.TrimSpace(*st.ExitCode))
		if err != nil {
			return -1, false, "ExitCode 不是整数"
		}
		return v, true, ""
	}
	return -1, false, "响应里没有 Done 状态的 CommandState"
}

// exitMissingError 表示远端命令已结束（观察到 Done），但没有给出可用的退出码。与 sshx 的 ssh.exec.exit_missing 对应。
func exitMissingError(why string) error {
	return diag.New(diag.StageShell, CodeExecExitMissing, "命令结束，但目标没有返回退出码",
		"命令可能被异常终止，结果不可信；请到目标主机核对后再决定是否重新执行", false,
		errors.New("Done 状态的 CommandState："+why))
}
