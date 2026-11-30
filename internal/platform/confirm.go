package platform

import (
	"context"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/egoist/mygo"
	"github.com/tzf1003/touchad/internal/access"
)

// NativeConfirmer 用原生对话框（mygo.Dialog.Message）向操作员确认高风险动作。
//
// 为什么不走页面：页面经 IPC 能调用全部 Go 绑定，渲染进程一旦失守就能「自批自签」；
// 原生对话框由 Go 进程弹出、结果直接回到 Guard，页面无法代答（ARCHITECTURE.md §3.1、§8）。
// 对话框是模态阻塞的，只能在窗口创建之后（App.WhenReady 之后）使用。
type NativeConfirmer struct {
	// Parent 返回对话框的父窗口（可为 nil）。
	Parent func() *mygo.Window
}

var _ access.Confirmer = NativeConfirmer{}

// Confirm 弹出确认框。默认按钮与 Esc 都是「取消」，确认按钮标为破坏性。
func (c NativeConfirmer) Confirm(ctx context.Context, req access.ConfirmRequest) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var parent *mygo.Window
	if c.Parent != nil {
		parent = c.Parent()
	}
	res, err := mygo.Dialog.Message(mygo.MessageOptions{
		Parent:             parent,
		Type:               mygo.MessageWarning,
		Title:              "确认高风险操作",
		Message:            sanitize(req.Summary, 200),
		Detail:             confirmDetail(req),
		Buttons:            []string{"取消", "确认执行"},
		DefaultButton:      0,
		CancelButton:       0,
		DestructiveButtons: []int{1},
	})
	if err != nil {
		return false, err
	}
	return res.Button == 1, nil
}

const maxListedTargets = 5

// confirmDetail 由 Go 根据请求生成对话框正文：动作、发起者、风险、目标数量与前若干项、内容摘要前缀。
// 页面里显示的摘要与此一致，供操作员核对（ARCHITECTURE.md §3.1）。
func confirmDetail(req access.ConfirmRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "操作：%s\n发起者：%s\n风险等级：%s\n", sanitize(req.Action, 80), sanitize(string(req.Actor), 80), req.Risk)
	if n := len(req.Targets); n > 0 {
		fmt.Fprintf(&b, "目标：共 %d 项\n", n)
		for i, t := range req.Targets {
			if i == maxListedTargets {
				fmt.Fprintf(&b, "  … 另有 %d 项\n", n-maxListedTargets)
				break
			}
			fmt.Fprintf(&b, "  · %s\n", sanitize(t, 120))
		}
	}
	if d := sanitize(req.Digest, 64); d != "" {
		if len(d) > 12 {
			d = d[:12]
		}
		fmt.Fprintf(&b, "内容摘要：%s…\n", d)
	}
	b.WriteString("\n此操作会被写入审计日志。")
	return b.String()
}

// sanitize 去掉控制字符与不可见格式字符（含换行、双向文本控制符）并按字符数截断：
// 目标环境的字符串不得借确认框伪造多行内容或反转显示顺序。
func sanitize(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			continue
		}
		if n == max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
