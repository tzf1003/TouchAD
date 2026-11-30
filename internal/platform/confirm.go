package platform

import (
	"context"
	"fmt"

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
		Message:            req.Summary,
		Detail:             fmt.Sprintf("操作：%s\n发起者：%s\n风险等级：%s\n\n此操作会被写入审计日志。", req.Action, req.Actor, req.Risk),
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
