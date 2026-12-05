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
	// Lang 返回确认框语言（zh-CN | en）；为 nil 或返回未知值时用简体中文。
	// 每次弹框时读取，所以设置里切换语言后下一次确认框立刻生效。
	Lang func() string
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
	lang := LangZH
	if c.Lang != nil {
		lang = c.Lang()
	}
	t := textFor(lang)
	res, err := mygo.Dialog.Message(mygo.MessageOptions{
		Parent:             parent,
		Type:               mygo.MessageWarning,
		Title:              titleFor(t.title, req),
		Message:            sanitize(summaryFor(lang, req), 200),
		Detail:             confirmDetail(req, lang),
		Buttons:            []string{t.cancel, t.confirm},
		DefaultButton:      0,
		CancelButton:       0,
		DestructiveButtons: []int{1},
	})
	if err != nil {
		return false, err
	}
	return res.Button == 1, nil
}

// titleFor 在两级确认里给标题加上「（第 n/m 级）」，让操作员知道还有下一级。
func titleFor(base string, req access.ConfirmRequest) string {
	if req.Stages > 1 {
		return fmt.Sprintf("%s (%d/%d)", base, req.Stage, req.Stages)
	}
	return base
}

const (
	maxListedTargets = 5
	// maxRiskItemRunes 是单条风险项的显示上限。风险项由 Go 服务层用常量模板生成，但模板里可以插入来自目标环境的数据
	// （如证书的主题/颁发者，或最长 2048 字节的外部链接完整地址），所以每条都要经 sanitize 并受此上限约束——
	// 不要因为「是常量模板」就放宽 sanitize；上限须大于完整外链长度与前缀之和，避免地址被截断。
	maxRiskItemRunes = 2200
)

// confirmDetail 由 Go 根据请求生成对话框正文：动作、发起者、风险、目标数量与前若干项、内容摘要前缀。
// 页面里显示的摘要与此一致，供操作员核对（ARCHITECTURE.md §3.1）。
func confirmDetail(req access.ConfirmRequest, lang string) string {
	t := textFor(lang)
	var b strings.Builder
	fmt.Fprintf(&b, "%s%s\n%s%s\n%s%s\n", t.action, sanitize(req.Action, 80), t.actor, sanitize(string(req.Actor), 80), t.risk, t.riskName(req.Risk))
	// 风险项逐条完整列出（每条只去控制字符，上限远大于任何一条固定文案）：
	// 确认框是高风险动作唯一的防线，任何降级项都不得被截断或省略。
	if rs := risksFor(lang, req); len(rs) > 0 {
		b.WriteString(t.risks + "\n")
		for _, r := range rs {
			fmt.Fprintf(&b, "  ! %s\n", sanitize(r, maxRiskItemRunes))
		}
	}
	if n := max(len(req.Targets), req.TargetsTotal); n > 0 {
		fmt.Fprintf(&b, "%s"+t.targetsCount+"\n", t.targets, n)
		for i, tg := range req.Targets {
			if i == maxListedTargets {
				break
			}
			fmt.Fprintf(&b, "  · %s\n", sanitize(tg, 120))
		}
		if listed := min(len(req.Targets), maxListedTargets); n > listed {
			fmt.Fprintf(&b, "  "+t.targetsMore+"\n", n-listed)
		}
	}
	if d := sanitize(req.Digest, 64); d != "" {
		if len(d) > 12 {
			d = d[:12]
		}
		fmt.Fprintf(&b, "%s%s…\n", t.digest, d)
	}
	b.WriteString("\n" + t.auditNote)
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
