package platform

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/egoist/mygo"
)

func TestPickStartupLang(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{
		{nil, LangZH},
		{[]string{}, LangZH},
		{[]string{"zh-Hans-CN"}, LangZH},
		{[]string{"zh-TW", "en-US"}, LangZH},
		{[]string{"ZH"}, LangZH},
		{[]string{"zh_CN"}, LangZH},
		{[]string{"en-US", "zh-CN"}, LangEN}, // 只看最偏好的语言
		{[]string{"en-GB"}, LangEN},
		{[]string{"de-DE"}, LangEN},
		{[]string{"", "ja-JP"}, LangEN},
		{[]string{" ", ""}, LangZH},
	} {
		if got := PickStartupLang(c.in); got != c.want {
			t.Errorf("PickStartupLang(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

// 中英两份文案的键集合一致、占位符都在，且都含下载链接与退出码。
func TestWebViewTextsComplete(t *testing.T) {
	zh, en := webviewTexts[LangZH], webviewTexts[LangEN]
	for lang, tx := range map[string]webviewText{LangZH: zh, LangEN: en} {
		for name, v := range map[string]string{
			"title": tx.title, "missingMsg": tx.missingMsg, "missingDetail": tx.missingDetail, "failedMsg": tx.failedMsg,
			"failedDetail": tx.failedDetail, "openDownload": tx.openDownload, "ok": tx.ok, "exitBtn": tx.exitBtn, "stderrMissingLine": tx.stderrMissingLine,
		} {
			if strings.TrimSpace(v) == "" {
				t.Errorf("%s.%s 为空", lang, name)
			}
		}
		for _, verb := range []string{"%[1]s", "%[2]s", "%[3]d"} {
			if !strings.Contains(tx.missingDetail, verb) {
				t.Errorf("%s.missingDetail 缺少占位符 %s", lang, verb)
			}
		}
		if !strings.Contains(tx.failedDetail, "%s") || !strings.Contains(tx.stderrMissingLine, "%s") {
			t.Errorf("%s 的 failedDetail / stderrMissingLine 缺少占位符", lang)
		}
	}
	if zh.title == en.title {
		t.Error("中英文案不应相同")
	}
	if webviewTextFor("xx") != zh {
		t.Error("未知语言应回落到简体中文")
	}
}

type guardRecorder struct {
	g       StartupGuard
	msgs    []mygo.MessageOptions
	opened  []string
	exits   []int
	stderr  bytes.Buffer
	button  int
	msgErr  error
	openErr error
}

func newGuard(available bool, langs ...string) *guardRecorder {
	r := &guardRecorder{}
	r.g = StartupGuard{
		Available: func() bool { return available },
		Languages: func() []string { return langs },
		Message: func(o mygo.MessageOptions) (mygo.MessageResult, error) {
			r.msgs = append(r.msgs, o)
			return mygo.MessageResult{Button: r.button}, r.msgErr
		},
		Open:   func(u string) error { r.opened = append(r.opened, u); return r.openErr },
		Exit:   func(c int) { r.exits = append(r.exits, c) },
		Stderr: &r.stderr,
	}
	return r
}

func TestCheckRuntimePresentDoesNothing(t *testing.T) {
	r := newGuard(true, "en-US")
	if !r.g.Check() {
		t.Fatal("有运行时时应返回 true")
	}
	if len(r.msgs) != 0 || len(r.opened) != 0 || len(r.exits) != 0 || r.stderr.Len() != 0 {
		t.Errorf("有运行时时不得有任何副作用：msgs=%d opened=%v exits=%v stderr=%q", len(r.msgs), r.opened, r.exits, r.stderr.String())
	}
}

func TestCheckRuntimeMissing(t *testing.T) {
	for _, c := range []struct {
		name      string
		langs     []string
		wantTitle string
	}{
		{"简体中文系统", []string{"zh-Hans-CN"}, "TouchAD 无法启动"},
		{"英文系统", []string{"en-US"}, "TouchAD cannot start"},
		{"无语言信息", nil, "TouchAD 无法启动"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newGuard(false, c.langs...)
			r.button = 1 // 点「退出」
			if r.g.Check() {
				t.Fatal("缺运行时时应返回 false，调用方不得继续启动")
			}
			if len(r.exits) != 1 || r.exits[0] != ExitWebViewMissing {
				t.Fatalf("退出码 = %v，期望 [%d]", r.exits, ExitWebViewMissing)
			}
			if len(r.msgs) != 1 {
				t.Fatalf("应弹出 1 个对话框，实际 %d", len(r.msgs))
			}
			m := r.msgs[0]
			if m.Title != c.wantTitle || m.Type != mygo.MessageError {
				t.Errorf("标题/类型 = %q/%q", m.Title, m.Type)
			}
			if len(m.Buttons) != 2 || m.CancelButton != 1 || m.DefaultButton != 0 {
				t.Errorf("按钮 = %v cancel=%d default=%d：Esc 必须等于「退出」", m.Buttons, m.CancelButton, m.DefaultButton)
			}
			for _, want := range []string{WebView2DownloadURL, WebView2StandaloneURL, "3"} {
				if !strings.Contains(m.Detail, want) {
					t.Errorf("对话框正文缺少 %q：%s", want, m.Detail)
				}
			}
			if len(r.opened) != 0 {
				t.Errorf("点「退出」不得打开浏览器：%v", r.opened)
			}
			if !strings.Contains(r.stderr.String(), WebView2DownloadURL) {
				t.Errorf("stderr 应含下载链接：%q", r.stderr.String())
			}
		})
	}
}

func TestCheckOpenDownloadThenExit(t *testing.T) {
	r := newGuard(false, "en")
	r.button = 0
	r.g.Check()
	if len(r.opened) != 1 || r.opened[0] != WebView2DownloadURL {
		t.Errorf("打开的链接 = %v", r.opened)
	}
	if !ExternalURLAllowed(r.opened[0]) {
		t.Error("下载链接必须是 SystemService.OpenExternal 同一套策略允许的外链")
	}
	if len(r.exits) != 1 || r.exits[0] != ExitWebViewMissing {
		t.Errorf("打开下载页后仍须以 %d 退出：%v", ExitWebViewMissing, r.exits)
	}

	// 打开浏览器失败：记 stderr，仍然干净退出。
	r = newGuard(false, "en")
	r.openErr = errors.New("no browser")
	r.g.Check()
	if !strings.Contains(r.stderr.String(), "no browser") || len(r.exits) != 1 || r.exits[0] != ExitWebViewMissing {
		t.Errorf("stderr=%q exits=%v", r.stderr.String(), r.exits)
	}
}

func TestCheckDialogFailureStillExitsCleanly(t *testing.T) {
	r := newGuard(false, "en")
	r.msgErr = errors.New("dialog failed")
	r.button = 0 // 即使「点了」按钮 0，对话框报错时也不打开浏览器
	if r.g.Check() {
		t.Fatal("应返回 false")
	}
	if len(r.opened) != 0 || len(r.exits) != 1 || r.exits[0] != ExitWebViewMissing {
		t.Errorf("opened=%v exits=%v", r.opened, r.exits)
	}
}

func TestOpenMainWindowOrExit(t *testing.T) {
	// 创建成功：原样返回，不弹窗不退出。
	r := newGuard(true, "en")
	want := &mygo.Window{}
	if got := r.g.OpenMainWindowOrExit(func() *mygo.Window { return want }, func() { t.Error("成功时不得清理") }); got != want {
		t.Error("成功时应返回窗口")
	}
	if len(r.msgs) != 0 || len(r.exits) != 0 {
		t.Error("成功时不得有副作用")
	}

	// mygo 以 panic 报告创建失败：转成原生错误框 + 明确退出码，进程不带调用栈崩溃。
	r = newGuard(true, "zh-CN")
	var order []string
	r.g.Exit = func(code int) { order = append(order, "exit") }
	got := r.g.OpenMainWindowOrExit(func() *mygo.Window {
		panic("mygo: cannot create window: boom\x07")
	}, func() { order = append(order, "cleanup") })
	if strings.Join(order, ",") != "cleanup,exit" {
		t.Errorf("应先清理（关闭数据库等）再退出，实际 %v", order)
	}
	r.exits = append(r.exits, ExitWindowFailed) // 上面替换了 Exit，补记退出码以便下面统一断言
	if got != nil {
		t.Error("失败时应返回 nil")
	}
	if len(r.exits) != 1 || r.exits[0] != ExitWindowFailed {
		t.Errorf("退出码 = %v，期望 [%d]", r.exits, ExitWindowFailed)
	}
	if len(r.msgs) != 1 || r.msgs[0].Type != mygo.MessageError || !strings.Contains(r.msgs[0].Detail, "boom") || strings.Contains(r.msgs[0].Detail, "\x07") {
		t.Errorf("对话框 = %+v", r.msgs)
	}
	if !strings.Contains(r.stderr.String(), "boom") {
		t.Errorf("stderr = %q", r.stderr.String())
	}
}

// 非「窗口创建失败」的 panic（编程错误）不得被误报成 WebView2 故障：原样继续抛出，不弹窗不退出。
func TestOpenMainWindowOrExitRepanicsOtherPanics(t *testing.T) {
	for name, v := range map[string]any{"其它字符串": "mygo: invalid color", "error 值": errors.New("boom")} {
		t.Run(name, func(t *testing.T) {
			r := newGuard(true, "en")
			cleaned := false
			func() {
				defer func() {
					if recover() == nil {
						t.Error("应继续抛出 panic")
					}
				}()
				r.g.OpenMainWindowOrExit(func() *mygo.Window { panic(v) }, func() { cleaned = true })
			}()
			if len(r.msgs) != 0 || len(r.exits) != 0 || cleaned {
				t.Errorf("不得弹窗/退出/清理：msgs=%d exits=%v cleaned=%v", len(r.msgs), r.exits, cleaned)
			}
		})
	}
}

func TestExitCodesAreDistinct(t *testing.T) {
	// 0/1 惯例，2 是 Go 未捕获 panic 的退出码：我们的退出码不得与之冲突，也不得互相冲突。
	seen := map[int]bool{0: true, 1: true, 2: true}
	for _, c := range []int{ExitWebViewMissing, ExitWindowFailed} {
		if seen[c] {
			t.Errorf("退出码 %d 冲突", c)
		}
		seen[c] = true
	}
}
