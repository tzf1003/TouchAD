package platform

import (
	"fmt"
	"io"
	"runtime"
	"strings"

	"github.com/egoist/mygo"
)

// 进程退出码。0 与 1 沿用惯例；Go 未捕获的 panic 是 2，所以这里从 3 开始，
// 让排障时一眼分清「没有 WebView2」「窗口创建失败」与「运行时崩溃」。
const (
	// ExitWebViewMissing：本机没有 WebView2 运行时（Windows 10 的常见情况）。已弹出原生提示。
	ExitWebViewMissing = 3
	// ExitWindowFailed：运行时在、但创建主窗口失败。已弹出原生提示。
	ExitWindowFailed = 4
)

const (
	// WebView2DownloadURL 是微软的 Evergreen 引导程序（在线安装，几 MB）的固定跳转链接，也是 MyGo 自己的报错里给的地址。
	WebView2DownloadURL = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"
	// WebView2StandaloneURL 是官方下载页，含离线安装包（Evergreen Standalone），供不能联网的机器使用。
	WebView2StandaloneURL = "https://developer.microsoft.com/microsoft-edge/webview2/"
)

// webviewText 是启动前原生提示的全部固定文案（对话框尚在窗口创建之前，没有页面可用，也读不到设置里的语言，
// 所以语言取自系统界面语言，见 pickStartupLang）。
type webviewText struct {
	title             string
	missingMsg        string
	missingDetail     string // Printf 模板：%[1]s 引导程序链接，%[2]s 离线安装页，%[3]d 退出码
	failedMsg         string
	failedDetail      string // Printf 模板：%s 脱敏后的错误
	openDownload, ok  string
	exitBtn           string
	stderrMissingLine string // 给命令行/日志：%s 下载链接
}

var webviewTexts = map[string]webviewText{
	LangZH: {
		title:      "TouchAD 无法启动",
		missingMsg: "缺少 Microsoft Edge WebView2 运行时",
		missingDetail: "TouchAD 的界面依赖 WebView2 运行时，但这台电脑上没有找到。\n\n" +
			"Windows 11 与较新的 Windows 10 已自带；其余请先安装，再重新启动 TouchAD：\n" +
			"  • 在线安装（推荐）：%[1]s\n" +
			"  • 离线安装包（无法联网时）：%[2]s\n\n" +
			"点「打开下载页面」会用默认浏览器打开在线安装链接；TouchAD 随后退出（退出码 %[3]d）。",
		failedMsg:         "无法创建主窗口",
		failedDetail:      "WebView2 运行时存在，但主窗口创建失败。可尝试修复或重新安装 Microsoft Edge WebView2 运行时后再启动。\n\n原因：%s",
		openDownload:      "打开下载页面",
		ok:                "确定",
		exitBtn:           "退出",
		stderrMissingLine: "TouchAD: 缺少 Microsoft Edge WebView2 运行时，请从 %s 安装后重试",
	},
	LangEN: {
		title:      "TouchAD cannot start",
		missingMsg: "The Microsoft Edge WebView2 Runtime is missing",
		missingDetail: "TouchAD's interface needs the WebView2 Runtime, and it was not found on this computer.\n\n" +
			"Windows 11 and recent Windows 10 builds include it; otherwise install it, then start TouchAD again:\n" +
			"  • Online installer (recommended): %[1]s\n" +
			"  • Offline installer (no internet): %[2]s\n\n" +
			"\"Open download page\" opens the online installer link in your default browser; TouchAD then exits (exit code %[3]d).",
		failedMsg:         "The main window could not be created",
		failedDetail:      "The WebView2 Runtime is present, but creating the main window failed. Try repairing or reinstalling the Microsoft Edge WebView2 Runtime, then start TouchAD again.\n\nReason: %s",
		openDownload:      "Open download page",
		ok:                "OK",
		exitBtn:           "Exit",
		stderrMissingLine: "TouchAD: the Microsoft Edge WebView2 Runtime is missing; install it from %s and try again",
	},
}

func webviewTextFor(lang string) webviewText {
	if t, ok := webviewTexts[lang]; ok {
		return t
	}
	return webviewTexts[LangZH]
}

// PickStartupLang 按系统界面语言偏好（BCP 47，最偏好者在前）选原生提示的语言：
// 第一个语言是中文（zh、zh-Hans-CN、zh-TW……）或没有任何偏好信息时用简体中文（与 ui.language 默认值一致），否则用英文。
func PickStartupLang(preferred []string) string {
	for _, tag := range preferred {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" {
			continue
		}
		if tag == "zh" || strings.HasPrefix(tag, "zh-") || strings.HasPrefix(tag, "zh_") {
			return LangZH
		}
		return LangEN
	}
	return LangZH
}

// StartupGuard 是启动前运行时检查的依赖，全部可替换，便于在无窗口、非 Windows 的环境里测试。
type StartupGuard struct {
	// Available 报告是否能创建显示网页的窗口（生产实现是 mygo.WebViewAvailable：只读注册表与磁盘，
	// 与真正创建窗口时用的查找逻辑一致，两者不会不一致）。
	Available func() bool
	// Languages 返回系统界面语言偏好。
	Languages func() []string
	// Message 弹出模态原生消息框并返回被点的按钮序号。
	Message func(mygo.MessageOptions) (mygo.MessageResult, error)
	// Open 用系统默认浏览器打开链接。
	Open func(url string) error
	// Exit 立即结束进程。
	Exit func(code int)
	// Stderr 接收一行文字诊断（GUI 子系统的 exe 通常看不到，但从命令行/重定向启动时有用）。
	Stderr io.Writer
}

// DefaultStartupGuard 返回接到 mygo 的实现。对话框与 Shell 要求应用已就绪，所以只能在 App.WhenReady 之后调用 Check。
//
// 只在 Windows 上做检查：macOS 的 WKWebView 是系统自带的；Linux 缺 WebKitGTK 是另一回事（提示文案与指引都不同），保持原行为。
func DefaultStartupGuard(stderr io.Writer) StartupGuard {
	available := func() bool { return true }
	if runtime.GOOS == "windows" {
		available = mygo.WebViewAvailable
	}
	return StartupGuard{
		Available: available,
		Languages: mygo.App.PreferredLanguages,
		Message:   mygo.Dialog.Message,
		Open:      mygo.Shell.OpenExternal,
		Exit:      mygo.App.Exit,
		Stderr:    stderr,
	}
}

// Check 在创建任何窗口（以及打开数据库等有副作用的动作）之前调用：运行时在则返回 true，什么也不做；
// 缺失则弹出中英原生提示（说明原因、给出下载与离线安装指引），按用户选择可打开下载页，然后以 ExitWebViewMissing 退出。
// Exit 返回后（测试里的假实现）Check 返回 false，调用方不得继续启动。
func (g StartupGuard) Check() bool {
	if g.Available() {
		return true
	}
	lang := PickStartupLang(g.Languages())
	t := webviewTextFor(lang)
	if g.Stderr != nil {
		_, _ = fmt.Fprintf(g.Stderr, t.stderrMissingLine+"\n", WebView2DownloadURL)
	}
	res, err := g.Message(mygo.MessageOptions{
		Type:          mygo.MessageError,
		Title:         t.title,
		Message:       t.missingMsg,
		Detail:        fmt.Sprintf(t.missingDetail, WebView2DownloadURL, WebView2StandaloneURL, ExitWebViewMissing),
		Buttons:       []string{t.openDownload, t.exitBtn},
		DefaultButton: 0,
		CancelButton:  1, // Esc / 关闭窗口 = 退出
	})
	// 对话框本身失败（极少见）也要干净退出：已经写了 stderr，不再试图继续。
	if err == nil && res.Button == 0 && g.Open != nil {
		if oerr := g.Open(WebView2DownloadURL); oerr != nil && g.Stderr != nil {
			_, _ = fmt.Fprintf(g.Stderr, "TouchAD: open %s: %v\n", WebView2DownloadURL, oerr)
		}
	}
	g.Exit(ExitWebViewMissing)
	return false
}

// windowCreateFailedPrefix 是 mygo 报告窗口创建失败（运行时 DLL 加载失败、数据存储不可用等）的 panic 文本前缀。
const windowCreateFailedPrefix = "mygo: cannot create window:"

// OpenMainWindowOrExit 创建主窗口；mygo 以 panic 报告「窗口创建失败」（如运行时存在但客户端库损坏）时，
// 弹出原生错误框、先调用 cleanup（调用方在这里关闭已打开的数据库等资源，因为 App.Exit 不触发 OnWillQuit），
// 再以 ExitWindowFailed 退出，而不是让进程带着调用栈崩溃。
// 只接住上述一种 panic：其它 panic（我们自己的编程错误，如背景色解析失败）原样继续抛出，避免被误报成 WebView2 故障。
// 成功时返回窗口。注意：运行时文件在、但异步创建浏览器环境失败（进程起不来、被策略拦截）不会 panic，
// 此时窗口为空白，这条路径覆盖不到（见 ARCHITECTURE.md §12.4）。
func (g StartupGuard) OpenMainWindowOrExit(open func() *mygo.Window, cleanup func()) (win *mygo.Window) {
	defer func() {
		if r := recover(); r != nil {
			msg, ok := r.(string)
			if !ok || !strings.HasPrefix(msg, windowCreateFailedPrefix) {
				panic(r)
			}
			g.windowFailed(msg, cleanup)
			win = nil
		}
	}()
	return open()
}

func (g StartupGuard) windowFailed(reason string, cleanup func()) {
	t := webviewTextFor(PickStartupLang(g.Languages()))
	reason = sanitize(reason, 400)
	if g.Stderr != nil {
		_, _ = fmt.Fprintf(g.Stderr, "TouchAD: %s: %s\n", t.failedMsg, reason)
	}
	_, _ = g.Message(mygo.MessageOptions{
		Type:    mygo.MessageError,
		Title:   t.title,
		Message: t.failedMsg,
		Detail:  fmt.Sprintf(t.failedDetail, reason),
		Buttons: []string{t.ok},
	})
	if cleanup != nil {
		cleanup()
	}
	g.Exit(ExitWindowFailed)
}
