//go:build windows

package platform

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/egoist/mygo"
)

// 真实检测（Windows CI）：用 WEBVIEW2_BROWSER_EXECUTABLE_FOLDER（固定版本运行时的官方入口）造出「没有 / 有」两种运行时，
// 断言 mygo.WebViewAvailable 与 StartupGuard 的行为，不依赖 runner 上是否预装 WebView2。
func fakeRuntime(t *testing.T, complete bool) string {
	t.Helper()
	dir := t.TempDir()
	if !complete {
		return dir
	}
	// ClientDLL 要求：根目录有 msedgewebview2.exe，且 EBWebView\<arch>\EmbeddedBrowserWebView.dll 存在（只检查存在性）。
	arch := "x64"
	if os.Getenv("PROCESSOR_ARCHITECTURE") == "ARM64" {
		arch = "arm64"
	}
	for _, f := range []string{"msedgewebview2.exe", filepath.Join("EBWebView", arch, "EmbeddedBrowserWebView.dll")} {
		p := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestWebViewAvailableReal(t *testing.T) {
	t.Run("固定目录里没有运行时", func(t *testing.T) {
		t.Setenv("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", fakeRuntime(t, false))
		if mygo.WebViewAvailable() {
			t.Fatal("空目录不是运行时，应报告不可用")
		}
		r := newGuard(false)
		g := DefaultStartupGuard(&r.stderr)
		g.Message, g.Open, g.Exit, g.Languages = r.g.Message, r.g.Open, r.g.Exit, r.g.Languages
		if g.Check() || len(r.exits) != 1 || r.exits[0] != ExitWebViewMissing {
			t.Errorf("真实检测 + 假对话框：exits=%v", r.exits)
		}
	})
	t.Run("固定目录里有运行时", func(t *testing.T) {
		t.Setenv("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", fakeRuntime(t, true))
		if !mygo.WebViewAvailable() {
			t.Fatal("目录里有 msedgewebview2.exe 与客户端库，应报告可用")
		}
		r := newGuard(true)
		g := DefaultStartupGuard(&r.stderr)
		g.Message, g.Open, g.Exit, g.Languages = r.g.Message, r.g.Open, r.g.Exit, r.g.Languages
		if !g.Check() || len(r.exits) != 0 || len(r.msgs) != 0 {
			t.Errorf("有运行时应原样放行：exits=%v msgs=%d", r.exits, len(r.msgs))
		}
	})
}
