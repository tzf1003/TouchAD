package archtest

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Windows 安装包的 WebView2 引导（#71）：NSIS 脚本只能在 Windows CI 里真正编译，
// 这里在所有平台上检查它的「接线」：配置指向它、带 BOM、定义了 mygo 会调用的宏、检测的是 Evergreen 客户端键、静默安装不弹窗。
func TestInstallerWebView2Hook(t *testing.T) {
	root := repoRoot(t)
	cfg, err := os.ReadFile(filepath.Join(root, "mygo.config.ts"))
	if err != nil {
		t.Fatal(err)
	}
	const rel = "packaging/windows/installer.nsh"
	if !strings.Contains(string(cfg), `installerInclude: "`+rel+`"`) {
		t.Fatalf("mygo.config.ts 的 windows.installerInclude 应指向 %s", rel)
	}
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
		t.Error(rel + " 必须是带 BOM 的 UTF-8（Unicode true 的 NSIS 才能正确读取中文）")
	}
	s := string(b)
	for _, want := range []string{
		"!macro customInstall",
		"{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}", // Evergreen 运行时的 EdgeUpdate 客户端 GUID，与 mygo/webview2 一致
		`"pv"`,
		"HKLM", "HKCU",
		"SetRegView 32", "SetRegView 64",
		"IfSilent", // 静默安装不弹窗
		"https://go.microsoft.com/fwlink/p/?LinkId=2124703", // 与 internal/platform.WebView2DownloadURL 一致
	} {
		if !strings.Contains(s, want) {
			t.Errorf("%s 缺少 %q", rel, want)
		}
	}
	// 引导只是提示，不得阻止安装完成：脚本里不能有 Abort / Quit。
	for _, bad := range []string{"\n  Abort", "\n    Abort", "Quit\n"} {
		if strings.Contains(s, bad) {
			t.Errorf("%s 不应中止安装（%q）", rel, strings.TrimSpace(bad))
		}
	}
}
