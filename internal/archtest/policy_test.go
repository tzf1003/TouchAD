package archtest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// 本文件是 CI 的「禁用符号 / CSP 基线」检查（ARCHITECTURE.md §2.2、§6.2；issue #12）。
// 它们是普通 Go 测试，本机 `go test ./internal/archtest` 就能跑，CI 的 checks 作业再跑一次。

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
		if d == filepath.Dir(d) {
			t.Fatal("找不到仓库根目录")
		}
	}
}

// walk 遍历 root 下满足 ext 的源文件（跳过依赖、构建产物与本文件所在的检查代码）。
func walk(t *testing.T, root string, exts []string, fn func(path string, data []byte)) {
	t.Helper()
	skip := map[string]bool{"node_modules": true, ".git": true, "dist": true, "build": true, ".mygo": true}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		for _, e := range exts {
			if strings.HasSuffix(p, e) {
				b, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				fn(p, b)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Go 代码不得使用 NTLM 绑定：NTLMBindWithHash 是 pass-the-hash（非目标），NTLMBind 把口令派生物交给 NTLM（§6.2）。
var ntlmRe = regexp.MustCompile(`\bNTLMBind(WithHash|WithHashAndDomain)?\b|\bNTLMBindWith`)

func TestNoNTLMBind(t *testing.T) {
	root := repoRoot(t)
	checkNTLM(t, root)
}

func checkNTLM(t *testing.T, root string) {
	t.Helper()
	walk(t, root, []string{".go"}, func(p string, b []byte) {
		if filepath.Base(p) == "policy_test.go" {
			return
		}
		if loc := ntlmRe.FindIndex(b); loc != nil {
			t.Errorf("%s: 出现被禁用的 NTLM 绑定符号 %q", p, b[loc[0]:loc[1]])
		}
	})
}

// 前端：不允许用字符串拼 HTML、srcdoc 与 iframe（同源子框架可触达桥接对象，§2.2）。
var feForbidden = []string{"dangerouslySetInnerHTML", "srcdoc", "<iframe", "innerHTML", "insertAdjacentHTML"}

func TestFrontendForbiddenPatterns(t *testing.T) {
	root := filepath.Join(repoRoot(t), "frontend")
	checkFrontend(t, root)
}

func checkFrontend(t *testing.T, root string) {
	t.Helper()
	walk(t, root, []string{".ts", ".tsx", ".js", ".jsx", ".html"}, func(p string, b []byte) {
		// 规则自己（ESLint 配置、本测试数据）与生成的客户端除外；测试里允许出现这些词来断言「不存在」。
		base := filepath.Base(p)
		if base == "eslint.config.js" || strings.HasSuffix(base, ".test.ts") || strings.HasSuffix(base, ".test.tsx") {
			return
		}
		s := string(b)
		for _, f := range feForbidden {
			if strings.Contains(s, f) {
				t.Errorf("%s: 出现被禁用的模式 %q", p, f)
			}
		}
	})
}

// CSP 基线（ARCHITECTURE.md §2.2）。style-src 只允许在 PR 里说明后加 'unsafe-inline'。
var cspBaseline = map[string]string{
	"default-src": "'self'",
	"script-src":  "'self'",
	"style-src":   "'self'",
	"img-src":     "'self' data:",
	"font-src":    "'self'",
	"connect-src": "'self'",
	"object-src":  "'none'",
	"base-uri":    "'none'",
	"frame-src":   "'none'",
	"form-action": "'none'",
}

var cspMeta = regexp.MustCompile(`(?s)<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]*)"`)

// parseCSP 把 CSP 字符串解析为 指令→规范化的值。
func parseCSP(csp string) map[string]string {
	out := map[string]string{}
	for _, d := range strings.Split(csp, ";") {
		f := strings.Fields(d)
		if len(f) == 0 {
			continue
		}
		out[f[0]] = strings.Join(f[1:], " ")
	}
	return out
}

// cspViolations 返回与基线不符之处。
func cspViolations(html string) []string {
	m := cspMeta.FindStringSubmatch(html)
	if m == nil {
		return []string{"没有 <meta http-equiv=\"Content-Security-Policy\">"}
	}
	got := parseCSP(m[1])
	var v []string
	for k, want := range cspBaseline {
		have, ok := got[k]
		if !ok {
			v = append(v, k+" 缺失")
			continue
		}
		if k == "style-src" && have == "'self' 'unsafe-inline'" {
			v = append(v, "style-src 含 'unsafe-inline'：只有 PR 里说明确需内联样式时才允许，请同时更新基线")
			continue
		}
		if have != want {
			v = append(v, k+" = "+have+"，基线是 "+want)
		}
	}
	for k := range got {
		if _, ok := cspBaseline[k]; !ok {
			v = append(v, "基线之外的指令 "+k)
		}
	}
	return v
}

func TestCSPBaselineSource(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "frontend", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range cspViolations(string(b)) {
		t.Error("frontend/index.html: " + v)
	}
}

// TestCSPBaselineDist 在 CI 构建前端之后（设置 TOUCHAD_REQUIRE_DIST=1）检查真正的产物。
func TestCSPBaselineDist(t *testing.T) {
	p := filepath.Join(repoRoot(t), "frontend", "dist", "index.html")
	b, err := os.ReadFile(p)
	if err != nil {
		if os.Getenv("TOUCHAD_REQUIRE_DIST") == "1" {
			t.Fatalf("CI 要求检查 %s：%v", p, err)
		}
		t.Skip("frontend/dist 尚未构建")
	}
	for _, v := range cspViolations(string(b)) {
		t.Error("frontend/dist/index.html: " + v)
	}
}

// ---- 检查器自身的负面测试：被禁用的内容必须真的让检查失败 ----

func TestPolicyCheckersCatchViolations(t *testing.T) {
	t.Run("NTLMBindWithHash", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte("package x\nfunc f(c interface{ NTLMBindWithHash() }) { c.NTLMBindWithHash() }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if !failed(func(t *testing.T) { checkNTLM(t, dir) }) {
			t.Fatal("NTLMBindWithHash 应被检查拦下")
		}
	})
	t.Run("dangerouslySetInnerHTML", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.tsx"), []byte("<div dangerouslySetInnerHTML={{__html: x}} />"), 0o644); err != nil {
			t.Fatal(err)
		}
		if !failed(func(t *testing.T) { checkFrontend(t, dir) }) {
			t.Fatal("dangerouslySetInnerHTML 应被检查拦下")
		}
	})
	t.Run("放宽 CSP", func(t *testing.T) {
		for name, html := range map[string]string{
			"unsafe-inline 脚本": `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-src 'none'; form-action 'none'">`,
			"缺 frame-src":      `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'">`,
			"远程 connect-src":   `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://evil.example; object-src 'none'; base-uri 'none'; frame-src 'none'; form-action 'none'">`,
			"没有 CSP":           `<html></html>`,
		} {
			if len(cspViolations(html)) == 0 {
				t.Errorf("%s：应被判为违规", name)
			}
		}
		good := `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-src 'none'; form-action 'none'">`
		if v := cspViolations(good); len(v) != 0 {
			t.Errorf("基线本身不应违规: %v", v)
		}
	})
}

// failed 在子测试里运行 fn，返回它是否调用了 t.Error/Fatal。
func failed(fn func(t *testing.T)) bool {
	ft := &testing.T{}
	done := make(chan struct{})
	go func() { defer close(done); fn(ft) }()
	<-done
	return ft.Failed()
}
