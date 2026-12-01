// Package archtest 以测试形式强制 ARCHITECTURE.md §3 的依赖规则与 AGENTS.md 的导入约束。
package archtest

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

const (
	modPath = "github.com/tzf1003/touchad"
	mygoPkg = "github.com/egoist/mygo"
)

type pkg struct {
	ImportPath string
	Imports    []string
}

// rule：from 前缀的包不得导入 forbid 中任一前缀的包（allowSelf 时同树内导入不算违规）。
type rule struct {
	name    string
	from    []string
	forbid  []string
	allowed []string // 例外：from 中这些前缀不受本规则约束
}

var rules = []rule{
	{
		name:   "mygo 只允许被 cmd/touchad、internal/ipc、internal/platform 导入",
		from:   []string{modPath + "/internal/", modPath + "/cmd/"},
		forbid: []string{mygoPkg},
		allowed: []string{
			modPath + "/cmd/touchad",
			modPath + "/internal/ipc",
			modPath + "/internal/platform",
		},
	},
	{
		name:   "protocol/* 不依赖业务、权限、存储与 IPC",
		from:   []string{modPath + "/internal/protocol/"},
		forbid: []string{modPath + "/internal/service", modPath + "/internal/store", modPath + "/internal/access", modPath + "/internal/audit", modPath + "/internal/ipc", modPath + "/internal/mcpserver", modPath + "/internal/app", modPath + "/internal/platform"},
	},
	{
		name:   "ipc/mcpserver 只依赖 service，不直接依赖 protocol/store",
		from:   []string{modPath + "/internal/ipc", modPath + "/internal/mcpserver"},
		forbid: []string{modPath + "/internal/protocol", modPath + "/internal/store"},
	},
	{
		// 远程会话服务经统一接口 internal/remote 使用协议，具体协议由 internal/app 装配（spike #23 / #27）。
		name:   "service 不直接依赖具体远程协议实现 protocol/winrm",
		from:   []string{modPath + "/internal/service"},
		forbid: []string{modPath + "/internal/protocol/winrm"},
	},
	{
		name:   "service 及以下不依赖 ipc/mcpserver/app",
		from:   []string{modPath + "/internal/service", modPath + "/internal/store", modPath + "/internal/access", modPath + "/internal/audit", modPath + "/internal/secret", modPath + "/internal/redact"},
		forbid: []string{modPath + "/internal/ipc", modPath + "/internal/mcpserver", modPath + "/internal/app"},
	},
}

func hasPrefix(path string, prefixes []string) bool {
	for _, p := range prefixes {
		if path == p || strings.HasPrefix(path, p+"/") || (strings.HasSuffix(p, "/") && strings.HasPrefix(path, p)) {
			return true
		}
	}
	return false
}

func listPackages(t *testing.T) []pkg {
	t.Helper()
	cmd := exec.Command("go", "list", "-json", modPath+"/...")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list: %v\n%s", err, errb.String())
	}
	var pkgs []pkg
	dec := json.NewDecoder(&out)
	for dec.More() {
		var p pkg
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}

func violations(pkgs []pkg, rules []rule) []string {
	var v []string
	for _, r := range rules {
		for _, p := range pkgs {
			if !hasPrefix(p.ImportPath, r.from) || hasPrefix(p.ImportPath, r.allowed) {
				continue
			}
			for _, imp := range p.Imports {
				if hasPrefix(imp, r.forbid) {
					v = append(v, p.ImportPath+" 导入了 "+imp+"（规则：“"+r.name+"”）")
				}
			}
		}
	}
	return v
}

func TestImportRules(t *testing.T) {
	if v := violations(listPackages(t), rules); len(v) > 0 {
		t.Fatalf("违反依赖规则:\n  %s", strings.Join(v, "\n  "))
	}
}

// 规则本身要能抓到违规，否则检查形同虚设。
func TestRulesDetectViolations(t *testing.T) {
	bad := []pkg{
		{ImportPath: modPath + "/internal/service/domain", Imports: []string{mygoPkg}},
		{ImportPath: modPath + "/internal/protocol/ldapx", Imports: []string{modPath + "/internal/store/sqlite"}},
		{ImportPath: modPath + "/internal/ipc", Imports: []string{modPath + "/internal/protocol/ldapx"}},
		{ImportPath: modPath + "/internal/service/domain", Imports: []string{modPath + "/internal/ipc"}},
	}
	if got := len(violations(bad, rules)); got != 4 {
		t.Fatalf("应检出 4 处违规，实际 %d", got)
	}
	ok := []pkg{
		{ImportPath: modPath + "/internal/ipc", Imports: []string{mygoPkg, modPath + "/internal/service/domain"}},
		{ImportPath: modPath + "/internal/protocol/ldapx", Imports: []string{modPath + "/internal/secret"}},
	}
	if v := violations(ok, rules); len(v) != 0 {
		t.Fatalf("不应误报: %v", v)
	}
}
