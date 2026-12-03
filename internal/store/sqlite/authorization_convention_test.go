package sqlite

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// 授权状态（assets.authorization）的唯一写入口是 assetRepo.SetAuthorization，只由服务层范围重算调用（§2.4、§9.1 约定测试）。
// 这里扫描 internal 下所有非测试 Go 文件里的 SQL 字面量：凡是同时出现 assets、写动词与 authorization 的，
// 都必须位于 sqlite/assets.go 的 SetAuthorization 中。
var (
	authWriteVerb = regexp.MustCompile(`(?i)\b(update|insert\s+into|replace\s+into|upsert)\b`)
	authWord      = regexp.MustCompile(`(?i)\bauthorization\b`)
	assetsWord    = regexp.MustCompile(`(?i)\bassets\b`)
)

// writesAuthorization 判断一段 SQL 是否会写 assets.authorization。
func writesAuthorization(sql string) bool {
	return assetsWord.MatchString(sql) && authWriteVerb.MatchString(sql) && authWord.MatchString(sql)
}

type authWriter struct{ file, fn string }

// authorizationWriters 返回所有写 authorization 的字面量位置（文件 + 所在函数名，包级声明记为 <decl>）。
func authorizationWriters(t *testing.T, root string) []authWriter {
	t.Helper()
	var hits []authWriter
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			owner := "<decl>"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner = fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				v, err := strconv.Unquote(lit.Value)
				if err == nil && writesAuthorization(v) {
					hits = append(hits, authWriter{file: filepath.ToSlash(path), fn: owner})
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

func TestOnlySetAuthorizationWritesAuthorization(t *testing.T) {
	root, err := filepath.Abs("../..") // internal/
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "store", "sqlite", "assets.go")); err != nil {
		t.Fatalf("约定测试的扫描根目录不对: %v", err)
	}
	hits := authorizationWriters(t, root)
	if len(hits) == 0 {
		t.Fatal("没有找到 SetAuthorization 的写入语句，检测规则失效")
	}
	for _, h := range hits {
		if !strings.HasSuffix(h.file, "store/sqlite/assets.go") || h.fn != "SetAuthorization" {
			t.Fatalf("%s 中的 %s 写了 assets.authorization，只允许 assets.go 的 SetAuthorization 写入", h.file, h.fn)
		}
	}
}

func TestAuthorizationWriteDetectionFixtures(t *testing.T) {
	cases := []struct {
		sql  string
		want bool
	}{
		{"UPDATE assets SET authorization=? WHERE id=? AND project_id=?", true},
		{"update assets set note = ?, authorization = 'authorized' where id = ?", true},
		{"INSERT INTO assets (id, authorization) VALUES (?, ?)", true},
		{"INSERT INTO assets (id, note) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET authorization = excluded.authorization", true},
		{"SELECT id, authorization FROM assets WHERE a.authorization = ?", false},
		{"UPDATE assets SET note=? WHERE id=?", false},
		{"UPDATE domains SET name=? WHERE authorization_hint=?", false},
		{"UPDATE assets SET updated_at=? WHERE id=?", false},
	}
	for _, c := range cases {
		if got := writesAuthorization(c.sql); got != c.want {
			t.Errorf("writesAuthorization(%q) = %v，want %v", c.sql, got, c.want)
		}
	}
}
