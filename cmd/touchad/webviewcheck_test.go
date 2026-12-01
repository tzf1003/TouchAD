package main

import (
	"os"
	"path/filepath"
	"testing"
)

// --webview-check 的证据文件只创建不覆盖（O_EXCL）：已存在的文件（含符号链接）不会被截断或跟随。
func TestWebviewCheckRefusesExistingFile(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := webviewCheck(victim); err == nil || code != 1 {
		t.Fatalf("已存在的文件应被拒绝：code=%d err=%v", code, err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("已存在的文件被改动：%q", b)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(victim, link); err == nil {
		if _, err := webviewCheck(link); err == nil {
			t.Fatal("符号链接应被拒绝")
		}
		if b, _ := os.ReadFile(victim); string(b) != "keep" {
			t.Fatalf("符号链接目标被改动：%q", b)
		}
	}
	// 新路径：写出 JSON（退出码由运行环境决定，这里只关心文件）。
	out := filepath.Join(dir, "out.json")
	if _, err := webviewCheck(out); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(out); err != nil || len(b) == 0 {
		t.Fatalf("应写出 JSON：%q %v", b, err)
	}
}
