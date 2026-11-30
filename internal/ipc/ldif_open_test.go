package ipc

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRegularReadsRegularFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.ldif")
	if err := os.WriteFile(p, []byte("dn: cn=a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, err := openRegular(p)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if b, _ := io.ReadAll(rc); string(b) != "dn: cn=a\n" {
		t.Fatalf("读到 %q", b)
	}
}

func TestOpenRegularRejectsDirectoryAndMissing(t *testing.T) {
	if _, err := openRegular(t.TempDir()); err == nil {
		t.Fatal("目录应被拒绝")
	}
	if _, err := openRegular(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("不存在的文件应报错")
	}
}
