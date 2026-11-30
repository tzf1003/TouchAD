package ipc

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type fakePicker struct {
	open, save string
	ok         bool
}

func (f fakePicker) PickOpen(context.Context) (string, bool, error) { return f.open, f.ok, nil }
func (f fakePicker) PickSave(context.Context, string) (string, bool, error) {
	return f.save, f.ok, nil
}

func newLdifForTest(p FilePicker) *LdifService {
	s := NewLdifService(NewMapper(nil, nil))
	s.picker.Store(&p)
	return s
}

func TestPickFileReturnsHandleNotPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.ldif")
	if err := os.WriteFile(path, []byte("dn: CN=a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newLdifForTest(fakePicker{open: path, ok: true})
	got, err := s.PickFile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Handle == "" || got.Name != "a.ldif" || got.Size != 9 {
		t.Fatalf("文件信息: %+v", got)
	}
	if p, err := s.pathOf(got.Handle); err != nil || p != path {
		t.Fatalf("句柄应解析回路径: %q %v", p, err)
	}
	if none, err := newLdifForTest(fakePicker{}).PickFile(context.Background()); err != nil || none.Handle != "" {
		t.Fatalf("取消应返回空句柄: %+v %v", none, err)
	}
	s.ReleaseFile(got.Handle)
	if _, err := s.pathOf(got.Handle); err == nil {
		t.Fatal("释放后句柄应失效")
	}
	if _, err := s.pathOf("../../etc/passwd"); err == nil {
		t.Fatal("页面不能用路径当句柄")
	}
}

func TestHandleTableIsBounded(t *testing.T) {
	s := newLdifForTest(fakePicker{})
	var first string
	for i := 0; i < maxLdifHandles+3; i++ {
		h := s.newHandle("/x")
		if i == 0 {
			first = h
		}
	}
	if len(s.files) != maxLdifHandles {
		t.Fatalf("句柄表应有上限: %d", len(s.files))
	}
	if _, err := s.pathOf(first); err == nil {
		t.Fatal("最旧的句柄应被淘汰")
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.ldif")
	if err := writeFileAtomic(dst, func(w io.Writer) error { _, err := io.WriteString(w, "ok"); return err }); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "ok" {
		t.Fatalf("内容: %q", b)
	}
	if fi, _ := os.Stat(dst); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows 没有 POSIX 权限位
		t.Errorf("导出文件权限应为 0600: %v", fi.Mode())
	}
	// 失败不覆盖旧文件，也不留临时文件。
	boom := errors.New("boom")
	if err := writeFileAtomic(dst, func(w io.Writer) error { _, _ = io.WriteString(w, "half"); return boom }); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "ok" {
		t.Fatalf("失败不应改动已有文件: %q", b)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("不应留下临时文件: %v", ents)
	}
}
