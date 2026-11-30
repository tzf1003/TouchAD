//go:build !windows

package ipc

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// 选择之后路径被换成 FIFO：不能阻塞，且必须拒绝。
func TestOpenRegularRejectsFIFOWithoutBlocking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "swapped.ldif")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("无法创建 FIFO：%v", err)
	}
	done := make(chan error, 1)
	go func() {
		rc, err := openRegular(p)
		if rc != nil {
			_ = rc.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO 应被拒绝")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("打开 FIFO 阻塞了")
	}
}
