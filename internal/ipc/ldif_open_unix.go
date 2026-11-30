//go:build !windows

package ipc

import (
	"os"
	"syscall"
)

// openNonblock 以 O_NONBLOCK 打开：路径若已被换成 FIFO，不会阻塞在 open 上（随后由 fstat 拒绝）。
func openNonblock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
