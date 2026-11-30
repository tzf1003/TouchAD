//go:build windows

package ipc

import "os"

func openNonblock(path string) (*os.File, error) { return os.Open(path) }
