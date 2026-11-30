// Package migrations 嵌入按方言存放的 SQL 迁移。
package migrations

import (
	"embed"
	"io/fs"
)

//go:embed sqlite/*.sql
var files embed.FS

// SQLite 返回 SQLite 方言的迁移文件系统（根目录下为 NNNN_name.sql）。
func SQLite() fs.FS {
	sub, err := fs.Sub(files, "sqlite")
	if err != nil {
		panic(err)
	}
	return sub
}
