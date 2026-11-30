package platform

import (
	"context"

	"github.com/egoist/mygo"
)

// FilePicker 用系统原生文件对话框选择 LDIF 文件（实现 ipc.FilePicker）。
// 路径只在 Go 进程里流转，页面拿不到也无法指定路径。
type FilePicker struct {
	Parent func() *mygo.Window
	Lang   func() string
}

func (p FilePicker) parent() *mygo.Window {
	if p.Parent == nil {
		return nil
	}
	return p.Parent()
}

func (p FilePicker) zh() bool { return p.Lang == nil || p.Lang() != LangEN }

var ldifFilters = []mygo.FileFilter{{Name: "LDIF", Extensions: []string{"ldif", "ldf"}}, {Name: "*", Extensions: []string{"*"}}}

// PickOpen 选择要导入的文件；取消返回 ok=false。
func (p FilePicker) PickOpen(ctx context.Context) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	title := "Choose an LDIF file to import"
	if p.zh() {
		title = "选择要导入的 LDIF 文件"
	}
	paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{Parent: p.parent(), Title: title, Filters: ldifFilters})
	if err != nil || len(paths) == 0 {
		return "", false, err
	}
	return paths[0], true, nil
}

// PickSave 选择导出文件的保存位置；取消返回 ok=false。
func (p FilePicker) PickSave(ctx context.Context, defaultName string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	title := "Save LDIF export"
	if p.zh() {
		title = "保存 LDIF 导出文件"
	}
	path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{Parent: p.parent(), Title: title, DefaultPath: defaultName, Filters: ldifFilters[:1], CreateDirectories: true})
	if err != nil || path == "" {
		return "", false, err
	}
	return path, true, nil
}
