package winrm

import (
	"bytes"
	"io"
)

// clixmlMarker 是 PowerShell 把错误记录写进 stderr 时的开头行；之后是 CLIXML 文档。
const clixmlMarker = "#< CLIXML"

// StderrFilter 处理 WinRM 命令的 stderr（仅 stderr；stdout 是命令的正常输出，不做这种解析）。
// 普通输出（包括不带换行的进度文本）按行及时透传；从 `#< CLIXML` 行开始的部分是 PowerShell 的序列化记录，
// 不把原始 XML 透传给用户，而在 Flush 时还原成错误文本（只有错误记录；没有错误记录时什么都不写）。
type StderrFilter struct {
	w       io.Writer
	pending []byte // 尚未决定去向的尾部：不完整的行，且仍可能是标记的开头
	xml     []byte // 标记之后的 CLIXML 文档
	clixml  bool
}

// NewStderrFilter 返回写入 w 的过滤器。
func NewStderrFilter(w io.Writer) *StderrFilter { return &StderrFilter{w: w} }

// Write 实现 io.Writer。下游写入失败时原样返回该错误。
func (f *StderrFilter) Write(p []byte) (int, error) {
	if f.clixml {
		f.xml = append(f.xml, p...)
		return len(p), nil
	}
	f.pending = append(f.pending, p...)
	for !f.clixml {
		i := bytes.IndexByte(f.pending, '\n')
		if i < 0 {
			break
		}
		line := f.pending[:i+1]
		if bytes.Equal(bytes.TrimRight(line, "\r\n"), []byte(clixmlMarker)) {
			f.clixml = true
			f.xml = append(f.xml, f.pending[i+1:]...)
			f.pending = nil
			break
		}
		if _, err := f.w.Write(line); err != nil {
			return 0, err
		}
		f.pending = f.pending[i+1:]
	}
	if f.clixml || len(f.pending) == 0 || couldBeMarker(f.pending) {
		return len(p), nil
	}
	if _, err := f.w.Write(f.pending); err != nil {
		return 0, err
	}
	f.pending = nil
	return len(p), nil
}

// Flush 写出仍被留存的内容：未完成的普通输出原样写出；CLIXML 还原成纯文本错误，每次 Flush 只写一次。
func (f *StderrFilter) Flush() error {
	if !f.clixml {
		if len(f.pending) == 0 {
			return nil
		}
		_, err := f.w.Write(f.pending)
		f.pending = nil
		return err
	}
	doc := clixmlMarker + "\n" + string(f.xml)
	f.xml = nil
	text := stripCLIXML(doc)
	if text == doc || text == "" {
		return nil
	}
	if text[len(text)-1] != '\n' {
		text += "\n"
	}
	_, err := io.WriteString(f.w, text)
	return err
}

// couldBeMarker 报告尾部是否可能是标记行的前缀（或已经以标记开头但还没有换行）：此时先留着，等后续数据再决定。
func couldBeMarker(b []byte) bool {
	m := []byte(clixmlMarker)
	return bytes.HasPrefix(m, b) || bytes.HasPrefix(b, m)
}
