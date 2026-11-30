package ldif

import (
	"encoding/base64"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// foldWidth 是折行宽度：RFC 2849 建议每行不超过 76 个字符，续行以一个空格开头。
const foldWidth = 76

// Writer 写出 LDIF。属性值若含不安全内容（控制字符、非法 UTF-8、方向控制等格式字符、
// 以空格/冒号/小于号开头或以空格结尾）一律用 base64（「::」）；这也保证预览与文件里的内容是纯文本、不会欺骗显示。
type Writer struct {
	w   io.Writer
	err error
	n   int64
}

// NewWriter 创建写出器；err 在第一次写失败后保持。
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Err 返回第一次写失败的错误。
func (w *Writer) Err() error { return w.err }

// N 返回已写出的字节数。
func (w *Writer) N() int64 { return w.n }

func (w *Writer) raw(s string) {
	if w.err != nil {
		return
	}
	n, err := io.WriteString(w.w, s)
	w.n += int64(n)
	w.err = err
}

// Comment 写一行注释（多行会拆成多条注释）。
func (w *Writer) Comment(s string) {
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, ln)
		w.raw("# " + ln + "\n")
	}
}

// Version 写 `version: 1` 与其后的空行。
func (w *Writer) Version() { w.raw("version: 1\n\n") }

// Line 写一行「name: value」，必要时 base64 并折行。
func (w *Writer) Line(name, value string) {
	if needsBase64(value) {
		w.fold(name + ":: " + base64.StdEncoding.EncodeToString([]byte(value)))
		return
	}
	w.fold(name + ": " + value)
}

// Entry 写一条内容记录（add）并以空行结束。
func (w *Writer) Entry(dn string, attrs []Attr) {
	w.Line("dn", dn)
	for _, a := range attrs {
		for _, v := range a.Values {
			w.Line(a.Name, v)
		}
	}
	w.raw("\n")
}

func (w *Writer) fold(line string) {
	first := true
	for len(line) > 0 {
		width := foldWidth
		if !first {
			w.raw(" ")
			width--
		}
		first = false
		if len(line) <= width {
			w.raw(line)
			w.raw("\n")
			return
		}
		cut := width
		// 不在多字节字符中间折行（base64 与 ASCII 不受影响）。
		for cut > 0 && !utf8.RuneStart(line[cut]) {
			cut--
		}
		if cut == 0 {
			cut = width
		}
		w.raw(line[:cut])
		w.raw("\n")
		line = line[cut:]
	}
}

func needsBase64(v string) bool {
	if v == "" {
		return false
	}
	switch v[0] {
	case ' ', ':', '<':
		return true
	}
	if v[len(v)-1] == ' ' {
		return true
	}
	if !utf8.ValidString(v) {
		return true
	}
	for _, r := range v {
		if r == '\t' {
			return true // 保守处理，避免折行/编辑器改写制表符
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 {
			return true
		}
	}
	return false
}

// Blank 写一个空行。
func (w *Writer) Blank() { w.raw("\n") }
