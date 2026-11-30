// Package ldif 实现 RFC 2849 的 LDIF 解析与写出。
//
// 只做语法层：不依赖业务、权限与存储，也不连接目录（ARCHITECTURE.md §3）。
// 解析器是流式的（逐条记录），错误带行号与原因；不支持 control（避免绕过上层的权限与审计）
// 和 `<:` URL 取值（不读取本地文件或远端资源）。
package ldif

import "fmt"

// ChangeType 是记录的变更类型。没有 changetype 的内容记录按 add 处理。
type ChangeType string

// 变更类型。
const (
	Add    ChangeType = "add"
	Delete ChangeType = "delete"
	Modify ChangeType = "modify"
	ModRDN ChangeType = "modrdn"
)

// ModOp 是 modify 记录中的单个操作。
type ModOp string

// 修改操作。
const (
	OpAdd     ModOp = "add"
	OpDelete  ModOp = "delete"
	OpReplace ModOp = "replace"
)

// Attr 是一个属性及其值。Values 保留原始字节（可含二进制），顺序同文件。
type Attr struct {
	Name   string
	Values []string
}

// Mod 是 modify 记录里的一个修改段。
type Mod struct {
	Op     ModOp
	Attr   string
	Values []string
}

// Record 是一条 LDIF 记录。
type Record struct {
	Line int // DN 行所在的行号（1 起）
	DN   string
	Type ChangeType

	Attrs []Attr // Add
	Mods  []Mod  // Modify

	// ModRDN
	NewRDN         string
	DeleteOldRDN   bool
	NewSuperior    string
	HasNewSuperior bool

	// Hash 是本记录去掉注释后的逻辑行（已展开折行）的 SHA-256，供两遍处理时核对文件在预览与执行之间没有变化。
	Hash [32]byte
}

// SyntaxError 是带行号的语法错误。
type SyntaxError struct {
	Line int
	Msg  string
}

func (e *SyntaxError) Error() string { return fmt.Sprintf("第 %d 行：%s", e.Line, e.Msg) }

// Limits 是解析上限；超过即报错（防止畸形输入耗尽内存）。
type Limits struct {
	MaxLineBytes   int // 展开折行后的单行上限
	MaxRecordLines int // 单条记录的逻辑行数上限
	MaxRecordBytes int // 单条记录的字节上限
	// MaxTotalBytes 是整个输入的字节上限（含注释与被丢弃的超长行）；超过时 Next 返回 ErrTooLarge。0 表示不限。
	MaxTotalBytes int64
}

// DefaultLimits 返回默认上限：单行 256 KiB（容纳 64 KiB 二进制值的 base64）、单记录 20000 行 / 8 MiB，整个输入 64 MiB。
func DefaultLimits() Limits {
	return Limits{MaxLineBytes: 256 << 10, MaxRecordLines: 20000, MaxRecordBytes: 8 << 20, MaxTotalBytes: 64 << 20}
}
