// Package directory 是目录（LDAP）只读服务：连接复用、分页搜索、条目读取、AD 属性解码、架构读取与敏感属性屏蔽。
//
// 所有读取先过 access.Guard（动作 directory.*）；敏感属性值在离开本包之前一律替换为屏蔽标记，
// 只有 ReadSecret 经原生二次确认后才返回明文，且审计里只记 DN 与属性名。
package directory

import (
	"time"

	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/session"
)

// Scope 是搜索范围。
type Scope string

// 搜索范围。
const (
	ScopeBase Scope = "base"
	ScopeOne  Scope = "one"
	ScopeSub  Scope = "sub"
)

// 默认值与上限。
const (
	DefaultPageSize   = 500
	MaxPageSize       = 1000 // AD 的 MaxPageSize 默认值
	DefaultMaxResults = 10000
	HardMaxResults    = 100000
	MaxValuesPerAttr  = 5000 // 读单个条目时每个属性最多返回的值数（超出打截断标志）
	ListValuesPerAttr = 100  // 列表搜索每个属性最多返回的值数：整页条目都带大属性（member 等）会拖垮界面；看全量请打开条目
	maxCursorsPerConn = 8
	cursorIdle        = 5 * time.Minute
	searchTimeLimit   = 60 * time.Second // 发给服务器的单次搜索时限
)

// 错误码。
const (
	CodeInvalidFilter  = "directory.invalid_filter"
	CodeAccessDenied   = "directory.access_denied"
	CodeTimeLimit      = "directory.time_limit"
	CodeReadFailed     = "directory.read_failed"
	CodeCursorExpired  = "directory.cursor_expired"
	CodeTooManyCursors = "directory.too_many_cursors"
	CodeNotSensitive   = "directory.not_sensitive"
	CodeSensitiveQuery = "directory.sensitive_filter" // Guard 拒绝码：MCP 来源的过滤器引用了敏感属性
)

// Value 是解码后的属性值（ipc 经此别名引用，不直接依赖 protocol 层）。
type Value = adattr.Value

// TreeAttributes 是目录树节点需要的最小属性集（树里只显示名称与对象类型）。
var TreeAttributes = []string{"objectClass", "name", "description", "systemFlags"}

// SearchRequest 是一次分页搜索。Cursor 非空表示继续上一页（其余字段忽略，PageSize 可调）。
type SearchRequest struct {
	DomainID   string   `json:"domainId"`
	BaseDN     string   `json:"baseDn"` // 空 = 默认命名上下文
	Scope      Scope    `json:"scope"`  // 默认 sub
	Filter     string   `json:"filter"` // 默认 (objectClass=*)
	Attributes []string `json:"attributes"`
	PageSize   int      `json:"pageSize"`
	MaxResults int      `json:"maxResults"` // 总量上限；超过即截断并置 Truncated
	Cursor     string   `json:"cursor"`
}

// Attr 是条目的一个属性。被屏蔽的属性 Values 只有一个屏蔽标记，Count 仍给出真实值个数。
type Attr struct {
	Name      string         `json:"name"`
	Values    []adattr.Value `json:"values"`
	Masked    bool           `json:"masked,omitempty"`
	Count     int            `json:"count"`
	Truncated bool           `json:"truncated,omitempty"` // 值个数超过上限被截断
}

// Entry 是一个目录条目。Attributes 按名称排序。
type Entry struct {
	DN         string `json:"dn"`
	Attributes []Attr `json:"attributes"`
}

// Page 是一页结果。Returned 是游标建立以来累计返回的条数。
type Page struct {
	Entries   []Entry `json:"entries"`
	Cursor    string  `json:"cursor,omitempty"`
	Done      bool    `json:"done"`
	Truncated bool    `json:"truncated,omitempty"` // 结果被总量上限或服务器上限截断
	Reason    string  `json:"truncatedReason,omitempty"`
	Returned  int     `json:"returned"`
	ElapsedMs int64   `json:"elapsedMs"`
	BaseDN    string  `json:"baseDn"`
}

// EntryResult 是单个条目读取结果。
type EntryResult struct {
	Entry Entry `json:"entry"`
}

// AttrSchema 是一个架构属性的摘要。
type AttrSchema struct {
	Name         string `json:"name"`
	SyntaxOID    string `json:"syntaxOid"`
	Syntax       string `json:"syntax"`
	SingleValued bool   `json:"singleValued"`
	SystemOnly   bool   `json:"systemOnly"`
	Confidential bool   `json:"confidential"`
}

// ConnInfo 是目录连接的当前状态与服务器能力。
type ConnInfo struct {
	DomainID         string        `json:"domainId"`
	State            session.State `json:"state"`
	Server           string        `json:"server,omitempty"`
	Secure           bool          `json:"secure"`
	DefaultNC        string        `json:"defaultNamingContext,omitempty"`
	ConfigurationNC  string        `json:"configurationNamingContext,omitempty"`
	SchemaNC         string        `json:"schemaNamingContext,omitempty"`
	RootDomainNC     string        `json:"rootDomainNamingContext,omitempty"`
	NamingContexts   []string      `json:"namingContexts,omitempty"`
	SupportsPaging   bool          `json:"supportsPaging"`
	SupportsSort     bool          `json:"supportsSort"`
	ConnectionNumber uint64        `json:"generation"`
}

// Status 是目录连接状态变化事件。
type Status struct {
	DomainID   string        `json:"domainId"`
	State      session.State `json:"state"`
	Reason     string        `json:"reason,omitempty"`
	Code       string        `json:"code,omitempty"`
	Generation uint64        `json:"generation"`
	At         time.Time     `json:"at"`
}

// FilterIssue 是过滤器语法问题。
type FilterIssue struct {
	Pos     int    `json:"pos"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// FilterCheck 是 ValidateFilter 的结果（纯本地解析，不发请求）。
type FilterCheck struct {
	OK         bool         `json:"ok"`
	Issue      *FilterIssue `json:"issue,omitempty"`
	Reads      string       `json:"reads,omitempty"` // 白话描述
	Attributes []string     `json:"attributes,omitempty"`
	Sensitive  []string     `json:"sensitive,omitempty"`
}

// SecretValue 是 ReadSecret 的结果：明文只在这一次调用里返回，调用方不得缓存。
type SecretValue struct {
	DN     string         `json:"dn"`
	Attr   string         `json:"attr"`
	Values []adattr.Value `json:"values"`
}
