package ldapx

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// FilterError 是 Filter 语法错误：Pos 是出错位置（按字符计，从 0 开始），页面据此高亮；不发送任何网络请求。
type FilterError struct {
	Pos     int    `json:"pos"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *FilterError) Error() string {
	return fmt.Sprintf("filter 第 %d 个字符：%s", e.Pos+1, e.Message)
}

// ErrorCode 供 ipc 层编码。
func (e *FilterError) ErrorCode() string { return e.Code }

// FilterOp 是过滤器节点类型。
type FilterOp string

// 过滤器节点类型（RFC 4515）。
const (
	FilterAnd        FilterOp = "and"
	FilterOr         FilterOp = "or"
	FilterNot        FilterOp = "not"
	FilterEqual      FilterOp = "equal"
	FilterPresent    FilterOp = "present"
	FilterSubstring  FilterOp = "substring"
	FilterGE         FilterOp = "ge"
	FilterLE         FilterOp = "le"
	FilterApprox     FilterOp = "approx"
	FilterExtensible FilterOp = "extensible"
)

// FilterNode 是解析后的过滤器。Attr 为属性名（扩展匹配可为空）；Rule 是匹配规则 OID/名称；DN 表示 ":dn:"。
type FilterNode struct {
	Op       FilterOp
	Attr     string
	Value    string // 已反转义的断言值（substring/present 不用）
	Rule     string
	DN       bool
	Children []*FilterNode
}

const (
	filterMaxDepth = 32
	filterMaxLen   = 8192
)

// ParseFilter 解析 RFC 4515 过滤器（含 AD 常用的扩展匹配如 `userAccountControl:1.2.840.113556.1.4.803:=2`）。
// 失败返回 *FilterError。解析只做语法校验，不检查属性是否存在于架构。
func ParseFilter(s string) (*FilterNode, error) {
	if strings.TrimSpace(s) == "" {
		return nil, &FilterError{Pos: 0, Code: "ldap.filter.empty", Message: "过滤器不能为空，例如 (objectClass=*)"}
	}
	if len(s) > filterMaxLen {
		return nil, &FilterError{Pos: 0, Code: "ldap.filter.too_long", Message: fmt.Sprintf("过滤器过长（上限 %d 字节）", filterMaxLen)}
	}
	p := &filterParser{rs: []rune(s)}
	n, err := p.parse(0)
	if err != nil {
		return nil, err
	}
	if p.i < len(p.rs) {
		return nil, p.fail("ldap.filter.trailing", "过滤器在此处之后还有多余内容")
	}
	return n, nil
}

// Attributes 返回过滤器里引用的全部属性名（去重，保持出现顺序）。
func (n *FilterNode) Attributes() []string {
	var out []string
	seen := map[string]bool{}
	var walk func(*FilterNode)
	walk = func(x *FilterNode) {
		if x == nil {
			return
		}
		if x.Attr != "" {
			k := strings.ToLower(x.Attr)
			if !seen[k] {
				seen[k] = true
				out = append(out, x.Attr)
			}
		}
		for _, c := range x.Children {
			walk(c)
		}
	}
	walk(n)
	return out
}

// UntypedExtensible 报告过滤器里是否有不指定属性的扩展匹配（如 `(:dn:=x)`、`(:1.2.840.113556.1.4.803:=2)`）：
// 服务器会把规则应用到条目的所有属性上，等于隐式引用了每一个属性（包括敏感属性）。
func (n *FilterNode) UntypedExtensible() bool {
	if n == nil {
		return false
	}
	if n.Op == FilterExtensible && n.Attr == "" {
		return true
	}
	for _, c := range n.Children {
		if c.UntypedExtensible() {
			return true
		}
	}
	return false
}

// Describe 返回过滤器的白话描述（界面「读作：…」）。
func (n *FilterNode) Describe() string {
	switch n.Op {
	case FilterAnd, FilterOr:
		word := map[FilterOp]string{FilterAnd: " 且 ", FilterOr: " 或 "}[n.Op]
		parts := make([]string, len(n.Children))
		for i, c := range n.Children {
			parts[i] = c.Describe()
		}
		return "(" + strings.Join(parts, word) + ")"
	case FilterNot:
		return "非 " + n.Children[0].Describe()
	case FilterPresent:
		return n.Attr + " 有值"
	case FilterEqual:
		return n.Attr + " = " + n.Value
	case FilterGE:
		return n.Attr + " ≥ " + n.Value
	case FilterLE:
		return n.Attr + " ≤ " + n.Value
	case FilterApprox:
		return n.Attr + " ≈ " + n.Value
	case FilterSubstring:
		return n.Attr + " 匹配 " + n.Value
	case FilterExtensible:
		s := n.Attr
		if n.Rule != "" {
			s += "（规则 " + n.Rule + "）"
		}
		return s + " 匹配 " + n.Value
	}
	return ""
}

type filterParser struct {
	rs []rune
	i  int
}

func (p *filterParser) fail(code, msg string) *FilterError {
	return &FilterError{Pos: min(p.i, len(p.rs)), Code: code, Message: msg}
}

func (p *filterParser) peek() (rune, bool) {
	if p.i >= len(p.rs) {
		return 0, false
	}
	return p.rs[p.i], true
}

func (p *filterParser) parse(depth int) (*FilterNode, error) {
	if depth > filterMaxDepth {
		return nil, p.fail("ldap.filter.too_deep", "过滤器嵌套过深")
	}
	c, ok := p.peek()
	if !ok {
		return nil, p.fail("ldap.filter.unexpected_end", "过滤器意外结束，缺少 ( 或 )")
	}
	if c != '(' {
		return nil, p.fail("ldap.filter.missing_open", "过滤器必须以 ( 开头，例如 (cn=alice)")
	}
	p.i++
	c, ok = p.peek()
	if !ok {
		return nil, p.fail("ldap.filter.unexpected_end", "过滤器意外结束，缺少 )")
	}
	var n *FilterNode
	switch c {
	case '&', '|':
		p.i++
		n = &FilterNode{Op: map[rune]FilterOp{'&': FilterAnd, '|': FilterOr}[c]}
		for {
			c, ok := p.peek()
			if !ok {
				return nil, p.fail("ldap.filter.unexpected_end", "过滤器意外结束，缺少 )")
			}
			if c == ')' {
				break
			}
			child, err := p.parse(depth + 1)
			if err != nil {
				return nil, err
			}
			n.Children = append(n.Children, child)
		}
		if len(n.Children) == 0 {
			return nil, p.fail("ldap.filter.empty_set", "& 或 | 后面至少要有一个条件")
		}
	case '!':
		p.i++
		child, err := p.parse(depth + 1)
		if err != nil {
			return nil, err
		}
		n = &FilterNode{Op: FilterNot, Children: []*FilterNode{child}}
		if c, ok := p.peek(); !ok || c != ')' {
			return nil, p.fail("ldap.filter.not_single", "! 后面只能跟一个条件")
		}
	default:
		var err error
		if n, err = p.item(); err != nil {
			return nil, err
		}
	}
	if c, ok := p.peek(); !ok || c != ')' {
		return nil, p.fail("ldap.filter.missing_close", "缺少 )")
	}
	p.i++
	return n, nil
}

// item 解析 attr op value 或扩展匹配。
func (p *filterParser) item() (*FilterNode, error) {
	start := p.i
	// 属性描述（含 ;options 与 OID）
	for {
		c, ok := p.peek()
		if !ok || c == '=' || c == '<' || c == '>' || c == '~' || c == ':' || c == '(' || c == ')' {
			break
		}
		if !(isAttrRune(c)) {
			return nil, p.fail("ldap.filter.bad_attr", fmt.Sprintf("属性名里有不允许的字符 %q", c))
		}
		p.i++
	}
	attr := string(p.rs[start:p.i])
	c, ok := p.peek()
	if !ok {
		return nil, p.fail("ldap.filter.unexpected_end", "过滤器意外结束，缺少 = 与值")
	}
	if c == ':' {
		return p.extensible(attr)
	}
	if attr == "" {
		return nil, p.fail("ldap.filter.no_attr", "缺少属性名，例如 (cn=alice)")
	}
	var op FilterOp
	switch c {
	case '=':
		op = FilterEqual
		p.i++
	case '<', '>', '~':
		p.i++
		if nc, ok := p.peek(); !ok || nc != '=' {
			return nil, p.fail("ldap.filter.bad_op", fmt.Sprintf("%c 后面必须是 =（即 %c=）", c, c))
		}
		p.i++
		op = map[rune]FilterOp{'<': FilterLE, '>': FilterGE, '~': FilterApprox}[c]
	default:
		return nil, p.fail("ldap.filter.bad_op", fmt.Sprintf("属性名之后应是 = 、>=、<= 或 ~=，而不是 %q", c))
	}
	raw, pos := p.rawValue()
	if op == FilterEqual {
		if raw == "*" {
			return &FilterNode{Op: FilterPresent, Attr: attr}, nil
		}
		if strings.Contains(raw, "*") {
			if err := checkEscapes(raw, pos); err != nil {
				return nil, err
			}
			return &FilterNode{Op: FilterSubstring, Attr: attr, Value: raw}, nil
		}
	} else if strings.Contains(raw, "*") {
		return nil, &FilterError{Pos: pos + strings.Index(raw, "*"), Code: "ldap.filter.bad_wildcard", Message: "只有 = 可以使用 * 通配符"}
	}
	v, err := unescapeValue(raw, pos)
	if err != nil {
		return nil, err
	}
	return &FilterNode{Op: op, Attr: attr, Value: v}, nil
}

// rawValue 读取到未转义的 ')' 为止；返回原文与起始字符位置。
func (p *filterParser) rawValue() (string, int) {
	start := p.i
	for p.i < len(p.rs) && p.rs[p.i] != ')' {
		p.i++
	}
	return string(p.rs[start:p.i]), start
}

func (p *filterParser) extensible(attr string) (*FilterNode, error) {
	n := &FilterNode{Op: FilterExtensible, Attr: attr}
	for {
		c, ok := p.peek()
		if !ok || c != ':' {
			break
		}
		p.i++
		if c, ok := p.peek(); ok && c == '=' {
			p.i++
			raw, pos := p.rawValue()
			v, err := unescapeValue(raw, pos)
			if err != nil {
				return nil, err
			}
			n.Value = v
			if n.Attr == "" && n.Rule == "" {
				return nil, p.fail("ldap.filter.no_attr", "扩展匹配至少要有属性名或匹配规则")
			}
			return n, nil
		}
		start := p.i
		for {
			c, ok := p.peek()
			if !ok || c == ':' || c == ')' || c == '=' {
				break
			}
			p.i++
		}
		word := string(p.rs[start:p.i])
		switch {
		case strings.EqualFold(word, "dn"):
			n.DN = true
		case word == "":
			return nil, p.fail("ldap.filter.bad_extensible", "扩展匹配规则为空")
		default:
			if n.Rule != "" {
				return nil, p.fail("ldap.filter.bad_extensible", "扩展匹配只能指定一个匹配规则")
			}
			n.Rule = word
		}
	}
	return nil, p.fail("ldap.filter.bad_extensible", "扩展匹配缺少 :=")
}

func isAttrRune(c rune) bool {
	return c == '-' || c == '.' || c == ';' || c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func checkEscapes(raw string, pos int) *FilterError {
	_, err := unescapeValue(strings.ReplaceAll(raw, "*", ""), pos)
	if err != nil {
		return err
	}
	return nil
}

// unescapeValue 把 \xx 十六进制转义还原；遇到裸的 ( 或 \ 之后非十六进制则报错。
func unescapeValue(raw string, pos int) (string, *FilterError) {
	if !strings.ContainsAny(raw, `\()`) {
		return raw, nil
	}
	var b strings.Builder
	rs := []rune(raw)
	for i := 0; i < len(rs); i++ {
		switch rs[i] {
		case '(':
			return "", &FilterError{Pos: pos + i, Code: "ldap.filter.unescaped", Message: "值里的 ( 需要写成 \\28"}
		case '\\':
			if i+2 >= len(rs) {
				return "", &FilterError{Pos: pos + i, Code: "ldap.filter.bad_escape", Message: "\\ 后面需要两位十六进制，例如 \\2a"}
			}
			h1, ok1 := hexVal(rs[i+1])
			h2, ok2 := hexVal(rs[i+2])
			if !ok1 || !ok2 {
				return "", &FilterError{Pos: pos + i, Code: "ldap.filter.bad_escape", Message: "\\ 后面需要两位十六进制，例如 \\2a"}
			}
			b.WriteByte(byte(h1<<4 | h2))
			i += 2
		default:
			var buf [4]byte
			n := utf8.EncodeRune(buf[:], rs[i])
			b.Write(buf[:n])
		}
	}
	return b.String(), nil
}

func hexVal(r rune) (int, bool) {
	switch {
	case r >= '0' && r <= '9':
		return int(r - '0'), true
	case r >= 'a' && r <= 'f':
		return int(r-'a') + 10, true
	case r >= 'A' && r <= 'F':
		return int(r-'A') + 10, true
	}
	return 0, false
}
