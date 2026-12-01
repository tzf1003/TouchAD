package ldif

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

type phys struct {
	text string
	line int
	long bool // 超过上限，文本已截断
}

type logical struct {
	text string
	line int
	err  *SyntaxError // 该行本身的错误（过长）
}

// Parser 逐条解析 LDIF。非 *SyntaxError 的错误（读取失败）是致命的；
// *SyntaxError 只影响出错的那一条记录，下一次 Next 从下一条记录继续，便于一次报告多处错误。
type Parser struct {
	r       *bufio.Reader
	lim     Limits
	pend    *phys
	line    int
	started bool // 已读到第一条记录（version 只能在这之前）
	eof     bool
	ctx     context.Context
	total   int64 // 已读取的原始字节数
}

// ErrTooLarge 表示输入超过 Limits.MaxTotalBytes。它不是 *SyntaxError：整个输入不可用，解析应终止。
var ErrTooLarge = errors.New("ldif: 输入超过大小上限")

// ctxCheckEvery 是每读多少个物理行检查一次 ctx。
const ctxCheckEvery = 256

// WithContext 让解析在读取过程中响应取消（每 256 个物理行检查一次，而不是只在记录之间）。
// 取消后 Next 返回 ctx.Err()（不是 *SyntaxError）。返回 p 以便链式调用。
func (p *Parser) WithContext(ctx context.Context) *Parser {
	p.ctx = ctx
	return p
}

// NewParser 创建解析器。lim 为零值时使用 DefaultLimits。
func NewParser(r io.Reader, lim Limits) *Parser {
	if lim.MaxLineBytes <= 0 || lim.MaxRecordLines <= 0 || lim.MaxRecordBytes <= 0 {
		lim = DefaultLimits()
	}
	return &Parser{r: bufio.NewReaderSize(r, 64<<10), lim: lim}
}

// readPhys 读一个物理行（去掉行尾 \n 与其前的 \r）。超过上限的行丢弃其余内容并标记。
func (p *Parser) readPhys() (*phys, error) {
	if p.pend != nil {
		x := p.pend
		p.pend = nil
		return x, nil
	}
	if p.eof {
		return nil, io.EOF
	}
	if p.ctx != nil && p.line%ctxCheckEvery == 0 {
		if err := p.ctx.Err(); err != nil {
			return nil, err
		}
	}
	var buf []byte
	long := false
	limit := p.lim.MaxLineBytes + 2
	for {
		chunk, err := p.r.ReadSlice('\n')
		p.total += int64(len(chunk))
		if p.lim.MaxTotalBytes > 0 && p.total > p.lim.MaxTotalBytes {
			return nil, ErrTooLarge
		}
		if !long {
			if len(buf)+len(chunk) > limit {
				long = true
				buf = buf[:0]
			} else {
				buf = append(buf, chunk...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if err == io.EOF {
				p.eof = true
				if len(chunk) == 0 && len(buf) == 0 && !long {
					return nil, io.EOF
				}
				break
			}
			return nil, err
		}
		break
	}
	p.line++
	s := string(buf)
	s = strings.TrimSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\r")
	return &phys{text: s, line: p.line, long: long}, nil
}

// nextLogical 读一个逻辑行：展开折行，跳过注释。空串表示记录分隔。
func (p *Parser) nextLogical() (logical, error) {
	for {
		ph, err := p.readPhys()
		if err != nil {
			return logical{}, err
		}
		out := logical{text: ph.text, line: ph.line}
		if ph.long {
			out.err = &SyntaxError{Line: ph.line, Msg: fmt.Sprintf("行过长（超过 %d 字节）", p.lim.MaxLineBytes)}
		}
		// 折行用 Builder 追加（线性）；逐次 string 拼接会让 N 个续行的展开变成 O(N²)。
		var sb strings.Builder
		folded := false
		for {
			nx, err := p.readPhys()
			if err != nil {
				if err == io.EOF {
					break
				}
				return logical{}, err
			}
			if strings.HasPrefix(nx.text, " ") && !nx.long {
				if out.err == nil {
					if !folded {
						sb.WriteString(out.text)
						folded = true
					}
					sb.WriteString(nx.text[1:])
					if sb.Len() > p.lim.MaxLineBytes {
						out.err = &SyntaxError{Line: out.line, Msg: fmt.Sprintf("展开折行后的行过长（超过 %d 字节）", p.lim.MaxLineBytes)}
						out.text = ""
						sb.Reset()
						folded = false
					}
				}
				continue
			}
			if nx.long && strings.HasPrefix(nx.text, " ") {
				if out.err == nil {
					out.err = &SyntaxError{Line: nx.line, Msg: fmt.Sprintf("行过长（超过 %d 字节）", p.lim.MaxLineBytes)}
				}
				continue
			}
			p.pend = nx
			break
		}
		if folded && out.err == nil {
			out.text = sb.String()
		}
		if out.err == nil && strings.HasPrefix(out.text, "#") {
			continue // 注释（含其折行续行）
		}
		return out, nil
	}
}

// Next 返回下一条记录；没有更多记录时返回 io.EOF。
func (p *Parser) Next() (*Record, error) {
	// 跳到下一条记录的第一行。
	var first logical
	for {
		l, err := p.nextLogical()
		if err != nil {
			return nil, err
		}
		if l.err == nil && l.text == "" {
			continue
		}
		first = l
		break
	}
	// 收集到空行或文件结尾。
	lines := []logical{first}
	bytesN := len(first.text)
	var bad *SyntaxError
	if first.err != nil {
		bad = first.err
	}
	for {
		l, err := p.nextLogical()
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		if l.err == nil && l.text == "" {
			break
		}
		if l.err != nil && bad == nil {
			bad = l.err
		}
		bytesN += len(l.text)
		if bad == nil && (len(lines) >= p.lim.MaxRecordLines || bytesN > p.lim.MaxRecordBytes) {
			bad = &SyntaxError{Line: l.line, Msg: fmt.Sprintf("记录过大（超过 %d 行或 %d 字节）", p.lim.MaxRecordLines, p.lim.MaxRecordBytes)}
		}
		if bad == nil {
			lines = append(lines, l)
		}
	}
	if bad != nil {
		return nil, bad
	}
	// 版本行：只允许出现在第一条记录之前。
	if name, rest, ok := strings.Cut(lines[0].text, ":"); ok && strings.EqualFold(name, "version") {
		if p.started {
			return nil, &SyntaxError{Line: lines[0].line, Msg: "version 只能出现在文件开头"}
		}
		if strings.TrimSpace(rest) != "1" {
			return nil, &SyntaxError{Line: lines[0].line, Msg: "不支持的 LDIF 版本（只支持 version: 1）"}
		}
		p.started = true
		if len(lines) == 1 {
			return p.Next()
		}
		lines = lines[1:] // version 行与第一条记录之间没有空行
	}
	p.started = true
	return parseRecord(lines)
}

type attrLine struct {
	name  string
	value string
	line  int
}

func splitAttrLine(l logical) (attrLine, error) {
	i := strings.IndexByte(l.text, ':')
	if i <= 0 {
		return attrLine{}, &SyntaxError{Line: l.line, Msg: "不是「属性: 值」格式（缺少冒号或属性名为空）"}
	}
	name := l.text[:i]
	if !validName(name) {
		return attrLine{}, &SyntaxError{Line: l.line, Msg: fmt.Sprintf("属性名 %q 含有非法字符", clip(name))}
	}
	rest := l.text[i+1:]
	switch {
	case strings.HasPrefix(rest, ":"):
		enc := strings.TrimLeft(rest[1:], " ")
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return attrLine{}, &SyntaxError{Line: l.line, Msg: "base64 值无法解码"}
		}
		return attrLine{name: name, value: string(raw), line: l.line}, nil
	}
	v := strings.TrimLeft(rest, " ")
	// 「x:< url」是 URL 取值；「x:  < url」（冒号后有空格）按 RFC 2849 的 SAFE-INIT-CHAR 也不允许以 < 开头，
	// 同样拒绝，免得使用者以为文件被引用了。
	if strings.HasPrefix(v, "<") {
		return attrLine{}, &SyntaxError{Line: l.line, Msg: "不支持 URL 取值（「<:」）；值不能以「<」开头，请把内容改为 base64（「::」）"}
	}
	if _, bad := unsafeText(v); bad {
		// 不回显具体字符：值可能是口令（#87），错误信息不能带出它的任何内容。
		return attrLine{}, &SyntaxError{Line: l.line, Msg: "值含有控制字符或不是合法 UTF-8，须改用 base64（「::」）"}
	}
	return attrLine{name: name, value: v, line: l.line}, nil
}

// unsafeText 报告普通（非 base64）值里不允许出现的内容：控制字符（含 NUL、CR、LF）与非法 UTF-8。
func unsafeText(s string) (string, bool) {
	if !utf8.ValidString(s) {
		return "非法 UTF-8", true
	}
	for _, r := range s {
		if r == '\t' {
			continue
		}
		if unicode.IsControl(r) {
			return fmt.Sprintf("U+%04X", r), true
		}
	}
	return "", false
}

func validName(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '.', c == ';', c == '=', c == '_':
		default:
			return false
		}
	}
	return true
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

func parseRecord(lines []logical) (*Record, error) {
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l.text))
		h.Write([]byte{'\n'})
	}
	rec := &Record{Line: lines[0].line}
	copy(rec.Hash[:], h.Sum(nil))

	dn, err := splitAttrLine(lines[0])
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(dn.name, "dn") {
		return nil, &SyntaxError{Line: lines[0].line, Msg: "记录必须以 dn: 行开头"}
	}
	if strings.TrimSpace(dn.value) == "" {
		return nil, &SyntaxError{Line: lines[0].line, Msg: "DN 为空"}
	}
	if !utf8.ValidString(dn.value) {
		return nil, &SyntaxError{Line: lines[0].line, Msg: "DN 不是合法 UTF-8"}
	}
	rec.DN = dn.value

	body := lines[1:]
	// control 一律拒绝：不支持用控制绕过上层的权限、审计与确认。
	for _, l := range body {
		if n, _, ok := strings.Cut(l.text, ":"); ok && strings.EqualFold(n, "control") {
			return nil, &SyntaxError{Line: l.line, Msg: "不支持 control（会绕过权限与审计），请移除该行"}
		}
	}
	rec.Type = Add
	if len(body) > 0 {
		if n, _, ok := strings.Cut(body[0].text, ":"); ok && strings.EqualFold(n, "changetype") {
			al, err := splitAttrLine(body[0])
			if err != nil {
				return nil, err
			}
			switch strings.ToLower(strings.TrimSpace(al.value)) {
			case "add":
				rec.Type = Add
			case "delete":
				rec.Type = Delete
			case "modify":
				rec.Type = Modify
			case "modrdn", "moddn":
				rec.Type = ModRDN
			default:
				return nil, &SyntaxError{Line: body[0].line, Msg: fmt.Sprintf("未知的 changetype %q", clip(al.value))}
			}
			body = body[1:]
		}
	}
	switch rec.Type {
	case Add:
		return rec, parseAttrs(rec, body)
	case Delete:
		if len(body) > 0 {
			return nil, &SyntaxError{Line: body[0].line, Msg: "delete 记录不应再有其他行"}
		}
		return rec, nil
	case Modify:
		return rec, parseMods(rec, body)
	default:
		return rec, parseModRDN(rec, body)
	}
}

func parseAttrs(rec *Record, body []logical) error {
	if len(body) == 0 {
		return &SyntaxError{Line: rec.Line, Msg: "add 记录没有任何属性"}
	}
	idx := map[string]int{}
	for _, l := range body {
		a, err := splitAttrLine(l)
		if err != nil {
			return err
		}
		k := strings.ToLower(a.name)
		if i, ok := idx[k]; ok {
			rec.Attrs[i].Values = append(rec.Attrs[i].Values, a.value)
			continue
		}
		idx[k] = len(rec.Attrs)
		rec.Attrs = append(rec.Attrs, Attr{Name: a.name, Values: []string{a.value}})
	}
	return nil
}

func parseMods(rec *Record, body []logical) error {
	if len(body) == 0 {
		return &SyntaxError{Line: rec.Line, Msg: "modify 记录没有任何修改段"}
	}
	i := 0
	for i < len(body) {
		head, err := splitAttrLine(body[i])
		if err != nil {
			return err
		}
		var op ModOp
		switch strings.ToLower(head.name) {
		case "add":
			op = OpAdd
		case "delete":
			op = OpDelete
		case "replace":
			op = OpReplace
		default:
			return &SyntaxError{Line: head.line, Msg: fmt.Sprintf("modify 记录里应为 add:/delete:/replace:，实际是 %q", clip(head.name))}
		}
		attr := strings.TrimSpace(head.value)
		if !validName(attr) {
			return &SyntaxError{Line: head.line, Msg: fmt.Sprintf("属性名 %q 含有非法字符", clip(attr))}
		}
		m := Mod{Op: op, Attr: attr}
		i++
		closed := false
		for i < len(body) {
			if body[i].text == "-" {
				closed = true
				i++
				break
			}
			a, err := splitAttrLine(body[i])
			if err != nil {
				return err
			}
			if !strings.EqualFold(a.name, attr) {
				return &SyntaxError{Line: a.line, Msg: fmt.Sprintf("修改段 %q 里出现了其他属性 %q（缺少「-」分隔行？）", clip(attr), clip(a.name))}
			}
			m.Values = append(m.Values, a.value)
			i++
		}
		if !closed {
			return &SyntaxError{Line: body[len(body)-1].line, Msg: fmt.Sprintf("修改段 %q 缺少结束的「-」行（文件可能被截断）", clip(attr))}
		}
		if op == OpAdd && len(m.Values) == 0 {
			return &SyntaxError{Line: head.line, Msg: fmt.Sprintf("add: %s 没有任何值", clip(attr))}
		}
		rec.Mods = append(rec.Mods, m)
	}
	return nil
}

func parseModRDN(rec *Record, body []logical) error {
	seenDel := false
	seenRDN := false
	for _, l := range body {
		a, err := splitAttrLine(l)
		if err != nil {
			return err
		}
		switch strings.ToLower(a.name) {
		case "newrdn":
			if seenRDN {
				return &SyntaxError{Line: a.line, Msg: "newrdn 重复"}
			}
			if strings.TrimSpace(a.value) == "" || !utf8.ValidString(a.value) {
				return &SyntaxError{Line: a.line, Msg: "newrdn 为空或不是合法 UTF-8"}
			}
			rec.NewRDN = a.value
			seenRDN = true
		case "deleteoldrdn":
			switch strings.TrimSpace(a.value) {
			case "0":
				rec.DeleteOldRDN = false
			case "1":
				rec.DeleteOldRDN = true
			default:
				return &SyntaxError{Line: a.line, Msg: "deleteoldrdn 只能是 0 或 1"}
			}
			seenDel = true
		case "newsuperior":
			if rec.HasNewSuperior {
				return &SyntaxError{Line: a.line, Msg: "newsuperior 重复"}
			}
			if !utf8.ValidString(a.value) {
				return &SyntaxError{Line: a.line, Msg: "newsuperior 不是合法 UTF-8"}
			}
			rec.NewSuperior = a.value
			rec.HasNewSuperior = true
		default:
			return &SyntaxError{Line: a.line, Msg: fmt.Sprintf("modrdn 记录里不应出现 %q", clip(a.name))}
		}
	}
	if !seenRDN {
		return &SyntaxError{Line: rec.Line, Msg: "modrdn 记录缺少 newrdn"}
	}
	if !seenDel {
		return &SyntaxError{Line: rec.Line, Msg: "modrdn 记录缺少 deleteoldrdn"}
	}
	return nil
}

// IsSyntax 判断是否为可继续解析的语法错误。
func IsSyntax(err error) (*SyntaxError, bool) {
	var se *SyntaxError
	if errors.As(err, &se) {
		return se, true
	}
	return nil, false
}
