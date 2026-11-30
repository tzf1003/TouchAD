package directory

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/protocol/ldif"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// ExportRequest 是 LDIF 导出请求：按 DN / 过滤器 / 范围。敏感属性一律排除（没有「包含」选项）。
type ExportRequest struct {
	DomainID string `json:"domainId"`
	BaseDN   string `json:"baseDn"`
	Scope    Scope  `json:"scope"`
	Filter   string `json:"filter"`
	// Attributes 为空导出全部（非操作性）属性；指定时只导出这些属性（敏感的仍被排除）。
	Attributes []string `json:"attributes"`
	MaxResults int      `json:"maxResults"`
}

// ExportResult 是导出结果。
type ExportResult struct {
	Entries int   `json:"entries"`
	Bytes   int64 `json:"bytes"`
	// ExcludedAttributes 是被排除的敏感属性名（去重、排序），文件头注释与界面都会说明。
	ExcludedAttributes []string `json:"excludedAttributes"`
	Truncated          bool     `json:"truncated"`
	Reason             string   `json:"reason,omitempty"`
}

// ExportLDIF 把搜索结果写成 LDIF（内容记录，可直接用于导入）。
// 整个导出经一次 Guard（directory.export，读取类，写审计：范围、条数、被排除的属性名）；
// 敏感属性（#15 的清单，含架构里的 CONFIDENTIAL 属性）与口令类属性不写入文件；AD 范围检索的属性（member;range=…）合并后以基础属性名写出。
// 写入失败（磁盘满等）立即中止并返回错误；已写出的部分由调用方丢弃。
func (s *Service) ExportLDIF(ctx context.Context, actor access.Actor, in ExportRequest, w io.Writer) (ExportResult, error) {
	if in.DomainID == "" || w == nil {
		return ExportResult{}, errs.New(errs.CodeInvalidArgument, "缺少域")
	}
	if actor.Kind() == "mcp" {
		return ExportResult{}, errs.New(CodeWriteDenied, "MCP 调用方不能把目录内容导出到文件")
	}
	filter := strings.TrimSpace(in.Filter)
	if filter == "" {
		filter = "(objectClass=*)"
	}
	if _, err := ldapx.ParseFilter(filter); err != nil {
		return ExportResult{}, filterError(err)
	}
	scope, err := ldapScope(in.Scope)
	if err != nil {
		return ExportResult{}, err
	}
	max := in.MaxResults
	if max <= 0 {
		max = DefaultMaxResults
	}
	if max > HardMaxResults {
		max = HardMaxResults
	}
	for _, a := range in.Attributes {
		if validateName(a) != nil {
			return ExportResult{}, errs.New(errs.CodeInvalidArgument, "属性名格式不正确："+a)
		}
	}
	attrs := in.Attributes
	if len(attrs) == 0 {
		attrs = []string{"*"}
	}
	s.ensureConfidential(ctx, actor, in.DomainID)
	s.ensureOIDs(ctx, actor, in.DomainID, in.Attributes)
	base := strings.TrimSpace(in.BaseDN)
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActDirectoryExport, in.DomainID, "导出 LDIF 文件", "Export an LDIF file", base,
		map[string]any{"scope": string(in.Scope), "filter": clipRunes(filter, 200), "max_results": max}))
	if err != nil {
		return ExportResult{}, err
	}
	var res ExportResult
	err = s.do(ctx, actor, in.DomainID, 0, func(c ldapx.Conn, _ uint64) error {
		if res.Entries > 0 || res.Bytes > 0 {
			// 连接中断后不能重放：已经有内容写进了文件。
			return errs.New(CodeReadFailed, "连接中断，导出不完整").WithHint("请重新导出")
		}
		b := base
		if b == "" {
			b = s.rootOf(in.DomainID).DefaultNamingContext
		}
		excluded := map[string]string{}
		lw := ldif.NewWriter(w)
		started := false
		var cookie []byte
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			left := max - res.Entries
			size := clampPage(0)
			probe := left <= size
			if probe {
				size = left + 1
			}
			page, err := c.SearchPage(ctx, ldapx.PageRequest{
				SearchRequest: ldapx.SearchRequest{BaseDN: b, Scope: scope, Filter: filter, Attributes: attrs, TimeLimit: searchTimeLimit},
				PageSize:      size, Cookie: cookie})
			if err != nil {
				return err
			}
			ents, more := page.Entries, false
			if probe && len(ents) > left {
				ents, more = ents[:left], true
			}
			for _, e := range ents {
				if !started {
					started = true
					lw.Version()
					lw.Comment(fmt.Sprintf("TouchAD LDIF 导出 / export · %s", s.now().UTC().Format(time.RFC3339)))
					lw.Comment("base: " + cleanText(b) + " · scope: " + string(scopeName(in.Scope)) + " · filter: " + cleanText(clipRunes(filter, 300)))
					lw.Comment("敏感属性已按 TouchAD 的屏蔽规则排除，不在本文件中 / Sensitive attributes are excluded by TouchAD's redaction rules.")
					lw.Blank()
				}
				ent, err := s.exportable(ctx, c, in.DomainID, e, attrs)
				if err != nil {
					return err
				}
				names := make([]string, 0, len(ent.Attributes))
				for n := range ent.Attributes {
					names = append(names, n)
				}
				sens := map[string]bool{}
				for _, n := range s.sensitiveNames(in.DomainID, names) {
					sens[n] = true
				}
				sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
				var out []ldif.Attr
				for _, n := range names {
					if sens[n] || IsPasswordAttribute(n) {
						excluded[strings.ToLower(n)] = n
						continue
					}
					if len(ent.Attributes[n]) == 0 {
						continue
					}
					out = append(out, ldif.Attr{Name: n, Values: ent.Attributes[n]})
				}
				lw.Entry(ent.DN, out)
				if err := lw.Err(); err != nil {
					return errs.Wrap(CodeWriteFailed, "写出文件失败", err)
				}
				res.Entries++
			}
			res.Bytes = lw.N()
			cookie = page.Cookie
			if page.SizeLimited {
				res.Truncated, res.Reason = true, "服务器限制了结果集大小（MaxResultSetSize），结果不完整"
			}
			if res.Entries >= max && (more || !page.Done) {
				_, _ = c.SearchPage(ctx, ldapx.PageRequest{SearchRequest: ldapx.SearchRequest{BaseDN: b, Scope: scope, Filter: filter, Attributes: attrs}, PageSize: 0, Cookie: page.Cookie})
				res.Truncated, res.Reason = true, fmt.Sprintf("结果超过上限 %d 条，已截断", max)
				break
			}
			if page.Done {
				break
			}
		}
		if !started {
			lw.Version()
			lw.Comment("没有匹配的条目 / no matching entries")
		}
		if err := lw.Err(); err != nil {
			return errs.Wrap(CodeWriteFailed, "写出文件失败", err)
		}
		res.Bytes = lw.N()
		res.ExcludedAttributes = make([]string, 0, len(excluded))
		for _, n := range excluded {
			res.ExcludedAttributes = append(res.ExcludedAttributes, n)
		}
		sort.Slice(res.ExcludedAttributes, func(i, j int) bool {
			return strings.ToLower(res.ExcludedAttributes[i]) < strings.ToLower(res.ExcludedAttributes[j])
		})
		return nil
	})
	return res, gr.Finish(ctx, err, map[string]any{"entries": res.Entries, "bytes": res.Bytes, "truncated": res.Truncated,
		"excluded_attributes": res.ExcludedAttributes})
}

func scopeName(sc Scope) Scope {
	if sc == "" {
		return "sub"
	}
	return sc
}

// exportable 整理一条要导出的记录：属性名带 `;range=` 的（AD 范围检索，值被分段）用 ReadEntry 取回合并后的完整值，
// 以基础属性名写出；这样导出的文件不会出现 `member;range=0-1499` 这种导入时必然失败的属性名。
func (s *Service) exportable(ctx context.Context, c ldapx.Conn, domainID string, e ldapx.Entry, attrs []string) (ldapx.Entry, error) {
	ranged := false
	for n := range e.Attributes {
		if strings.Contains(strings.ToLower(n), ";range=") {
			ranged = true
			break
		}
	}
	if !ranged {
		return e, nil
	}
	r, ok, err := ldapx.ReadEntry(ctx, c, e.DN, attrs, MaxValuesPerAttr)
	if err != nil {
		return ldapx.Entry{}, err
	}
	if !ok {
		return e, nil
	}
	out := ldapx.Entry{DN: e.DN, Attributes: map[string][]string{}}
	for n, vals := range r.Entry.Attributes {
		base := n
		if i := strings.Index(strings.ToLower(n), ";range="); i >= 0 {
			base = n[:i]
		}
		out.Attributes[base] = append(out.Attributes[base], vals...)
	}
	return out, nil
}
