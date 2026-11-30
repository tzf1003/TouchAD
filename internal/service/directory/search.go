package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// ActReadSensitive：显式请求/过滤敏感属性的读取。允许时也写审计（只记 DN/范围与属性名，值一律被屏蔽）。
const ActReadSensitive = access.ActDirectoryReadSensitive

// ValidateFilter 在本地解析过滤器，不访问目录也不过 Guard：返回语法问题的位置与原因、白话描述、引用的属性。
func (s *Service) ValidateFilter(domainID, filter string) FilterCheck {
	n, err := ldapx.ParseFilter(filter)
	if err != nil {
		var fe *ldapx.FilterError
		if errors.As(err, &fe) {
			return FilterCheck{Issue: &FilterIssue{Pos: fe.Pos, Code: fe.Code, Message: fe.Message}}
		}
		return FilterCheck{Issue: &FilterIssue{Code: CodeInvalidFilter, Message: err.Error()}}
	}
	attrs := filterAttrsOfNode(n)
	return FilterCheck{OK: true, Reads: n.Describe(), Attributes: attrs, Sensitive: s.sensitiveNames(domainID, attrs)}
}

func filterError(err error) error {
	var fe *ldapx.FilterError
	if errors.As(err, &fe) {
		return errs.Wrap(CodeInvalidFilter, fmt.Sprintf("过滤器语法错误（第 %d 个字符）：%s", fe.Pos+1, fe.Message), err)
	}
	return errs.Wrap(CodeInvalidFilter, "过滤器语法错误", err)
}

func ldapScope(sc Scope) (ldapx.Scope, error) {
	switch sc {
	case "", ScopeSub:
		return ldapx.ScopeSub, nil
	case ScopeOne:
		return ldapx.ScopeOne, nil
	case ScopeBase:
		return ldapx.ScopeBase, nil
	}
	return 0, errs.New(errs.CodeInvalidArgument, "搜索范围必须是 base、one 或 sub")
}

func clampPage(n int) int {
	switch {
	case n <= 0:
		return DefaultPageSize
	case n > MaxPageSize:
		return MaxPageSize
	}
	return n
}

// Search 做分页搜索：Cursor 为空时发起新搜索并返回第一页，否则取游标的下一页。
//
// 每页都过 Guard（directory.read；请求或过滤敏感属性时为 directory.read_sensitive 并写审计）。
// 总量超过 MaxResults 时放弃游标并置 Truncated；服务器因自身上限截断时同样置 Truncated。
// 取消 ctx 立即返回，连接保持可用。
func (s *Service) Search(ctx context.Context, actor access.Actor, in SearchRequest) (Page, error) {
	if in.Cursor != "" {
		return s.nextPage(ctx, actor, in)
	}
	if in.DomainID == "" {
		return Page{}, errs.New(errs.CodeInvalidArgument, "缺少域")
	}
	filter := strings.TrimSpace(in.Filter)
	if filter == "" {
		filter = "(objectClass=*)"
	}
	node, err := ldapx.ParseFilter(filter)
	if err != nil {
		return Page{}, filterError(err) // 语法错误在本地拦下：不发请求
	}
	scope, err := ldapScope(in.Scope)
	if err != nil {
		return Page{}, err
	}
	max := in.MaxResults
	if max <= 0 {
		max = DefaultMaxResults
	}
	if max > HardMaxResults {
		max = HardMaxResults
	}
	filterAttrs := filterAttrsOfNode(node)
	// 架构里的 CONFIDENTIAL 属性、数字 OID 对应的属性名要先读架构才知道（结果缓存）；读不到时 OID 按敏感处理。
	s.ensureConfidential(ctx, actor, in.DomainID)
	s.ensureOIDs(ctx, actor, in.DomainID, append(append([]string{}, filterAttrs...), in.Attributes...))
	filterSens := s.sensitiveNames(in.DomainID, filterAttrs)
	if actor.Kind() == "mcp" && len(filterSens) > 0 {
		msg := "MCP 调用方不能按敏感属性过滤搜索（可能被用来逐字猜出口令类属性）"
		if !s.confKnown(in.DomainID) {
			msg = "尚未读到该域的机密属性集（读取失败或被取消），无法确认过滤器里的属性不是机密属性，已拒绝；请稍后重试"
		}
		return Page{}, s.guard.Reject(ctx, s.req(actor, access.ActDirectoryRead, in.DomainID, "目录搜索被拒绝：过滤器引用了敏感属性", "Directory search rejected: the filter references sensitive attributes", in.BaseDN,
			map[string]any{"attributes": filterSens}), CodeSensitiveQuery, msg)
	}
	reqSens := s.sensitiveNames(in.DomainID, append(append([]string{}, filterAttrs...), in.Attributes...))
	action := access.ActDirectoryRead
	detail := map[string]any{"scope": string(in.Scope), "page_size": clampPage(in.PageSize)}
	if len(reqSens) > 0 {
		action = access.ActDirectoryReadSensitive
		detail["sensitive_attributes"] = reqSens
	} else if len(filter) <= 200 {
		detail["filter"] = filter // 不含敏感属性名时记录过滤器，便于排查；含时只记属性名
	}
	base := strings.TrimSpace(in.BaseDN)
	gr, err := s.guard.Check(ctx, s.req(actor, action, in.DomainID, "搜索目录", "Search the directory", base, detail))
	if err != nil {
		return Page{}, err
	}
	var page Page
	err = s.do(ctx, actor, in.DomainID, 0, func(c ldapx.Conn, gen uint64) error {
		b := base
		if b == "" {
			b = s.rootOf(in.DomainID).DefaultNamingContext
		}
		cur := &cursor{actor: actor, domainID: in.DomainID, gen: gen, base: b, scope: scope, filter: filter,
			attrs: in.Attributes, maxResults: max, pageSize: clampPage(in.PageSize), created: s.now(), last: s.now()}
		p, e := s.fetch(ctx, c, cur)
		if e != nil {
			return e
		}
		if !p.Done {
			p.Cursor = s.registerCursor(cur)
		}
		page = p
		return nil
	})
	return page, gr.Finish(ctx, err, map[string]any{"base_dn": page.BaseDN, "returned": page.Returned, "truncated": page.Truncated})
}

func (s *Service) nextPage(ctx context.Context, actor access.Actor, in SearchRequest) (Page, error) {
	s.mu.Lock()
	cur := s.cursors[in.Cursor]
	s.mu.Unlock()
	if cur == nil || cur.actor != actor {
		return Page{}, errs.New(CodeCursorExpired, "分页游标已失效").WithHint("请重新执行查询")
	}
	cur.mu.Lock()
	defer cur.mu.Unlock()
	if len(cur.cookie) == 0 {
		return Page{}, errs.New(CodeCursorExpired, "分页游标已结束")
	}
	if in.PageSize > 0 {
		cur.pageSize = clampPage(in.PageSize)
	}
	action := access.ActDirectoryRead
	if len(s.sensitiveNames(cur.domainID, append(append([]string{}, cur.attrs...), filterAttrsOf(cur.filter)...))) > 0 {
		action = access.ActDirectoryReadSensitive
	}
	gr, err := s.guard.Check(ctx, s.req(actor, action, cur.domainID, "继续目录分页", "Continue directory paging", cur.base, nil))
	if err != nil {
		return Page{}, err
	}
	var page Page
	err = s.do(ctx, actor, cur.domainID, cur.gen, func(c ldapx.Conn, _ uint64) error {
		p, e := s.fetch(ctx, c, cur)
		if e != nil {
			return e
		}
		page = p
		return nil
	})
	if err != nil {
		s.dropCursor(in.Cursor)
		go s.abandon(cur) // 连接还活着（非连接类错误）时让服务器释放这条游标
		return Page{}, gr.Finish(ctx, err, nil)
	}
	if page.Done {
		s.dropCursor(in.Cursor)
	} else {
		page.Cursor = in.Cursor
	}
	return page, gr.Finish(ctx, nil, map[string]any{"returned": page.Returned, "truncated": page.Truncated})
}

func filterAttrsOf(filter string) []string {
	if n, err := ldapx.ParseFilter(filter); err == nil {
		return filterAttrsOfNode(n)
	}
	return nil
}

func (s *Service) dropCursor(tok string) {
	s.mu.Lock()
	delete(s.cursors, tok)
	s.mu.Unlock()
}

// fetch 取游标的一页；调用方已持有 cur.mu（新游标尚未登记，无并发）。
func (s *Service) fetch(ctx context.Context, c ldapx.Conn, cur *cursor) (Page, error) {
	started := time.Now()
	size := cur.pageSize
	left := cur.maxResults - cur.returned
	// 最后一页多要一条：多出来的那条只用来判断「是否真的还有更多」，不返回；结果数恰好等于上限时不会误报截断。
	probe := left <= size
	if probe {
		size = left + 1
	}
	res, err := c.SearchPage(ctx, ldapx.PageRequest{
		SearchRequest: ldapx.SearchRequest{BaseDN: cur.base, Scope: cur.scope, Filter: cur.filter, Attributes: cur.attrs, TimeLimit: searchTimeLimit},
		PageSize:      size, Cookie: cur.cookie})
	if err != nil {
		return Page{}, err
	}
	more := false
	if probe && len(res.Entries) > left {
		res.Entries, more = res.Entries[:left], true
	}
	page := Page{BaseDN: cur.base, Entries: make([]Entry, 0, len(res.Entries))}
	for _, e := range res.Entries {
		page.Entries = append(page.Entries, s.shape(cur.domainID, e, ListValuesPerAttr, nil))
	}
	cur.returned += len(res.Entries)
	cur.cookie, cur.last = res.Cookie, s.now()
	page.Returned = cur.returned
	page.Done = res.Done
	if res.SizeLimited {
		page.Truncated, page.Reason = true, "服务器限制了结果集大小（MaxResultSetSize），结果不完整"
	}
	if cur.returned >= cur.maxResults && (more || !res.Done) {
		// 达到总量上限且确有更多（或服务器仍保留游标）：放弃游标，释放服务端状态。
		_, _ = c.SearchPage(ctx, ldapx.PageRequest{SearchRequest: ldapx.SearchRequest{BaseDN: cur.base, Scope: cur.scope, Filter: cur.filter, Attributes: cur.attrs}, PageSize: 0, Cookie: res.Cookie})
		page.Done, page.Truncated = true, true
		page.Reason = fmt.Sprintf("结果超过上限 %d 条，已截断", cur.maxResults)
		cur.cookie = nil
	}
	page.ElapsedMs = time.Since(started).Milliseconds()
	return page, nil
}

// ReadEntry 读取单个条目：全部（或指定）属性，AD 范围检索自动合并；值已解码，敏感属性已屏蔽。
func (s *Service) ReadEntry(ctx context.Context, actor access.Actor, domainID, dn string, attrs []string) (EntryResult, error) {
	dn = strings.TrimSpace(dn)
	if domainID == "" || dn == "" {
		return EntryResult{}, errs.New(errs.CodeInvalidArgument, "缺少域或 DN")
	}
	s.ensureConfidential(ctx, actor, domainID)
	s.ensureOIDs(ctx, actor, domainID, attrs)
	sens := s.sensitiveNames(domainID, attrs)
	action := access.ActDirectoryRead
	detail := map[string]any{}
	if len(sens) > 0 {
		action = access.ActDirectoryReadSensitive
		detail["sensitive_attributes"] = sens
	}
	gr, err := s.guard.Check(ctx, s.req(actor, action, domainID, "读取目录条目", "Read a directory entry", dn, detail))
	if err != nil {
		return EntryResult{}, err
	}
	var out EntryResult
	err = s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		r, found, e := ldapx.ReadEntry(ctx, c, dn, attrs, MaxValuesPerAttr)
		if e != nil {
			return e
		}
		if !found {
			return errs.New(errs.CodeNotFound, "对象不存在，或当前账号看不到它")
		}
		out = EntryResult{Entry: s.shape(domainID, r.Entry, MaxValuesPerAttr, r.Truncated)}
		return nil
	})
	return out, gr.Finish(ctx, err, nil)
}

// ReadSecret 读取一个敏感属性的明文值（动作 directory.read_secret：高风险，须 Go 侧原生确认，MCP 来源一律拒绝）。
// 审计只记 DN 与属性名，不记值；调用方（界面）不得缓存返回值。
func (s *Service) ReadSecret(ctx context.Context, actor access.Actor, domainID, dn, attr string) (SecretValue, error) {
	dn, attr = strings.TrimSpace(dn), strings.TrimSpace(attr)
	if domainID == "" || dn == "" || attr == "" || strings.ContainsAny(attr, ";*,() ") {
		return SecretValue{}, errs.New(errs.CodeInvalidArgument, "需要域、DN 与单个属性名")
	}
	s.ensureConfidential(ctx, actor, domainID)
	s.ensureOIDs(ctx, actor, domainID, []string{attr})
	if len(s.sensitiveNames(domainID, []string{attr})) == 0 {
		return SecretValue{}, errs.New(CodeNotSensitive, "该属性不在敏感属性清单中，请通过普通读取查看")
	}
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActDirectoryReadSecret, TargetType: "domain", TargetID: domainID,
		DomainID: domainID, TargetDN: dn, Risk: access.RiskHigh, Targets: []string{dn},
		Summary: fmt.Sprintf("读取 %s 的敏感属性 %s 的明文值", dn, attr), SummaryEN: fmt.Sprintf("Read the plaintext value of sensitive attribute %s on %s", attr, dn), Detail: map[string]any{"dn": dn, "attr": attr}})
	if err != nil {
		return SecretValue{}, err
	}
	var out SecretValue
	err = s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		r, found, e := ldapx.ReadEntry(ctx, c, dn, []string{attr}, MaxValuesPerAttr)
		if e != nil {
			return e
		}
		if !found {
			return errs.New(errs.CodeNotFound, "对象不存在，或当前账号看不到它")
		}
		out = SecretValue{DN: r.Entry.DN, Attr: attr}
		for k, v := range r.Entry.Attributes {
			// 请求写成 OID 时，服务器按 lDAPDisplayName 返回；只请求了一个属性，所以唯一一个返回项就是它。
			if attrKey(k) == attrKey(attr) || len(r.Entry.Attributes) == 1 {
				out.Attr = k
				out.Values = adattr.Decode(k, v)
			}
		}
		return nil
	})
	return out, gr.Finish(ctx, err, map[string]any{"dn": dn, "attr": attr, "value_count": len(out.Values)})
}
