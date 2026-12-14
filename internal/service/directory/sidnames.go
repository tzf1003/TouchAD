package directory

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/protocol/secdesc"
)

// SID 与 GUID 名称解析：先查静态表（内建主体、域内预定义 RID、扩展权限/属性集），再按批向目录查询并缓存（含否定缓存）。
// 缓存按域隔离，Forget/RecycleAll 时清空；TTL 同架构缓存。

const (
	nameTTL      = 15 * time.Minute
	resolveBatch = 20 // 每个 OR 过滤器里的项数：过长的过滤器会被部分服务器拒绝
	// maxResolveSIDs 是一次读取最多向目录查询的不同 SID 数（即最多 maxResolveSIDs/resolveBatch 次查询）：
	// 描述符里可能有成千上万个不同的 SID，不能让一次读取变成几百次查询。超出的保持为 SID 显示（unresolved），并提示。
	maxResolveSIDs = 1000
	domainSIDTTL   = nameTTL
)

type sidEntry struct {
	p  Principal
	at time.Time
}

type guidEntry struct {
	r  GUIDRef
	at time.Time
}

// nameCache 是一个域的名称缓存。域 SID 也放在这里：Forget/RecycleAll 会整体丢弃 nameCache，正在进行的查询只会写进已被丢弃的旧对象，
// 不会把 Forget 之前读到的值写回新缓存。
type nameCache struct {
	sids    map[string]sidEntry
	guids   map[string]guidEntry
	domSID  string
	domSIDt time.Time
}

func (s *Service) nameCacheOf(domainID string) *nameCache {
	nc := s.names[domainID]
	if nc == nil {
		nc = &nameCache{sids: map[string]sidEntry{}, guids: map[string]guidEntry{}}
		s.names[domainID] = nc
	}
	return nc
}

// escBytes 把二进制值写成过滤器里的 \xx 转义。
func escBytes(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		fmt.Fprintf(&sb, "\\%02x", c)
	}
	return sb.String()
}

func principalKind(classes []string) string {
	has := func(n string) bool {
		for _, c := range classes {
			if strings.EqualFold(c, n) {
				return true
			}
		}
		return false
	}
	switch {
	case has("computer"):
		return "computer"
	case has("group"):
		return "group"
	case has("foreignSecurityPrincipal"):
		return "foreign"
	case has("user") || has("person") || has("inetOrgPerson") || has("msDS-GroupManagedServiceAccount") || has("msDS-ManagedServiceAccount"):
		return "user"
	}
	return "other"
}

// resolveSIDs 批量把 SID 解析成主体。返回值里每个输入 SID 都有项；解析不到的 Kind 为 unresolved。
// 只有连接类错误才作为 error 返回（让 do 重试）；其它查询失败记入 warn 并把相应 SID 标为 unresolved。
func (s *Service) resolveSIDs(ctx context.Context, c ldapx.Conn, domainID string, sids []string) (out map[string]Principal, warn string, err error) {
	out = make(map[string]Principal, len(sids))
	var todo []string
	now := s.now()
	s.mu.Lock()
	nc := s.nameCacheOf(domainID)
	for _, sid := range sids {
		if _, dup := out[sid]; dup {
			continue
		}
		if n, ok := secdesc.WellKnownSIDName(sid); ok {
			out[sid] = Principal{SID: sid, Name: n, Kind: "wellknown"}
			continue
		}
		if e, ok := nc.sids[sid]; ok && now.Sub(e.at) < nameTTL {
			out[sid] = e.p
			continue
		}
		out[sid] = Principal{SID: sid, Kind: "unresolved"}
		todo = append(todo, sid)
	}
	s.mu.Unlock()
	base := s.rootOf(domainID).DefaultNamingContext
	if len(todo) == 0 {
		return out, "", nil
	}
	found := map[string]Principal{}
	failed := 0
	skipped := 0
	if len(todo) > maxResolveSIDs {
		skipped = len(todo) - maxResolveSIDs
		todo = todo[:maxResolveSIDs]
	}
	if base != "" {
		for i := 0; i < len(todo); i += resolveBatch {
			end := min(i+resolveBatch, len(todo))
			var f strings.Builder
			f.WriteString("(|")
			n := 0
			for _, sid := range todo[i:end] {
				b, e := secdesc.SIDBinary(sid)
				if e != nil {
					continue
				}
				f.WriteString("(objectSid=" + escBytes(b) + ")")
				n++
			}
			if n == 0 {
				continue
			}
			f.WriteString(")")
			ents, e := searchAll(ctx, c, ldapx.SearchRequest{BaseDN: base, Scope: ldapx.ScopeSub, Filter: f.String(),
				Attributes: []string{"objectSid", "sAMAccountName", "objectClass", "name"}, TimeLimit: searchTimeLimit}, 1000)
			if e != nil {
				if ldapx.IsConnError(e) || ctx.Err() != nil {
					return nil, "", e
				}
				failed += end - i
				continue
			}
			for _, ent := range ents {
				v := ent.Get("objectSid")
				if len(v) == 0 {
					continue
				}
				sid, e := adattr.SIDString([]byte(v[0]))
				if e != nil {
					continue
				}
				name := first(ent, "sAMAccountName")
				if name == "" {
					name = first(ent, "name")
				}
				found[sid] = Principal{SID: sid, Name: name, DN: ent.DN, Kind: principalKind(ent.Get("objectClass"))}
			}
		}
	}
	dom := s.domainSID(ctx, c, domainID)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sid := range todo {
		p, ok := found[sid]
		if !ok {
			// 目录里没有：域内预定义 RID 仍能给出规范名（对象可能不在本分区或账号看不到）。
			if d, rid, ok2 := secdesc.SplitDomainSID(sid); ok2 && d == dom && dom != "" {
				if n, ok3 := secdesc.DomainRIDName(rid); ok3 {
					p, ok = Principal{SID: sid, Name: n, Kind: "group"}, true
				}
			}
		}
		if !ok {
			p = Principal{SID: sid, Kind: "unresolved"}
		}
		out[sid] = p
		if failed == 0 { // 查询失败的这一轮不写否定缓存，下次再试
			nc.sids[sid] = sidEntry{p: p, at: now}
		}
	}
	if failed > 0 {
		warn = fmt.Sprintf("%d 个 SID 的名称查询失败，已显示为 SID", failed)
	}
	if skipped > 0 {
		if warn != "" {
			warn += "；"
		}
		warn += fmt.Sprintf("不同的 SID 太多，只解析了前 %d 个，其余 %d 个显示为 SID", maxResolveSIDs, skipped)
	}
	return out, warn, nil
}

// domainSID 取本域的域 SID（默认命名上下文对象的 objectSid），缓存 domainSIDTTL；失败返回空串。
func (s *Service) domainSID(ctx context.Context, c ldapx.Conn, domainID string) string {
	s.mu.Lock()
	nc := s.nameCacheOf(domainID)
	if nc.domSID != "" && s.now().Sub(nc.domSIDt) < domainSIDTTL {
		v := nc.domSID
		s.mu.Unlock()
		return v
	}
	s.mu.Unlock()
	base := s.rootOf(domainID).DefaultNamingContext
	if base == "" {
		return ""
	}
	ents, err := c.Search(ctx, ldapx.SearchRequest{BaseDN: base, Scope: ldapx.ScopeBase, Filter: "(objectClass=*)", Attributes: []string{"objectSid"}})
	if err != nil || len(ents) == 0 || len(ents[0].Get("objectSid")) == 0 {
		return ""
	}
	sid, err := adattr.SIDString([]byte(ents[0].Get("objectSid")[0]))
	if err != nil {
		return ""
	}
	// 写回上面取到的那个 nameCache：期间若发生了 Forget，它已不在 s.names 里，这次写入落在被丢弃的对象上，不会污染新缓存。
	s.mu.Lock()
	nc.domSID, nc.domSIDt = sid, s.now()
	s.mu.Unlock()
	return sid
}

// resolveGUIDs 把静态表解析不了的 GUID 按架构（属性/类的 schemaIDGUID）与扩展权限容器（rightsGuid）解析，缓存。
// 返回 guid → 引用；解析不到的不在结果里（调用方按 unknown 处理）。只有连接类错误作为 error 返回。
func (s *Service) resolveGUIDs(ctx context.Context, c ldapx.Conn, domainID string, guids []string) (map[string]GUIDRef, string, error) {
	out := map[string]GUIDRef{}
	var todo []string
	now := s.now()
	s.mu.Lock()
	nc := s.nameCacheOf(domainID)
	for _, g := range guids {
		g = strings.ToLower(g)
		if _, dup := out[g]; dup {
			continue
		}
		if e, ok := nc.guids[g]; ok && now.Sub(e.at) < nameTTL {
			if e.r.Kind != "unknown" {
				out[g] = e.r
			}
			continue
		}
		out[g] = GUIDRef{GUID: g, Kind: "unknown"}
		todo = append(todo, g)
	}
	s.mu.Unlock()
	if len(todo) == 0 {
		return prune(out), "", nil
	}
	root := s.rootOf(domainID)
	found := map[string]GUIDRef{}
	failed := false
	run := func(base string, scope ldapx.Scope, attr string, enc func(string) (string, error), attrs []string, handle func(ldapx.Entry)) error {
		if base == "" {
			return nil
		}
		for i := 0; i < len(todo); i += resolveBatch {
			end := min(i+resolveBatch, len(todo))
			var f strings.Builder
			f.WriteString("(|")
			n := 0
			for _, g := range todo[i:end] {
				if _, ok := found[g]; ok {
					continue
				}
				v, e := enc(g)
				if e != nil {
					continue
				}
				f.WriteString("(" + attr + "=" + v + ")")
				n++
			}
			if n == 0 {
				continue
			}
			f.WriteString(")")
			ents, e := searchAll(ctx, c, ldapx.SearchRequest{BaseDN: base, Scope: scope, Filter: f.String(), Attributes: attrs, TimeLimit: searchTimeLimit}, 1000)
			if e != nil {
				if ldapx.IsConnError(e) || ctx.Err() != nil {
					return e
				}
				failed = true
				continue
			}
			for _, ent := range ents {
				handle(ent)
			}
		}
		return nil
	}
	if err := run(root.SchemaNamingContext, ldapx.ScopeOne, "schemaIDGUID", func(g string) (string, error) {
		b, e := secdesc.GUIDBinary(g)
		return escBytes(b), e
	}, []string{"schemaIDGUID", "lDAPDisplayName", "objectClass"}, func(ent ldapx.Entry) {
		v := ent.Get("schemaIDGUID")
		if len(v) == 0 {
			return
		}
		g, e := adattr.GUIDString([]byte(v[0]))
		if e != nil {
			return
		}
		kind := "attribute"
		for _, oc := range ent.Get("objectClass") {
			if strings.EqualFold(oc, "classSchema") {
				kind = "class"
			}
		}
		found[strings.ToLower(g)] = GUIDRef{GUID: strings.ToLower(g), Name: first(ent, "lDAPDisplayName"), Kind: kind}
	}); err != nil {
		return nil, "", err
	}
	if cfg := root.ConfigurationNamingContext; cfg != "" {
		if err := run("CN=Extended-Rights,"+cfg, ldapx.ScopeOne, "rightsGuid", func(g string) (string, error) { return g, nil },
			[]string{"rightsGuid", "displayName", "name", "validAccesses"}, func(ent ldapx.Entry) {
				g := strings.ToLower(first(ent, "rightsGuid"))
				if g == "" {
					return
				}
				name := first(ent, "displayName")
				if name == "" {
					name = first(ent, "name")
				}
				kind := "property-set"
				var va int
				fmt.Sscan(first(ent, "validAccesses"), &va)
				switch {
				case va&0x100 != 0:
					kind = "extended-right"
				case va&0x8 != 0:
					kind = "validated-write"
				}
				found[g] = GUIDRef{GUID: g, Name: name, Kind: kind}
			}); err != nil {
			return nil, "", err
		}
	}
	s.mu.Lock()
	for _, g := range todo {
		r, ok := found[g]
		if ok {
			out[g] = r
		}
		if !failed {
			if !ok {
				r = GUIDRef{GUID: g, Kind: "unknown"}
			}
			nc.guids[g] = guidEntry{r: r, at: now}
		}
	}
	s.mu.Unlock()
	warn := ""
	if failed {
		warn = "部分权限 GUID 的名称查询失败，已显示为 GUID"
	}
	return prune(out), warn, nil
}

func prune(m map[string]GUIDRef) map[string]GUIDRef {
	for k, v := range m {
		if v.Kind == "unknown" {
			delete(m, k)
		}
	}
	return m
}

// searchAll 取完分页搜索的全部结果，最多 max 条（超出时多读的丢弃并放弃游标）。
// 只关心结果、不做安全判定的调用方用它；要区分「结果完整」与「被截断」的用 searchAllWithTruncation。
func searchAll(ctx context.Context, c ldapx.Conn, req ldapx.SearchRequest, max int) ([]ldapx.Entry, error) {
	rows, _, err := searchAllWithTruncation(ctx, c, req, max)
	return rows, err
}

// searchAllWithTruncation 同 searchAll，并报告结果是否不完整：服务器因大小上限返回 SizeLimited 时保留已返回的行、
// 立即停止翻页并标记截断；结果超过 max 被截掉时同样标记。调用方据此 fail-closed，不能只看行数。
func searchAllWithTruncation(ctx context.Context, c ldapx.Conn, req ldapx.SearchRequest, max int) ([]ldapx.Entry, bool, error) {
	var all []ldapx.Entry
	var cookie []byte
	for {
		size := MaxPageSize
		res, err := c.SearchPage(ctx, ldapx.PageRequest{SearchRequest: req, PageSize: size, Cookie: cookie})
		if err != nil {
			return all, false, err
		}
		all = append(all, res.Entries...)
		if res.SizeLimited {
			return all, true, nil
		}
		if res.Done {
			return all, false, nil
		}
		if len(all) >= max {
			_, _ = c.SearchPage(ctx, ldapx.PageRequest{SearchRequest: req, PageSize: 0, Cookie: res.Cookie})
			return all[:max], true, nil
		}
		cookie = res.Cookie
	}
}
