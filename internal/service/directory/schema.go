package directory

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/errs"
)

const schemaTTL = 15 * time.Minute

// confRetry 是机密属性集载入失败后再次尝试的间隔。
const confRetry = 30 * time.Second

type schemaCache struct {
	loaded       time.Time // 完整架构载入时间（零值 = 尚未载入完整架构）
	confLoaded   time.Time // 机密属性集载入时间
	confFailed   time.Time // 机密属性集上次载入失败的时间（失败后一段时间内不重试，避免每次读取都多一次失败往返）
	attrs        []AttrSchema
	confidential map[string]bool
}

var syntaxNames = map[string]string{
	"2.5.5.1": "DN", "2.5.5.2": "OID", "2.5.5.3": "区分大小写字符串", "2.5.5.4": "Teletex 字符串", "2.5.5.5": "IA5/可打印字符串",
	"2.5.5.6": "数字字符串", "2.5.5.7": "DN+二进制", "2.5.5.8": "布尔", "2.5.5.9": "整数", "2.5.5.10": "二进制",
	"2.5.5.11": "时间", "2.5.5.12": "Unicode 字符串", "2.5.5.13": "展示地址", "2.5.5.14": "DN+字符串", "2.5.5.15": "安全描述符",
	"2.5.5.16": "大整数", "2.5.5.17": "SID",
}

// ensureSchema 读架构并缓存（命名空间 schemaNamingContext）。失败不影响读取：此时只用静态敏感清单。
func (s *Service) ensureSchema(ctx context.Context, actor access.Actor, domainID string) error {
	s.mu.Lock()
	sc := s.schemas[domainID]
	s.mu.Unlock()
	if sc != nil && !sc.loaded.IsZero() && s.now().Sub(sc.loaded) < schemaTTL {
		return nil
	}
	var attrs []AttrSchema
	confOIDs := map[string]bool{} // CONFIDENTIAL 属性的 attributeID（数字 OID 写法）
	err := s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		nc := s.rootOf(domainID).SchemaNamingContext
		if nc == "" {
			return errs.New(CodeReadFailed, "服务器没有公布架构命名上下文")
		}
		var cookie []byte
		for {
			res, err := c.SearchPage(ctx, ldapx.PageRequest{SearchRequest: ldapx.SearchRequest{BaseDN: nc, Scope: ldapx.ScopeOne,
				Filter:     "(objectClass=attributeSchema)",
				Attributes: []string{"lDAPDisplayName", "attributeSyntax", "isSingleValued", "systemOnly", "searchFlags", "attributeID"}}, PageSize: MaxPageSize, Cookie: cookie})
			if err != nil {
				return err
			}
			for _, e := range res.Entries {
				name := first(e, "lDAPDisplayName")
				if name == "" {
					continue
				}
				flags, _ := strconv.ParseInt(first(e, "searchFlags"), 10, 64)
				oid := first(e, "attributeSyntax")
				attrs = append(attrs, AttrSchema{Name: name, SyntaxOID: oid, Syntax: syntaxNames[oid],
					SingleValued: strings.EqualFold(first(e, "isSingleValued"), "TRUE"), SystemOnly: strings.EqualFold(first(e, "systemOnly"), "TRUE"),
					Confidential: flags&0x80 != 0})
				if flags&0x80 != 0 {
					if o := first(e, "attributeID"); o != "" {
						confOIDs[attrKey(o)] = true
					}
				}
			}
			if res.Done {
				return nil
			}
			if len(attrs) >= 20000 {
				// 超过上限：放弃分页，让服务器释放游标。
				_, _ = c.SearchPage(ctx, ldapx.PageRequest{SearchRequest: ldapx.SearchRequest{BaseDN: nc, Scope: ldapx.ScopeOne, Filter: "(objectClass=attributeSchema)"}, PageSize: 0, Cookie: res.Cookie})
				return nil
			}
			cookie = res.Cookie
		}
	})
	if err != nil {
		return err
	}
	sort.Slice(attrs, func(i, j int) bool { return strings.ToLower(attrs[i].Name) < strings.ToLower(attrs[j].Name) })
	conf := map[string]bool{}
	for _, a := range attrs {
		if a.Confidential {
			conf[attrKey(a.Name)] = true
		}
	}
	for o := range confOIDs {
		conf[o] = true
	}
	s.mu.Lock()
	s.schemas[domainID] = &schemaCache{loaded: s.now(), confLoaded: s.now(), attrs: attrs, confidential: conf}
	s.mu.Unlock()
	return nil
}

// ensureConfidential 只载入「机密属性集」（searchFlags 带 0x80 位的属性，通常只有几个），不读完整架构：
// 搜索与读条目每次都要用它判断屏蔽，不能为此先读上千条架构（会拖慢第一页）。失败时退回静态敏感清单。
func (s *Service) ensureConfidential(ctx context.Context, actor access.Actor, domainID string) {
	s.mu.Lock()
	sc := s.schemas[domainID]
	s.mu.Unlock()
	if sc != nil && !sc.confLoaded.IsZero() && s.now().Sub(sc.confLoaded) < schemaTTL {
		return
	}
	if sc != nil && !sc.confFailed.IsZero() && s.now().Sub(sc.confFailed) < confRetry {
		return
	}
	conf := map[string]bool{}
	err := s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		nc := s.rootOf(domainID).SchemaNamingContext
		if nc == "" {
			return errs.New(CodeReadFailed, "服务器没有公布架构命名上下文")
		}
		var cookie []byte
		for {
			res, err := c.SearchPage(ctx, ldapx.PageRequest{SearchRequest: ldapx.SearchRequest{BaseDN: nc, Scope: ldapx.ScopeOne,
				Filter:     "(&(objectClass=attributeSchema)(searchFlags:1.2.840.113556.1.4.803:=128))",
				Attributes: []string{"lDAPDisplayName", "attributeID"}}, PageSize: MaxPageSize, Cookie: cookie})
			if err != nil {
				return err
			}
			for _, e := range res.Entries {
				if n := first(e, "lDAPDisplayName"); n != "" {
					conf[attrKey(n)] = true
				}
				// 同一属性也可以用 attributeID（数字 OID）写在 attributes/过滤器里，两种写法都登记。
				if o := first(e, "attributeID"); o != "" {
					conf[attrKey(o)] = true
				}
			}
			if res.Done {
				return nil
			}
			cookie = res.Cookie
		}
	})
	if err != nil {
		s.mu.Lock()
		if sc = s.schemas[domainID]; sc != nil {
			sc.confFailed = s.now()
		} else {
			s.schemas[domainID] = &schemaCache{confFailed: s.now()}
		}
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	if sc = s.schemas[domainID]; sc != nil {
		sc.confidential, sc.confLoaded, sc.confFailed = conf, s.now(), time.Time{}
	} else {
		s.schemas[domainID] = &schemaCache{confLoaded: s.now(), confidential: conf}
	}
	s.mu.Unlock()
}

// ensureOIDs 把 names 里的数字 OID（先规范化）按该域架构解析成属性名并缓存（attributeID ↔ lDAPDisplayName），
// 供 sensitiveNames 判断；已缓存的不再查。查询失败或架构里没有该 OID 时不缓存，sensitiveNames 对它按敏感处理（失败即敏感）。
func (s *Service) ensureOIDs(ctx context.Context, actor access.Actor, domainID string, names []string) {
	var need []string
	s.mu.Lock()
	cache := s.oids[domainID]
	s.mu.Unlock()
	seen := map[string]bool{}
	for _, n := range names {
		if !isNumericOID(n) {
			continue
		}
		k := attrKey(n)
		if seen[k] || IsSensitiveStatic(k) {
			continue
		}
		seen[k] = true
		if _, ok := cache[k]; !ok {
			need = append(need, k)
		}
	}
	if len(need) == 0 || len(need) > 20 {
		return // 过多的 OID 不逐个查架构：它们都会按未解析处理（敏感）
	}
	got := map[string]string{}
	_ = s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		nc := s.rootOf(domainID).SchemaNamingContext
		if nc == "" {
			return errs.New(CodeReadFailed, "服务器没有公布架构命名上下文")
		}
		for _, o := range need {
			res, err := c.SearchPage(ctx, ldapx.PageRequest{SearchRequest: ldapx.SearchRequest{BaseDN: nc, Scope: ldapx.ScopeOne,
				Filter: "(&(objectClass=attributeSchema)(attributeID=" + o + "))", Attributes: []string{"lDAPDisplayName", "attributeID"}}, PageSize: 2})
			if err != nil {
				return err
			}
			for _, e := range res.Entries {
				if n := first(e, "lDAPDisplayName"); n != "" && attrKey(first(e, "attributeID")) == o {
					got[o] = attrKey(n)
				}
			}
		}
		return nil
	})
	if len(got) == 0 {
		return
	}
	s.mu.Lock()
	if s.oids[domainID] == nil {
		s.oids[domainID] = map[string]string{}
	}
	for k, v := range got {
		s.oids[domainID][k] = v
	}
	s.mu.Unlock()
}

func first(e ldapx.Entry, name string) string {
	if v := e.Get(name); len(v) > 0 {
		return v[0]
	}
	return ""
}

// Schema 返回架构里的属性摘要（语法、单/多值、systemOnly、是否 CONFIDENTIAL）。结果缓存 15 分钟。
func (s *Service) Schema(ctx context.Context, actor access.Actor, domainID string) ([]AttrSchema, error) {
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActDirectoryRead, domainID, "读取目录架构", "Read the directory schema", "", nil))
	if err != nil {
		return nil, err
	}
	err = s.ensureSchema(ctx, actor, domainID)
	var out []AttrSchema
	if err == nil {
		s.mu.Lock()
		out = append(out, s.schemas[domainID].attrs...)
		s.mu.Unlock()
	}
	return out, gr.Finish(ctx, err, map[string]any{"count": len(out)})
}
