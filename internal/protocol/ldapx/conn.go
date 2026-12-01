package ldapx

import (
	"context"
	"strings"
	"sync"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/protocol/kerb"
)

type conn struct {
	lc      *goldap.Conn
	krb     *kerb.Session
	secure  bool
	timeout time.Duration
	once    sync.Once
}

func (c *conn) Secure() bool { return c.secure }

func (c *conn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.lc.Close()
		c.krb.Close()
	})
	return err
}

var rootDSEAttrs = []string{
	"defaultNamingContext", "rootDomainNamingContext", "configurationNamingContext", "schemaNamingContext", "namingContexts",
	"dnsHostName", "serverName", "dsServiceName", "highestCommittedUSN", "domainFunctionality", "forestFunctionality", "domainControllerFunctionality",
	"supportedLDAPVersion", "supportedSASLMechanisms", "supportedControl", "supportedCapabilities", "isGlobalCatalogReady", "currentTime",
}

func (c *conn) RootDSE(ctx context.Context) (RootDSE, error) {
	entries, err := c.Search(ctx, SearchRequest{BaseDN: "", Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: rootDSEAttrs})
	if err != nil {
		return RootDSE{}, err
	}
	if len(entries) == 0 {
		return RootDSE{}, goldap.NewError(goldap.LDAPResultNoSuchObject, errNoRootDSE)
	}
	a := entries[0].Attributes
	first := func(k string) string {
		if v := a[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	return RootDSE{
		DefaultNamingContext: first("defaultNamingContext"), RootDomainNamingContext: first("rootDomainNamingContext"),
		ConfigurationNamingContext: first("configurationNamingContext"), SchemaNamingContext: first("schemaNamingContext"),
		NamingContexts: a["namingContexts"], DNSHostName: first("dnsHostName"), ServerName: first("serverName"), DSServiceName: first("dsServiceName"), HighestCommittedUSN: first("highestCommittedUSN"),
		DomainFunctionality: first("domainFunctionality"), ForestFunctionality: first("forestFunctionality"),
		DomainControllerFunctionality: first("domainControllerFunctionality"),
		SupportedLDAPVersion:          a["supportedLDAPVersion"], SupportedSASLMechanisms: a["supportedSASLMechanisms"],
		SupportedControl: a["supportedControl"], SupportedCapabilities: a["supportedCapabilities"],
		IsGlobalCatalogReady: first("isGlobalCatalogReady"), CurrentTime: first("currentTime"),
	}, nil
}

func (c *conn) Search(ctx context.Context, req SearchRequest) ([]Entry, error) {
	var controls []goldap.Control
	if req.SDFlags != 0 {
		controls = append(controls, &goldap.ControlMicrosoftSDFlags{ControlValue: req.SDFlags})
	}
	sr := goldap.NewSearchRequest(req.BaseDN, scopeOf(req.Scope), goldap.NeverDerefAliases, req.SizeLimit, int(req.TimeLimit.Seconds()), false,
		req.Filter, req.Attributes, controls)
	res, err := c.call(ctx, sr)
	if err != nil {
		if res == nil || !goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded) {
			return nil, err
		}
	}
	return convertEntries(res), nil
}

func scopeOf(s Scope) int {
	return map[Scope]int{ScopeBase: goldap.ScopeBaseObject, ScopeOne: goldap.ScopeSingleLevel, ScopeSub: goldap.ScopeWholeSubtree}[s]
}

// call 在独立 goroutine 里执行一次搜索：ctx 取消时立即返回 ctx.Err()，但**不关闭连接**——go-ldap 按消息 ID 复用连接，
// 迟到的应答会被丢弃，连接可继续给池里的其他调用使用（旧实现取消即关连接，无法复用）。单次调用仍受 SetTimeout 约束。
func (c *conn) call(ctx context.Context, sr *goldap.SearchRequest) (*goldap.SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type out struct {
		res *goldap.SearchResult
		err error
	}
	ch := make(chan out, 1)
	go func() {
		res, err := c.lc.Search(sr)
		ch <- out{res, err}
	}()
	select {
	case o := <-ch:
		if o.err != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return o.res, o.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func convertEntries(res *goldap.SearchResult) []Entry {
	if res == nil {
		return nil
	}
	out := make([]Entry, 0, len(res.Entries))
	for _, e := range res.Entries {
		ent := Entry{DN: e.DN, Attributes: make(map[string][]string, len(e.Attributes))}
		for _, at := range e.Attributes {
			if len(at.ByteValues) > 0 && len(at.ByteValues) == len(at.Values) {
				vals := make([]string, len(at.ByteValues))
				for i, b := range at.ByteValues {
					vals[i] = string(b)
				}
				ent.Attributes[at.Name] = vals
				continue
			}
			ent.Attributes[at.Name] = at.Values
		}
		out = append(out, ent)
	}
	return out
}

// Alive 报告底层连接是否仍可用（对端关闭或已 Close 后为 false）。
func (c *conn) Alive() bool { return !c.lc.IsClosing() }

// SearchPage 用 Simple Paged Results（RFC 2696）取一页。req.PageSize<=0 且 req.Cookie 非空表示放弃该游标（释放服务端状态）。
func (c *conn) SearchPage(ctx context.Context, req PageRequest) (PageResult, error) {
	pc := goldap.NewControlPaging(uint32(max(req.PageSize, 0)))
	pc.SetCookie(req.Cookie)
	sr := goldap.NewSearchRequest(req.BaseDN, scopeOf(req.Scope), goldap.NeverDerefAliases, 0, int(req.TimeLimit.Seconds()), false,
		req.Filter, req.Attributes, []goldap.Control{pc})
	res, err := c.call(ctx, sr)
	if err != nil {
		if res == nil || !goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded) {
			return PageResult{}, err
		}
		// 服务器因 MaxResultSetSize 等限制截断：把已收到的当作最后一页并标记。
		return PageResult{Entries: convertEntries(res), Done: true, SizeLimited: true}, nil
	}
	var cookie []byte
	if ctl, ok := goldap.FindControl(res.Controls, goldap.ControlTypePaging).(*goldap.ControlPaging); ok && ctl != nil {
		cookie = ctl.Cookie
	}
	return PageResult{Entries: convertEntries(res), Cookie: cookie, Done: len(cookie) == 0}, nil
}

var errNoRootDSE = errString("server returned no RootDSE entry")

type errString string

func (e errString) Error() string { return string(e) }

// attrFold 返回不区分大小写的属性取值。
func (e Entry) Get(name string) []string {
	for k, v := range e.Attributes {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}
