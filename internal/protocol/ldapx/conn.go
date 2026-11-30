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
	"dnsHostName", "serverName", "domainFunctionality", "forestFunctionality", "domainControllerFunctionality",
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
		NamingContexts: a["namingContexts"], DNSHostName: first("dnsHostName"), ServerName: first("serverName"),
		DomainFunctionality: first("domainFunctionality"), ForestFunctionality: first("forestFunctionality"),
		DomainControllerFunctionality: first("domainControllerFunctionality"),
		SupportedLDAPVersion:          a["supportedLDAPVersion"], SupportedSASLMechanisms: a["supportedSASLMechanisms"],
		SupportedControl: a["supportedControl"], SupportedCapabilities: a["supportedCapabilities"],
		IsGlobalCatalogReady: first("isGlobalCatalogReady"), CurrentTime: first("currentTime"),
	}, nil
}

func (c *conn) Search(ctx context.Context, req SearchRequest) ([]Entry, error) {
	scope := map[Scope]int{ScopeBase: goldap.ScopeBaseObject, ScopeOne: goldap.ScopeSingleLevel, ScopeSub: goldap.ScopeWholeSubtree}[req.Scope]
	sr := goldap.NewSearchRequest(req.BaseDN, scope, goldap.NeverDerefAliases, req.SizeLimit, int(req.TimeLimit.Seconds()), false,
		req.Filter, req.Attributes, nil)
	// go-ldap 的调用不接收 ctx：取消时关闭连接让阻塞的调用返回。
	stop := context.AfterFunc(ctx, func() { c.lc.Close() })
	defer stop()
	res, err := c.lc.Search(sr)
	if err != nil {
		if res == nil || !goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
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
	return out, nil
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
