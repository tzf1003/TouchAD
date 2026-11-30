package ldapx

import (
	"context"
	"strings"
)

// Discovery 是「发现」一台域控得到的信息。
type Discovery struct {
	RootDSE       RootDSE  `json:"rootDse"`
	DNSName       string   `json:"dnsName"`     // 由 defaultNamingContext 推出的 DNS 域名
	NetBIOSName   string   `json:"netbiosName"` // 来自 CN=Partitions；读不到时为空
	TopContainers []string `json:"topContainers"`
	Warnings      []string `json:"warnings,omitempty"` // 非致命的失败（如匿名读不到 Partitions）
}

// Discover 在已建立的连接上收集域信息。RootDSE 之外的读取失败不致命，记入 Warnings。
func Discover(ctx context.Context, c Conn) (Discovery, error) {
	rd, err := c.RootDSE(ctx)
	if err != nil {
		return Discovery{}, err
	}
	d := Discovery{RootDSE: rd, DNSName: DNSFromDN(rd.DefaultNamingContext)}
	if rd.DefaultNamingContext == "" {
		d.Warnings = append(d.Warnings, "RootDSE 没有 defaultNamingContext（可能不是域控或权限不足）")
		return d, nil
	}
	if rd.ConfigurationNamingContext != "" {
		ents, err := c.Search(ctx, SearchRequest{
			BaseDN: "CN=Partitions," + rd.ConfigurationNamingContext, Scope: ScopeOne,
			Filter: "(&(objectClass=crossRef)(nCName=" + escapeFilter(rd.DefaultNamingContext) + "))", Attributes: []string{"nETBIOSName"}})
		if err != nil {
			d.Warnings = append(d.Warnings, "读取 NetBIOS 名失败："+short(err))
		} else if len(ents) > 0 {
			if v := ents[0].Get("nETBIOSName"); len(v) > 0 {
				d.NetBIOSName = v[0]
			}
		}
	}
	ents, err := c.Search(ctx, SearchRequest{BaseDN: rd.DefaultNamingContext, Scope: ScopeOne, Filter: "(objectClass=*)", Attributes: []string{"1.1"}, SizeLimit: 200})
	if err != nil {
		d.Warnings = append(d.Warnings, "读取顶层容器失败："+short(err))
	} else {
		for _, e := range ents {
			d.TopContainers = append(d.TopContainers, e.DN)
		}
	}
	return d, nil
}

// DNSFromDN 把 "DC=corp,DC=example,DC=com" 转成 "corp.example.com"。
func DNSFromDN(dn string) string {
	var parts []string
	for _, rdn := range strings.Split(dn, ",") {
		rdn = strings.TrimSpace(rdn)
		if len(rdn) > 3 && strings.EqualFold(rdn[:3], "DC=") {
			parts = append(parts, rdn[3:])
		}
	}
	return strings.Join(parts, ".")
}

func escapeFilter(s string) string {
	r := strings.NewReplacer(`\`, `\5c`, `*`, `\2a`, `(`, `\28`, `)`, `\29`, "\x00", `\00`)
	return r.Replace(s)
}

func short(err error) string {
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
