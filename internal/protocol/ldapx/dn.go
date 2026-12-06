package ldapx

import (
	"fmt"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"
)

// NormalizeDN 解析并规范化 DN（属性类型小写、值保持原样转义），解析失败返回错误。
// 比较 DN 一律用 SameDN / UnderDN，不要直接比较字符串。
func NormalizeDN(dn string) (string, error) {
	d, err := goldap.ParseDN(strings.TrimSpace(dn))
	if err != nil {
		return "", fmt.Errorf("ldapx: DN 无效: %w", err)
	}
	return d.String(), nil
}

// SameDN 报告两个 DN 是否相同（忽略大小写与空白差异）。任一无法解析返回 false。
func SameDN(a, b string) bool {
	da, err1 := goldap.ParseDN(strings.TrimSpace(a))
	db, err2 := goldap.ParseDN(strings.TrimSpace(b))
	return err1 == nil && err2 == nil && da.EqualFold(db)
}

// UnderDN 报告 dn 是否位于 ancestor 之下（不含相等）。任一无法解析返回 false。
func UnderDN(dn, ancestor string) bool {
	d, err1 := goldap.ParseDN(strings.TrimSpace(dn))
	a, err2 := goldap.ParseDN(strings.TrimSpace(ancestor))
	return err1 == nil && err2 == nil && a.AncestorOfFold(d)
}

// ParentDN 返回 dn 的父 DN（去掉第一个 RDN）；dn 只有一个 RDN 时返回空串。
func ParentDN(dn string) (string, error) {
	d, err := goldap.ParseDN(strings.TrimSpace(dn))
	if err != nil {
		return "", fmt.Errorf("ldapx: DN 无效: %w", err)
	}
	if len(d.RDNs) <= 1 {
		return "", nil
	}
	return (&goldap.DN{RDNs: d.RDNs[1:]}).String(), nil
}

// FirstRDN 返回 dn 的第一个 RDN 的字符串形式。
func FirstRDN(dn string) (string, error) {
	d, err := goldap.ParseDN(strings.TrimSpace(dn))
	if err != nil || len(d.RDNs) == 0 {
		return "", fmt.Errorf("ldapx: DN 无效")
	}
	return d.RDNs[0].String(), nil
}

// JoinDN 把一个 RDN 接到父 DN 之下。rdn 必须是单个 RDN（不含未转义的逗号），否则返回错误。
// 返回值保留调用方写的大小写与转义（不用解析器重新序列化，它会改写属性类型的大小写）。
func JoinDN(rdn, parent string) (string, error) {
	rdn, parent = strings.TrimSpace(rdn), strings.TrimSpace(parent)
	r, err := goldap.ParseDN(rdn)
	if err != nil || len(r.RDNs) != 1 {
		return "", fmt.Errorf("ldapx: RDN 无效，应为单个 RDN（如 CN=名称）")
	}
	if parent == "" {
		return rdn, nil
	}
	if _, err := goldap.ParseDN(parent); err != nil {
		return "", fmt.Errorf("ldapx: 父 DN 无效: %w", err)
	}
	return rdn + "," + parent, nil
}

// InNamingContext 报告 dn 是否位于命名上下文 nc 之内（nc 本身也算）。
// 子域的命名上下文（dn 比 nc 多出的前缀 RDN 中含 DC=）由别的域控制器承载，本域的搜索与 memberOf 覆盖不到，因此视为不在 nc 之内。
// 任一 DN 无法解析，或 nc 为空，返回 false。
func InNamingContext(dn, nc string) bool {
	d, err1 := goldap.ParseDN(strings.TrimSpace(dn))
	n, err2 := goldap.ParseDN(strings.TrimSpace(nc))
	if err1 != nil || err2 != nil || len(n.RDNs) == 0 || len(d.RDNs) < len(n.RDNs) {
		return false
	}
	extra := len(d.RDNs) - len(n.RDNs)
	if !(&goldap.DN{RDNs: d.RDNs[extra:]}).EqualFold(n) {
		return false
	}
	for _, rdn := range d.RDNs[:extra] {
		for _, a := range rdn.Attributes {
			if strings.EqualFold(a.Type, "dc") {
				return false
			}
		}
	}
	return true
}
