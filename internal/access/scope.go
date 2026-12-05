package access

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/store"
)

// 设备授权范围的判定（docs/plans/P3-4-device-scope.md §2.2–§2.5）。纯函数，无 IO：输入是资产的判定事实、
// 已开门的域与项目规则，输出是 授权/未授权 与原因。Guard 实时调用它，资产服务的范围重算也调用它
// （同一份代码，§2.4「物化列与实时判定一致」）。

// 未授权的原因（界面与审计显示用，§5）。
const (
	ReasonUnauthorized = "未授权"
	ReasonDomainOut    = "域不在范围内"
	ReasonAddrMismatch = "地址不符"
	ReasonChanged      = "确认期间授权已变化，操作未执行"
)

// ErrScopePattern 表示规则模式无效（非法字符、没有字面字符、非法 DN 或网段）。
var ErrScopePattern = errors.New("access: 规则模式无效")

// Verdict 是一次判定的结果。
type Verdict struct {
	Authorized bool
	Reason     string
	// Rule 是决定结果的规则：排除或允许时命中的那一条；没有规则命中时为 nil。
	Rule *store.HostScope
	// Excluded 表示结果由排除规则决定（界面显示「被排除」，§5.1）。
	Excluded bool
}

// Decide 按 §2.2 判定一台资产。gate 是已打开域门的域 ID 集合（domain_scopes）。
//
//  0. 资产已标记删除（资产不存在由调用方处理）→ 未授权
//  1. 目录设备：域为空（孤儿）或域门未开 → 未授权（域不在范围内）
//  2. 命中任一 deny 规则 → 未授权（排除优先，记下规则）
//  3. 命中任一 allow 规则 → 授权（记下规则，界面显示 "by rule …"）
//  4. 其余 → 未授权（默认拒绝）
func Decide(f store.ScopeFact, gate map[string]bool, rules []store.HostScope) Verdict {
	if f.DirState == store.DirStateDeleted {
		return Verdict{Reason: ReasonUnauthorized}
	}
	if f.Source == store.AssetSourceLDAP && (f.DomainID == "" || !gate[f.DomainID]) {
		return Verdict{Reason: ReasonDomainOut}
	}
	var allow *store.HostScope
	for i := range rules {
		r := &rules[i]
		if !scopeMatches(f, r) {
			continue
		}
		if r.Effect == store.ScopeDeny {
			return Verdict{Reason: ReasonUnauthorized, Rule: r, Excluded: true}
		}
		if allow == nil {
			allow = r
		}
	}
	if allow != nil {
		return Verdict{Authorized: true, Rule: allow}
	}
	return Verdict{Reason: ReasonUnauthorized}
}

// RuleMatches 报告一条范围规则是否命中资产（不含域闸门与删除态；供界面统计规则命中设备数，与 Guard 实时判定共用同一套规则）。
func RuleMatches(f store.ScopeFact, r store.HostScope) bool {
	return scopeMatches(f, &r)
}

// scopeMatches 报告一条规则是否命中资产（§2.3）。
func scopeMatches(f store.ScopeFact, r *store.HostScope) bool {
	switch r.Kind {
	case store.ScopeKindAsset:
		return r.AssetID == f.ID
	case store.ScopeKindOU:
		// 只匹配目录设备：手工设备没有 DN。RDN 逐段比较（ldapx.UnderDN），不做字符串后缀匹配。
		return f.Source == store.AssetSourceLDAP && r.DomainID == f.DomainID && f.DN != "" && ldapx.UnderDN(f.DN, r.Pattern)
	case store.ScopeKindHostname:
		// T10：手工设备的主机名是操作者自己填的，不证明身份，允许规则不适用；排除规则照常适用。
		if r.Effect == store.ScopeAllow && f.Source != store.AssetSourceLDAP {
			return false
		}
		if r.DomainID != "" && r.DomainID != f.DomainID {
			return false
		}
		if strings.Contains(r.Pattern, ".") {
			return hostMatch(r.Pattern, f.FQDN)
		}
		return hostMatch(r.Pattern, f.Hostname)
	case store.ScopeKindCIDR:
		if r.DomainID != "" && r.DomainID != f.DomainID {
			return false
		}
		return cidrContains(r.Pattern, f.IP)
	}
	return false
}

// hostMatch 比对主机名或 FQDN（不区分大小写，去尾部 '.'）。名字为空不匹配。
func hostMatch(pattern, name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" {
		return false
	}
	return globMatch(strings.TrimSuffix(strings.ToLower(pattern), "."), name)
}

// globMatch 只支持 * 与 ?，且两者都不跨过 '.'（*.corp.example 匹配 ws01.corp.example，不匹配 a.b.corp.example）。
func globMatch(p, s string) bool {
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '?' && s[si] != '.':
			pi++
			si++
		case pi < len(p) && p[pi] != '*' && p[pi] != '?' && p[pi] == s[si]:
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0 && s[mark] != '.':
			// 回溯：让最近的 * 多吃一个字符（该字符不是 '.'）。
			mark++
			pi = star + 1
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// cidrContains 报告 ip 是否落在前缀 pattern 内；资产没有 IP 时不匹配（§2.3）。
func cidrContains(pattern, ip string) bool {
	if ip == "" {
		return false
	}
	p, err := netip.ParsePrefix(pattern)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return p.Contains(a.Unmap())
}

// NormalizeHostPattern 规范化 hostname 规则的模式（§2.3）：ASCII 小写、去尾部 '.'；只允许 a-z 0-9 - . * ?；
// 不允许空标签；必须含字面字母或数字（拒绝 *、*.*、??）。非 ASCII 模式在这里拒绝，不做 A-label 转换。
func NormalizeHostPattern(p string) (string, error) {
	p = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(p)), ".")
	if p == "" {
		return "", ErrScopePattern
	}
	literal := false
	for _, c := range p {
		switch {
		case c == '*' || c == '?' || c == '.' || c == '-':
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z':
			literal = true
		default:
			return "", ErrScopePattern
		}
	}
	if !literal {
		return "", ErrScopePattern
	}
	for _, label := range strings.Split(p, ".") {
		if label == "" {
			return "", ErrScopePattern
		}
	}
	return p, nil
}

// NormalizeCIDR 规范化 cidr 规则（§2.3）：netip.ParsePrefix(...).Masked()；单个地址存成 /32 或 /128；
// IPv4 映射的 IPv6 先还原；拒绝带 zone 的地址与 /0。
func NormalizeCIDR(s string) (string, error) {
	s = strings.TrimSpace(s)
	var p netip.Prefix
	if strings.Contains(s, "/") {
		q, err := netip.ParsePrefix(s) // ParsePrefix 本身拒绝 zone
		if err != nil {
			return "", ErrScopePattern
		}
		p = q
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" { // 必须在 PrefixFrom 之前检查：PrefixFrom 会丢掉 zone
			return "", ErrScopePattern
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return "", ErrScopePattern
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if p.Bits() == 0 {
		return "", ErrScopePattern
	}
	return p.Masked().String(), nil
}

// NormalizeOU 规范化 ou 规则的 DN（§2.3）：必须是非空的合法 DN，存成小写。是否落在域的 naming_contexts 内由服务层检查。
func NormalizeOU(dn string) (string, error) {
	n, err := ldapx.NormalizeDN(dn)
	if err != nil || n == "" {
		return "", ErrScopePattern
	}
	return strings.ToLower(n), nil
}

// DialName 是拨号用的名字（§2.5）：fqdn → 目录设备补上所属域 DNS 名的短主机名 → 手工设备的主机名 → ip。
// 它同时是已知主机记录、TLS 主机名校验与 Kerberos SPN 用的名字；domainDNS 是所属域的 DNS 名（目录设备用，可为空）。
func DialName(f store.ScopeFact, domainDNS string) string {
	switch {
	case f.FQDN != "":
		return f.FQDN
	case f.Hostname != "" && f.Source == store.AssetSourceLDAP && domainDNS != "":
		return f.Hostname + "." + domainDNS
	case f.Hostname != "":
		return f.Hostname
	}
	return f.IP
}
