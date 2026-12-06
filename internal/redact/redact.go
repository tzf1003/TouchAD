// Package redact 负责日志、审计与错误文本的脱敏。
//
// 两层防线：字段名（键名命中敏感词则整值遮蔽）与值模式（私钥块、Bearer/Negotiate 令牌、
// URL 内嵌口令、key=value 形式的口令、Kerberos 票据 base64 等）。新增敏感字段须补规则与测试。
package redact

import (
	"regexp"
	"strings"
)

// Mask 是遮蔽后的占位符。
const Mask = "***"

// sensitiveKeyParts 命中（不区分大小写、忽略 - _ 分隔）即视为敏感字段名。
var sensitiveKeyParts = []string{
	"password", "passwd", "pwd", "passphrase", "secret", "token", "authorization", "apikey", "privatekey",
	"credential", "ticket", "keytab", "ccache", "cookie", "bindpw", "masterkey", "unicodepwd", "userpassword",
	"ciphertext", "plaintext",
}

// SensitiveAttributes 是目录敏感属性的**唯一清单**（LDAP 属性名，小写；ARCHITECTURE.md §8.3）：
// 审计 detail、日志一律遮蔽；目录服务对 MCP 剔除、对 UI 默认遮蔽（查看明文须经 Guard `directory.read_secret`）。
// 到期时间（ms-Mcs-AdmPwdExpirationTime 等）不是秘密，不在清单里。再加属性只改这里。
var SensitiveAttributes = []string{
	"ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword",
	"mslaps-encryptedpasswordhistory", "msfve-recoverypassword", "msfve-keypackage",
	"msds-managedpassword", "msds-managedpasswordid", "msds-managedpasswordpreviousid", "unicodepwd", "userpassword",
	"supplementalcredentials", "mssfu30password", "mslaps-encrypteddsrmpassword", "mslaps-encrypteddsrmpasswordhistory", "ntpwdhistory", "lmpwdhistory", "dbcspwd", "unixuserpassword", "currentvalue", "priorvalue",
	"initialauthincoming", "initialauthoutgoing", "trustauthincoming", "trustauthoutgoing", "msds-keycredentiallink",
	"msds-keycredentiallink-bl", "ms-ds-keycredentiallink", "mslaps-currentpasswordversion",
}

var sensitiveAttrSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(SensitiveAttributes))
	for _, a := range SensitiveAttributes {
		m[a] = struct{}{}
	}
	return m
}()

// sensitiveOIDs 是敏感属性的 attributeID（OID 写法等价于属性名，LDAP 允许在 attributes/过滤器里用 OID 代替名字）。
// 前一批取自 Samba AD 架构实测，LAPS 旧版两项是公开的 OID；其余（如 Windows LAPS）的 OID 不在此写死，
// 由目录服务按域架构把 OID 解析成名字后再判断，解析不了的 OID 一律按敏感处理。
var sensitiveOIDs = map[string]struct{}{
	"1.2.840.113556.1.4.90": {}, "2.5.4.35": {}, "1.2.840.113556.1.4.1910": {}, "1.2.840.113556.1.4.55": {},
	"1.2.840.113556.1.4.94": {}, "1.2.840.113556.1.4.160": {}, "1.2.840.113556.1.4.125": {},
	"1.2.840.113556.1.4.129": {}, "1.2.840.113556.1.4.135": {}, "1.2.840.113556.1.4.539": {}, "1.2.840.113556.1.4.540": {},
	"1.2.840.113556.1.4.27": {}, "1.2.840.113556.1.4.100": {}, "1.2.840.113556.1.4.1964": {}, "1.2.840.113556.1.4.1999": {},
	"1.2.840.113556.1.4.2196": {}, "1.2.840.113556.1.4.2197": {}, "1.2.840.113556.1.4.2198": {},
	"1.2.840.113556.1.4.2328": {}, "1.2.840.113556.1.4.2329": {},
	"1.2.840.113556.1.8000.2554.50.1": {},
}

// AttrBase 把 LDAP 属性描述（RFC 4512 §2.5）规范成基名：去空白、转小写、去掉 `;option` 选项与 `oid.` 前缀，数字 OID 去掉各段前导零。
// 请求侧与返回侧都经它比较，避免 `ms-Mcs-AdmPwd;range=0-*`、`UNICODEPWD;binary` 一类写法绕过。
func AttrBase(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if i := strings.IndexByte(n, ';'); i >= 0 {
		n = n[:i]
	}
	n = strings.TrimPrefix(n, "oid.")
	return normOID(n)
}

// normOID 把点分数字 OID 规范成不带前导零的写法（`1.2.840.113556.1.4.090` → `…4.90`）；不是数字 OID 时原样返回。
func normOID(n string) string {
	if n == "" || n[0] < '0' || n[0] > '9' || !strings.Contains(n, ".") {
		return n
	}
	parts := strings.Split(n, ".")
	for i, p := range parts {
		if p == "" {
			return n
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return n
			}
		}
		if t := strings.TrimLeft(p, "0"); t == "" {
			parts[i] = "0"
		} else {
			parts[i] = t
		}
	}
	return strings.Join(parts, ".")
}

// IsNumericOID 判断属性描述的基名是否是点分数字 OID。
func IsNumericOID(name string) bool {
	n := AttrBase(name)
	if n == "" || n[0] < '0' || n[0] > '9' || !strings.Contains(n, ".") {
		return false
	}
	for _, c := range n {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

// IsSensitiveAttribute 判断 LDAP 属性描述是否敏感：基名在名字清单里，或是敏感属性的 OID。
// 数字 OID 只在静态 OID 表里命中时返回 true；其余 OID 要由调用方按域架构解析成名字后再问一次。
func IsSensitiveAttribute(name string) bool {
	n := AttrBase(name)
	if _, ok := sensitiveAttrSet[n]; ok {
		return true
	}
	_, ok := sensitiveOIDs[n]
	return ok
}

// IsSensitiveKey 判断字段名是否敏感。
func IsSensitiveKey(key string) bool {
	k := strings.ToLower(key)
	k = strings.NewReplacer("-", "", "_", "", ".", "", " ", "").Replace(k)
	// credential_id / credentialId 只是对凭据记录的引用（审计排障要靠它），不是秘密。
	if k == "credentialid" || k == "credentialids" {
		return false
	}
	for _, p := range sensitiveKeyParts {
		if strings.Contains(k, p) {
			return true
		}
	}
	return IsSensitiveAttribute(key)
}

var (
	pemBlock   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|ENCRYPTED PRIVATE KEY|PGP PRIVATE KEY BLOCK)[A-Z0-9 ]*-----.*?(?:-----END [A-Z0-9 ]*-----|$)`)
	authHeader = regexp.MustCompile(`(?i)\b(Bearer|Basic|Negotiate|NTLM|Kerberos)\s+[A-Za-z0-9+/=._~-]{8,}`)
	// 键值对："password=xxx"、`password: "xxx"`、`"password":"xxx"`；值到空白/逗号/分号/引号为止。
	kvPair = regexp.MustCompile(`(?i)((?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|authorization|bindpw|unicodepwd|userpassword)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&"'}\]]+)`)
	// 空格分隔的敏感选项："--password xxx"、"-Password xxx"、"--db_password xxx"、"--api-key xxx"；值是下一个词（或引号内的一段）。
	// 只匹配选项名整词结尾（"--passenger"、"--password-file"、"--bypass" 不命中）。未闭合的引号一直遮蔽到结尾，宁可多遮。
	spaceOpt = regexp.MustCompile(`(?i)((?:^|\s)--?(?:[a-z0-9]+[-_])*(?:password|passwd|pwd|pass|passphrase|secret|token|api[-_]?key|bindpw|authorization)\s+)("[^"]*"?|'[^']*'?|[^\s"']+)`)
	urlUser  = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s/:@]*):([^\s/@]+)@`)
	// GSS-API/SPNEGO/Kerberos 令牌（base64 的 ASN.1，以 YII/oYI/YIIB 起头且很长）。
	gssToken = regexp.MustCompile(`\b(?:YII|oYI|YIG|MIIB)[A-Za-z0-9+/]{60,}={0,2}`)
)

// String 对任意文本做值模式脱敏。
func String(s string) string {
	if s == "" {
		return s
	}
	s = pemBlock.ReplaceAllString(s, Mask)
	s = authHeader.ReplaceAllString(s, "$1 "+Mask)
	s = urlUser.ReplaceAllString(s, "$1:"+Mask+"@")
	s = kvPair.ReplaceAllString(s, "${1}"+Mask)
	s = spaceOpt.ReplaceAllString(s, "${1}"+Mask)
	s = gssToken.ReplaceAllString(s, Mask)
	return s
}

// Value 递归脱敏任意 JSON 形态的值（map[string]any、[]any、string 与其他标量）：
// 敏感键的值整体遮蔽，字符串做值模式脱敏。返回新值，不修改入参。
func Value(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if IsSensitiveKey(k) {
				out[k] = Mask
				continue
			}
			out[k] = Value(val)
		}
		return out
	case map[string]string:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if IsSensitiveKey(k) {
				out[k] = Mask
				continue
			}
			out[k] = String(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = Value(val)
		}
		return out
	case []string:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = String(val)
		}
		return out
	case string:
		return String(x)
	case error:
		return String(x.Error())
	default:
		return v
	}
}
