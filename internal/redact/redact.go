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

// SensitiveAttributes 是目录中的敏感属性（LDAP 属性名，小写）：审计 detail、日志中一律遮蔽；
// 后续 directory 服务对 MCP 剔除、对 UI 默认遮蔽（须经 Guard `directory.read_secret`）。
var SensitiveAttributes = []string{
	"ms-mcs-admpwd", "ms-mcs-admpwdexpirationtime", "mslaps-password", "mslaps-encryptedpassword",
	"mslaps-encryptedpasswordhistory", "mslaps-passwordexpirationtime", "msfve-recoverypassword", "msfve-keypackage",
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

// IsSensitiveAttribute 判断 LDAP 属性名是否敏感（含 `;range=`、`;binary` 等选项后缀）。
func IsSensitiveAttribute(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if i := strings.IndexByte(n, ';'); i >= 0 {
		n = n[:i]
	}
	_, ok := sensitiveAttrSet[n]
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
	kvPair  = regexp.MustCompile(`(?i)((?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|authorization|bindpw|unicodepwd|userpassword)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&"'}\]]+)`)
	urlUser = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s/:@]*):([^\s/@]+)@`)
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
