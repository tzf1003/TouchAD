// Package adattr 解码 AD 目录属性：objectSid、objectGUID、FILETIME/GeneralizedTime、userAccountControl、groupType 等。
//
// 本包是纯函数、无 I/O，也不依赖业务/存储（protocol/* 的分层要求）。解码失败时调用方应回退到原值展示，不能丢数据。
package adattr

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Kind 是值的展示类别，前端据此选择渲染方式。
type Kind string

// 值类别。
const (
	KindText    Kind = "text"
	KindSID     Kind = "sid"
	KindGUID    Kind = "guid"
	KindTime    Kind = "time"
	KindFlags   Kind = "flags"
	KindInt     Kind = "int"
	KindBinary  Kind = "binary"
	KindBoolean Kind = "boolean"
	KindDN      Kind = "dn"
	KindMasked  Kind = "masked"
)

// Value 是一个已解码的属性值。Raw 永远可以还原原值：文本为原文，二进制为十六进制。
type Value struct {
	Raw     string   `json:"raw"`
	Display string   `json:"display"`
	Kind    Kind     `json:"kind"`
	Binary  bool     `json:"binary,omitempty"`
	Base64  string   `json:"base64,omitempty"` // 仅二进制
	Flags   []Flag   `json:"flags,omitempty"`  // 仅 KindFlags：已置位与未置位的全部已知位
	Notes   []string `json:"notes,omitempty"`
}

// Flag 是位标志的一位。
type Flag struct {
	Name string `json:"name"`
	Mask uint32 `json:"mask"`
	On   bool   `json:"on"`
}

// SIDString 把二进制 SID 转成 S-1-5-21-… 形式。
func SIDString(b []byte) (string, error) {
	if len(b) < 8 {
		return "", fmt.Errorf("adattr: SID 过短（%d 字节）", len(b))
	}
	if b[0] != 1 {
		return "", fmt.Errorf("adattr: 不支持的 SID 版本 %d", b[0])
	}
	n := int(b[1])
	if len(b) != 8+4*n {
		return "", fmt.Errorf("adattr: SID 长度 %d 与子授权数 %d 不符", len(b), n)
	}
	var auth uint64
	for _, x := range b[2:8] {
		auth = auth<<8 | uint64(x)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-1-%d", auth)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "-%d", binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return sb.String(), nil
}

// GUIDString 把 AD 的 16 字节 GUID（前三段小端）转成标准文本。
func GUIDString(b []byte) (string, error) {
	if len(b) != 16 {
		return "", fmt.Errorf("adattr: GUID 必须是 16 字节，实际 %d", len(b))
	}
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(b[0:4]), binary.LittleEndian.Uint16(b[4:6]),
		binary.LittleEndian.Uint16(b[6:8]), b[8:10], b[10:16]), nil
}

const (
	filetimeNever = math.MaxInt64
	// 1601-01-01 到 1970-01-01 的 100ns 数。
	filetimeEpochDiff = 116444736000000000
)

// FileTime 解析 AD 的 FILETIME（1601 年起的 100ns 数，十进制文本）。0 与 MaxInt64 表示「从未/永不」，返回 ok=false。
func FileTime(s string) (t time.Time, ok bool, err error) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("adattr: FILETIME %q 无法解析", s)
	}
	if n <= 0 || n == filetimeNever {
		return time.Time{}, false, nil
	}
	if n < filetimeEpochDiff {
		return time.Time{}, false, fmt.Errorf("adattr: FILETIME %d 早于 1970 年", n)
	}
	u := n - filetimeEpochDiff
	return time.Unix(u/1e7, (u%1e7)*100).UTC(), true, nil
}

// GeneralizedTime 解析 LDAP GeneralizedTime，如 20240115083000.0Z。
func GeneralizedTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{"20060102150405.0Z", "20060102150405Z", "20060102150405.000Z", "20060102150405.0-0700", "20060102150405-0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("adattr: GeneralizedTime %q 无法解析", s)
}

var uacFlags = []Flag{
	{Name: "SCRIPT", Mask: 0x0001}, {Name: "ACCOUNTDISABLE", Mask: 0x0002}, {Name: "HOMEDIR_REQUIRED", Mask: 0x0008},
	{Name: "LOCKOUT", Mask: 0x0010}, {Name: "PASSWD_NOTREQD", Mask: 0x0020}, {Name: "PASSWD_CANT_CHANGE", Mask: 0x0040},
	{Name: "ENCRYPTED_TEXT_PWD_ALLOWED", Mask: 0x0080}, {Name: "TEMP_DUPLICATE_ACCOUNT", Mask: 0x0100}, {Name: "NORMAL_ACCOUNT", Mask: 0x0200},
	{Name: "INTERDOMAIN_TRUST_ACCOUNT", Mask: 0x0800}, {Name: "WORKSTATION_TRUST_ACCOUNT", Mask: 0x1000}, {Name: "SERVER_TRUST_ACCOUNT", Mask: 0x2000},
	{Name: "DONT_EXPIRE_PASSWORD", Mask: 0x10000}, {Name: "MNS_LOGON_ACCOUNT", Mask: 0x20000}, {Name: "SMARTCARD_REQUIRED", Mask: 0x40000},
	{Name: "TRUSTED_FOR_DELEGATION", Mask: 0x80000}, {Name: "NOT_DELEGATED", Mask: 0x100000}, {Name: "USE_DES_KEY_ONLY", Mask: 0x200000},
	{Name: "DONT_REQ_PREAUTH", Mask: 0x400000}, {Name: "PASSWORD_EXPIRED", Mask: 0x800000}, {Name: "TRUSTED_TO_AUTH_FOR_DELEGATION", Mask: 0x1000000},
	{Name: "PARTIAL_SECRETS_ACCOUNT", Mask: 0x4000000},
}

var groupTypeFlags = []Flag{
	{Name: "GLOBAL_GROUP", Mask: 0x2}, {Name: "DOMAIN_LOCAL_GROUP", Mask: 0x4}, {Name: "UNIVERSAL_GROUP", Mask: 0x8},
	{Name: "APP_BASIC_GROUP", Mask: 0x10}, {Name: "APP_QUERY_GROUP", Mask: 0x20}, {Name: "SECURITY_ENABLED", Mask: 0x80000000},
}

var instanceTypeFlags = []Flag{
	{Name: "HEAD_OF_NAMING_CONTEXT", Mask: 0x1}, {Name: "REPLICA_NOT_INSTANTIATED", Mask: 0x2}, {Name: "WRITABLE", Mask: 0x4},
	{Name: "NC_ABOVE_HELD", Mask: 0x8}, {Name: "NC_UNDER_CONSTRUCTION", Mask: 0x10}, {Name: "NC_BEING_REMOVED", Mask: 0x20},
}

// Flags 返回 v 对应的全部已知位（含未置位），以及未被已知位覆盖的剩余位。
func Flags(table []Flag, v uint32) (out []Flag, unknown uint32) {
	known := uint32(0)
	out = make([]Flag, len(table))
	for i, f := range table {
		f.On = v&f.Mask != 0
		out[i] = f
		known |= f.Mask
	}
	return out, v &^ known
}

// UAC 解码 userAccountControl。
func UAC(v uint32) []Flag { f, _ := Flags(uacFlags, v); return f }

// GroupType 解码 groupType（有符号 32 位，安全组带 0x80000000）。
func GroupType(v int32) []Flag { f, _ := Flags(groupTypeFlags, uint32(v)); return f }

func onNames(fs []Flag) []string {
	var out []string
	for _, f := range fs {
		if f.On {
			out = append(out, f.Name)
		}
	}
	return out
}

// 属性 → 解码方式。键为小写属性名。
var fileTimeAttrs = map[string]bool{
	"pwdlastset": true, "lastlogon": true, "lastlogontimestamp": true, "accountexpires": true, "badpasswordtime": true,
	"lockouttime": true, "lastlogoff": true, "ms-mcs-admpwdexpirationtime": true, "mslaps-passwordexpirationtime": true,
	"msds-userpasswordexpirytimecomputed": true, "msds-lastsuccessfulinteractivelogontime": true, "msds-lastfailedinteractivelogontime": true,
}
var sidAttrs = map[string]bool{"objectsid": true, "securityidentifier": true, "sidhistory": true, "msds-creatorsid": true}
var guidAttrs = map[string]bool{"objectguid": true, "invocationid": true, "attributesecurityguid": true, "schemaidguid": true}
var timeAttrs = map[string]bool{"whencreated": true, "whenchanged": true, "dscorepropagationdata": true, "createtimestamp": true, "modifytimestamp": true}

// Decode 把一个属性的全部原始值解码为展示值。raw 里的二进制以原始字节的字符串形式给出（见 ldapx.Entry）。
func Decode(attr string, raw []string) []Value {
	out := make([]Value, len(raw))
	for i, r := range raw {
		out[i] = DecodeValue(attr, r)
	}
	return out
}

// DecodeValue 解码单个值；任何解码失败都回退为文本/十六进制展示并在 Notes 里说明。
func DecodeValue(attr, raw string) Value {
	k := strings.ToLower(attr)
	if i := strings.IndexByte(k, ';'); i >= 0 {
		k = k[:i]
	}
	switch {
	case sidAttrs[k]:
		if s, err := SIDString([]byte(raw)); err == nil {
			return Value{Raw: hex.EncodeToString([]byte(raw)), Display: s, Kind: KindSID, Binary: true}
		}
	case guidAttrs[k]:
		if s, err := GUIDString([]byte(raw)); err == nil {
			return Value{Raw: hex.EncodeToString([]byte(raw)), Display: s, Kind: KindGUID, Binary: true}
		}
	case fileTimeAttrs[k]:
		if t, ok, err := FileTime(raw); err == nil {
			if !ok {
				return Value{Raw: raw, Display: neverText(k, raw), Kind: KindTime}
			}
			v := Value{Raw: raw, Display: t.Format(time.RFC3339), Kind: KindTime}
			if k == "lastlogontimestamp" {
				v.Notes = []string{"lastLogonTimestamp 在域控之间只做低频复制（默认最长约 14 天延迟），不代表最后一次登录的确切时间"}
			}
			return v
		}
	case timeAttrs[k]:
		if t, err := GeneralizedTime(raw); err == nil {
			return Value{Raw: raw, Display: t.Format(time.RFC3339), Kind: KindTime}
		}
	case k == "useraccountcontrol" || k == "msds-user-account-control-computed":
		if n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 32); err == nil {
			fs := UAC(uint32(n))
			return Value{Raw: raw, Display: fmt.Sprintf("0x%X", n), Kind: KindFlags, Flags: fs, Notes: onNames(fs)}
		}
	case k == "grouptype":
		if n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && n >= math.MinInt32 && n <= math.MaxUint32 {
			fs := GroupType(int32(uint32(n)))
			return Value{Raw: raw, Display: fmt.Sprintf("0x%X", uint32(n)), Kind: KindFlags, Flags: fs, Notes: onNames(fs)}
		}
	case k == "instancetype":
		if n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 32); err == nil {
			fs, _ := Flags(instanceTypeFlags, uint32(n))
			return Value{Raw: raw, Display: fmt.Sprintf("0x%X", n), Kind: KindFlags, Flags: fs, Notes: onNames(fs)}
		}
	}
	return plain(raw)
}

func neverText(k, raw string) string {
	if k == "accountexpires" {
		return "永不过期"
	}
	if strings.TrimSpace(raw) == "0" {
		return "从未"
	}
	return "永不"
}

// plain 对未特殊处理的值：合法 UTF-8 且无控制字符当文本，否则当二进制（十六进制 + base64）。
func plain(raw string) Value {
	if utf8.ValidString(raw) && !hasBinary(raw) {
		return Value{Raw: raw, Display: raw, Kind: KindText}
	}
	b := []byte(raw)
	return Value{Raw: hex.EncodeToString(b), Display: hex.EncodeToString(b), Kind: KindBinary, Binary: true, Base64: base64.StdEncoding.EncodeToString(b)}
}

func hasBinary(s string) bool {
	for _, r := range s {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return true
		}
		if r == 0x7f || r == utf8.RuneError {
			return true
		}
	}
	return false
}
