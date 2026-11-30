package secdesc

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// 与域无关的内建主体（MS-DTYP §2.4.2.4 与 Windows 文档的 Well-known SIDs）。名称是 Windows 的规范英文名，属于目标环境数据，不翻译。
var wellKnownSIDs = map[string]string{
	"S-1-0-0": "Nobody", "S-1-1-0": "Everyone", "S-1-2-0": "Local", "S-1-2-1": "Console Logon",
	"S-1-3-0": "Creator Owner", "S-1-3-1": "Creator Group", "S-1-3-2": "Creator Owner Server", "S-1-3-3": "Creator Group Server", "S-1-3-4": "Owner Rights",
	"S-1-5-1": "Dialup", "S-1-5-2": "Network", "S-1-5-3": "Batch", "S-1-5-4": "Interactive", "S-1-5-6": "Service", "S-1-5-7": "Anonymous Logon",
	"S-1-5-8": "Proxy", "S-1-5-9": "Enterprise Domain Controllers", "S-1-5-10": "Self", "S-1-5-11": "Authenticated Users", "S-1-5-12": "Restricted Code",
	"S-1-5-13": "Terminal Server User", "S-1-5-14": "Remote Interactive Logon", "S-1-5-15": "This Organization", "S-1-5-17": "IUSR",
	"S-1-5-18": "Local System", "S-1-5-19": "Local Service", "S-1-5-20": "Network Service", "S-1-5-1000": "Other Organization",
	"S-1-5-32-544": "Administrators", "S-1-5-32-545": "Users", "S-1-5-32-546": "Guests", "S-1-5-32-547": "Power Users",
	"S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators", "S-1-5-32-550": "Print Operators", "S-1-5-32-551": "Backup Operators",
	"S-1-5-32-552": "Replicator", "S-1-5-32-554": "Pre-Windows 2000 Compatible Access", "S-1-5-32-555": "Remote Desktop Users",
	"S-1-5-32-556": "Network Configuration Operators", "S-1-5-32-557": "Incoming Forest Trust Builders", "S-1-5-32-558": "Performance Monitor Users",
	"S-1-5-32-559": "Performance Log Users", "S-1-5-32-560": "Windows Authorization Access Group", "S-1-5-32-561": "Terminal Server License Servers",
	"S-1-5-32-562": "Distributed COM Users", "S-1-5-32-568": "IIS_IUSRS", "S-1-5-32-569": "Cryptographic Operators", "S-1-5-32-573": "Event Log Readers",
	"S-1-5-32-574": "Certificate Service DCOM Access", "S-1-5-32-575": "RDS Remote Access Servers", "S-1-5-32-576": "RDS Endpoint Servers",
	"S-1-5-32-577": "RDS Management Servers", "S-1-5-32-578": "Hyper-V Administrators", "S-1-5-32-579": "Access Control Assistance Operators",
	"S-1-5-32-580": "Remote Management Users",
	"S-1-5-64-10":  "NTLM Authentication", "S-1-5-64-14": "SChannel Authentication", "S-1-5-64-21": "Digest Authentication",
	"S-1-5-80-0": "All Services", "S-1-5-113": "Local account", "S-1-5-114": "Local account and member of Administrators group",
	"S-1-18-1": "Authentication authority asserted identity", "S-1-18-2": "Service asserted identity",
	"S-1-16-4096": "Low Mandatory Level", "S-1-16-8192": "Medium Mandatory Level", "S-1-16-12288": "High Mandatory Level", "S-1-16-16384": "System Mandatory Level",
}

// 域内预定义 RID（S-1-5-21-<域>-<RID>）。
var domainRIDs = map[uint32]string{
	498: "Enterprise Read-only Domain Controllers", 500: "Administrator", 501: "Guest", 502: "krbtgt", 512: "Domain Admins", 513: "Domain Users",
	514: "Domain Guests", 515: "Domain Computers", 516: "Domain Controllers", 517: "Cert Publishers", 518: "Schema Admins", 519: "Enterprise Admins",
	520: "Group Policy Creator Owners", 521: "Read-only Domain Controllers", 522: "Cloneable Domain Controllers", 525: "Protected Users",
	526: "Key Admins", 527: "Enterprise Key Admins", 553: "RAS and IAS Servers", 571: "Allowed RODC Password Replication Group",
	572: "Denied RODC Password Replication Group",
}

// WellKnownSIDName 返回与域无关的内建主体名称。
func WellKnownSIDName(sid string) (string, bool) {
	n, ok := wellKnownSIDs[sid]
	return n, ok
}

// SplitDomainSID 把 S-1-5-21-a-b-c-RID 拆成域 SID 与 RID；不是域账号 SID 时 ok=false。
func SplitDomainSID(sid string) (domain string, rid uint32, ok bool) {
	if !strings.HasPrefix(sid, "S-1-5-21-") {
		return "", 0, false
	}
	i := strings.LastIndexByte(sid, '-')
	parts := strings.Split(sid, "-")
	if len(parts) != 8 {
		return "", 0, false
	}
	n, err := strconv.ParseUint(sid[i+1:], 10, 32)
	if err != nil {
		return "", 0, false
	}
	return sid[:i], uint32(n), true
}

// DomainRIDName 返回域内预定义 RID 的名称（调用方须确认 SID 属于要解析的那个域）。
func DomainRIDName(rid uint32) (string, bool) {
	n, ok := domainRIDs[rid]
	return n, ok
}

// SIDBinary 把 SID 文本（S-1-…）转成二进制形式（用于 objectSid 过滤器）。
func SIDBinary(sid string) ([]byte, error) {
	parts := strings.Split(sid, "-")
	if len(parts) < 4 || parts[0] != "S" || len(parts)-3 > 15 {
		return nil, fmt.Errorf("secdesc: 非法 SID %q", sid)
	}
	rev, err := strconv.ParseUint(parts[1], 10, 8)
	if err != nil {
		return nil, fmt.Errorf("secdesc: 非法 SID %q", sid)
	}
	auth, err := strconv.ParseUint(parts[2], 10, 48)
	if err != nil {
		return nil, fmt.Errorf("secdesc: 非法 SID %q", sid)
	}
	out := []byte{byte(rev), byte(len(parts) - 3), byte(auth >> 40), byte(auth >> 32), byte(auth >> 24), byte(auth >> 16), byte(auth >> 8), byte(auth)}
	for _, p := range parts[3:] {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("secdesc: 非法 SID %q", sid)
		}
		out = binary.LittleEndian.AppendUint32(out, uint32(n))
	}
	return out, nil
}

// GUIDBinary 把标准文本 GUID 转成 AD 里的二进制形式（前三段小端），用于 schemaIDGUID 等过滤器。
func GUIDBinary(guid string) ([]byte, error) {
	h := strings.ReplaceAll(guid, "-", "")
	if len(h) != 32 {
		return nil, fmt.Errorf("secdesc: 非法 GUID %q", guid)
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil, fmt.Errorf("secdesc: 非法 GUID %q", guid)
	}
	b[0], b[1], b[2], b[3] = b[3], b[2], b[1], b[0]
	b[4], b[5] = b[5], b[4]
	b[6], b[7] = b[7], b[6]
	return b, nil
}
