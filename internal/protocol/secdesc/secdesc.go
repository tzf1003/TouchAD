// Package secdesc 解析 Windows/AD 的自相对安全描述符（nTSecurityDescriptor 的二进制形式，MS-DTYP §2.4.6）：
// 所有者、主组、DACL 里的 ACE（含对象型 ACE 的权限 GUID 与继承对象类 GUID）、控制位，并输出 SDDL。
//
// 本包是纯函数、无 I/O，也不依赖业务/存储（protocol/* 的分层要求）。只读：不生成也不修改描述符。
// SACL 不解析：读取时不请求 SACL（不需要 SeSecurityPrivilege），即使服务器返回了也只记「存在」。
package secdesc

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/tzf1003/touchad/internal/protocol/adattr"
)

// 上限：防止畸形/恶意数据拖垮内存（AD 的 SD 上限为 64 KiB，ACE 数远小于此）。
const (
	MaxSDSize   = 1 << 20
	MaxACECount = 32768
)

// SD 控制位（MS-DTYP §2.4.6）。
const (
	CtlOwnerDefaulted = 0x0001
	CtlGroupDefaulted = 0x0002
	CtlDACLPresent    = 0x0004
	CtlDACLDefaulted  = 0x0008
	CtlSACLPresent    = 0x0010
	CtlDACLAutoInhReq = 0x0100
	CtlDACLAutoInh    = 0x0400
	CtlDACLProtected  = 0x1000
	CtlSelfRelative   = 0x8000
)

// ACE 类型（MS-DTYP §2.4.4.1）。
const (
	AceAccessAllowed               = 0x00
	AceAccessDenied                = 0x01
	AceSystemAudit                 = 0x02
	AceAccessAllowedObject         = 0x05
	AceAccessDeniedObject          = 0x06
	AceAccessAllowedCallback       = 0x09
	AceAccessDeniedCallback        = 0x0A
	AceAccessAllowedCallbackObject = 0x0B
	AceAccessDeniedCallbackObject  = 0x0C
)

// ACE 标志。
const (
	FlagObjectInherit      = 0x01
	FlagContainerInherit   = 0x02
	FlagNoPropagateInherit = 0x04
	FlagInheritOnly        = 0x08
	FlagInherited          = 0x10
)

// 对象型 ACE 的 Flags：哪些 GUID 存在。
const (
	objTypePresent    = 0x1
	inhObjTypePresent = 0x2
)

// ACE 是 DACL 里的一条访问控制项。GUID 为小写标准文本，空串表示不存在。
type ACE struct {
	Type                uint8  `json:"type"`
	TypeName            string `json:"typeName"` // Allow / Deny / Allow (object) / Deny (object) / … / Unknown(0xNN)
	Allow               bool   `json:"allow"`    // 允许类；false 为拒绝类（含未知类型）
	Flags               uint8  `json:"flags"`
	Mask                uint32 `json:"mask"`
	SID                 string `json:"sid"`
	ObjectType          string `json:"objectType,omitempty"`
	InheritedObjectType string `json:"inheritedObjectType,omitempty"`
	Callback            bool   `json:"callback,omitempty"` // 条件 ACE：本包不求值条件表达式
}

// Inherited 报告该 ACE 是否从父对象继承而来。
func (a ACE) Inherited() bool { return a.Flags&FlagInherited != 0 }

// InheritOnly 报告该 ACE 是否只用于继承（对本对象不生效）。
func (a ACE) InheritOnly() bool { return a.Flags&FlagInheritOnly != 0 }

// SD 是解析后的安全描述符。
type SD struct {
	Control     uint16 `json:"control"`
	Owner       string `json:"owner,omitempty"` // SID 文本；缺省为空
	Group       string `json:"group,omitempty"`
	DACLPresent bool   `json:"daclPresent"`
	// NullDACL：DACL 存在标志置位但没有 DACL（NULL DACL）——任何人都有完全访问；与「空 DACL（无 ACE，拒绝所有人）」不同。
	NullDACL    bool  `json:"nullDacl,omitempty"`
	SACLPresent bool  `json:"saclPresent"` // 仅表示存在；内容不解析
	ACEs        []ACE `json:"aces"`
	ACETotal    int   `json:"aceTotal"` // DACL 里 ACE 的总数（可能大于 len(ACEs)：超过 MaxACECount 时截断）
}

// DACLProtected 报告是否阻止继承父对象的权限。
func (s *SD) DACLProtected() bool { return s.Control&CtlDACLProtected != 0 }

// DACLAutoInherited 报告 DACL 是否已被自动继承机制处理过。
func (s *SD) DACLAutoInherited() bool { return s.Control&CtlDACLAutoInh != 0 }

// Parse 解析自相对安全描述符。数据被截断、偏移越界或结构自相矛盾时返回错误，不 panic。
func Parse(b []byte) (*SD, error) {
	if len(b) < 20 {
		return nil, fmt.Errorf("secdesc: 描述符过短（%d 字节）", len(b))
	}
	if len(b) > MaxSDSize {
		return nil, fmt.Errorf("secdesc: 描述符过大（%d 字节）", len(b))
	}
	if b[0] != 1 {
		return nil, fmt.Errorf("secdesc: 不支持的描述符版本 %d", b[0])
	}
	sd := &SD{Control: binary.LittleEndian.Uint16(b[2:4])}
	if sd.Control&CtlSelfRelative == 0 {
		return nil, fmt.Errorf("secdesc: 不是自相对描述符（控制位 0x%04x）", sd.Control)
	}
	offOwner := binary.LittleEndian.Uint32(b[4:8])
	offGroup := binary.LittleEndian.Uint32(b[8:12])
	offSACL := binary.LittleEndian.Uint32(b[12:16])
	offDACL := binary.LittleEndian.Uint32(b[16:20])
	var err error
	if offOwner != 0 {
		if sd.Owner, _, err = readSID(b, int(offOwner)); err != nil {
			return nil, fmt.Errorf("secdesc: 所有者：%w", err)
		}
	}
	if offGroup != 0 {
		if sd.Group, _, err = readSID(b, int(offGroup)); err != nil {
			return nil, fmt.Errorf("secdesc: 主组：%w", err)
		}
	}
	sd.SACLPresent = sd.Control&CtlSACLPresent != 0 && offSACL != 0
	if sd.Control&CtlDACLPresent != 0 && offDACL == 0 {
		sd.DACLPresent, sd.NullDACL = true, true
	}
	if sd.Control&CtlDACLPresent != 0 && offDACL != 0 {
		sd.DACLPresent = true
		if err := parseDACL(b, int(offDACL), sd); err != nil {
			return nil, err
		}
	}
	return sd, nil
}

func parseDACL(b []byte, off int, sd *SD) error {
	if off < 20 || off+8 > len(b) {
		return fmt.Errorf("secdesc: DACL 偏移 %d 越界", off)
	}
	aclSize := int(binary.LittleEndian.Uint16(b[off+2 : off+4]))
	count := int(binary.LittleEndian.Uint16(b[off+4 : off+6]))
	end := off + aclSize
	if aclSize < 8 || end > len(b) {
		return fmt.Errorf("secdesc: DACL 大小 %d 与描述符长度 %d 不符", aclSize, len(b))
	}
	sd.ACETotal = count
	p := off + 8
	for i := 0; i < count; i++ {
		if p+8 > end {
			return fmt.Errorf("secdesc: 第 %d 条 ACE 超出 DACL 范围", i+1)
		}
		typ, flags := b[p], b[p+1]
		size := int(binary.LittleEndian.Uint16(b[p+2 : p+4]))
		if size < 8 || p+size > end {
			return fmt.Errorf("secdesc: 第 %d 条 ACE 长度 %d 非法", i+1, size)
		}
		ace, err := parseACE(typ, flags, b[p+4:p+size])
		if err != nil {
			return fmt.Errorf("secdesc: 第 %d 条 ACE：%w", i+1, err)
		}
		if len(sd.ACEs) < MaxACECount {
			sd.ACEs = append(sd.ACEs, ace)
		}
		p += size
	}
	return nil
}

// parseACE 解析 ACE 头之后的部分（掩码起）。
func parseACE(typ, flags uint8, body []byte) (ACE, error) {
	if len(body) < 4 {
		return ACE{}, fmt.Errorf("ACE 过短")
	}
	a := ACE{Type: typ, Flags: flags, Mask: binary.LittleEndian.Uint32(body[:4])}
	rest := body[4:]
	switch typ {
	case AceAccessAllowed, AceAccessDenied, AceSystemAudit:
	case AceAccessAllowedCallback, AceAccessDeniedCallback:
		a.Callback = true
	case AceAccessAllowedObject, AceAccessDeniedObject, AceAccessAllowedCallbackObject, AceAccessDeniedCallbackObject:
		a.Callback = typ >= AceAccessAllowedCallbackObject
		if len(rest) < 4 {
			return ACE{}, fmt.Errorf("对象型 ACE 缺少标志")
		}
		of := binary.LittleEndian.Uint32(rest[:4])
		rest = rest[4:]
		read := func(bit uint32) (string, error) {
			if of&bit == 0 {
				return "", nil
			}
			if len(rest) < 16 {
				return "", fmt.Errorf("对象型 ACE 的 GUID 被截断")
			}
			g, err := adattr.GUIDString(rest[:16])
			rest = rest[16:]
			return g, err
		}
		var err error
		if a.ObjectType, err = read(objTypePresent); err != nil {
			return ACE{}, err
		}
		if a.InheritedObjectType, err = read(inhObjTypePresent); err != nil {
			return ACE{}, err
		}
	default:
		// 未知类型：保留头部信息，SID 尝试解析（多数 ACE 都是「掩码 + SID」）。
	}
	sid, _, err := readSID(rest, 0)
	if err != nil {
		if isKnownType(typ) {
			return ACE{}, err
		}
		sid = ""
	}
	a.SID = sid
	a.TypeName, a.Allow = typeInfo(typ)
	return a, nil
}

func isKnownType(t uint8) bool {
	switch t {
	case AceAccessAllowed, AceAccessDenied, AceSystemAudit, AceAccessAllowedObject, AceAccessDeniedObject,
		AceAccessAllowedCallback, AceAccessDeniedCallback, AceAccessAllowedCallbackObject, AceAccessDeniedCallbackObject:
		return true
	}
	return false
}

func typeInfo(t uint8) (string, bool) {
	switch t {
	case AceAccessAllowed:
		return "Allow", true
	case AceAccessDenied:
		return "Deny", false
	case AceSystemAudit:
		return "Audit", false
	case AceAccessAllowedObject:
		return "Allow (object)", true
	case AceAccessDeniedObject:
		return "Deny (object)", false
	case AceAccessAllowedCallback:
		return "Allow (callback)", true
	case AceAccessDeniedCallback:
		return "Deny (callback)", false
	case AceAccessAllowedCallbackObject:
		return "Allow (callback object)", true
	case AceAccessDeniedCallbackObject:
		return "Deny (callback object)", false
	}
	return fmt.Sprintf("Unknown(0x%02x)", t), false
}

// readSID 从 b[off:] 读一个 SID，返回文本与占用字节数。
func readSID(b []byte, off int) (string, int, error) {
	if off < 0 || off+8 > len(b) {
		return "", 0, fmt.Errorf("SID 偏移 %d 越界", off)
	}
	n := 8 + 4*int(b[off+1])
	if off+n > len(b) {
		return "", 0, fmt.Errorf("SID 被截断")
	}
	s, err := adattr.SIDString(b[off : off+n])
	return s, n, err
}

// SDDL 输出 SDDL 文本（O:G:D:）。SACL 不输出。SID 尽量用 SDDL 的两字母别名（BA、SY、WD…），其余用 S-1-… 形式；
// 域相对的别名（DA、DU…）需要域 SID，这里一律用完整 SID，保证输出可被任何解析器无歧义读回。
func (s *SD) SDDL() string { return s.SDDLFor("") }

// SDDLFor 与 SDDL 相同，但给出域 SID（S-1-5-21-a-b-c）时，该域的 DA、DU、EA 等域相对别名也用两字母形式输出，
// 与 Windows/Samba 工具的输出一致，便于对照。
func (s *SD) SDDLFor(domainSID string) string {
	var sb strings.Builder
	if s.Owner != "" {
		sb.WriteString("O:" + sddlSIDIn(s.Owner, domainSID))
	}
	if s.Group != "" {
		sb.WriteString("G:" + sddlSIDIn(s.Group, domainSID))
	}
	if s.DACLPresent {
		sb.WriteString("D:")
		if s.DACLProtected() {
			sb.WriteString("P")
		}
		if s.Control&CtlDACLAutoInhReq != 0 {
			sb.WriteString("AR")
		}
		if s.DACLAutoInherited() {
			sb.WriteString("AI")
		}
		for _, a := range s.ACEs {
			sb.WriteString(a.sddl(domainSID))
		}
	}
	return sb.String()
}

var sddlTypes = map[uint8]string{
	AceAccessAllowed: "A", AceAccessDenied: "D", AceSystemAudit: "AU", AceAccessAllowedObject: "OA", AceAccessDeniedObject: "OD",
	AceAccessAllowedCallback: "XA", AceAccessDeniedCallback: "XD", AceAccessAllowedCallbackObject: "ZA",
}

// SDDL 输出单条 ACE：(类型;标志;权限;对象类型;继承对象类型;SID)。
func (a ACE) SDDL() string { return a.sddl("") }

func (a ACE) sddl(domainSID string) string {
	t, ok := sddlTypes[a.Type]
	if !ok {
		t = fmt.Sprintf("0x%x", a.Type)
	}
	return fmt.Sprintf("(%s;%s;%s;%s;%s;%s)", t, aceFlagsSDDL(a.Flags), maskSDDL(a.Mask), a.ObjectType, a.InheritedObjectType, sddlSIDIn(a.SID, domainSID))
}

func aceFlagsSDDL(f uint8) string {
	var sb strings.Builder
	for _, x := range []struct {
		bit uint8
		s   string
	}{{FlagObjectInherit, "OI"}, {FlagContainerInherit, "CI"}, {FlagNoPropagateInherit, "NP"}, {FlagInheritOnly, "IO"}, {FlagInherited, "ID"}} {
		if f&x.bit != 0 {
			sb.WriteString(x.s)
		}
	}
	return sb.String()
}

// ACEFlagNames 返回已置位的 ACE 标志名（供界面展示）。
func ACEFlagNames(f uint8) []string {
	var out []string
	for _, x := range []struct {
		bit  uint8
		name string
	}{{FlagObjectInherit, "OBJECT_INHERIT"}, {FlagContainerInherit, "CONTAINER_INHERIT"}, {FlagNoPropagateInherit, "NO_PROPAGATE_INHERIT"},
		{FlagInheritOnly, "INHERIT_ONLY"}, {FlagInherited, "INHERITED"}} {
		if f&x.bit != 0 {
			out = append(out, x.name)
		}
	}
	return out
}

// Right 是访问掩码里的一位。
type Right struct {
	Name string `json:"name"`
	Code string `json:"code"` // SDDL 两字母代码
	Mask uint32 `json:"mask"`
}

// 访问掩码里的位（AD 对象权限，MS-ADTS §5.1.3.2 与 MS-DTYP §2.4.3）。
var rightBits = []Right{
	{"GENERIC_READ", "GR", 0x80000000}, {"GENERIC_WRITE", "GW", 0x40000000}, {"GENERIC_EXECUTE", "GX", 0x20000000}, {"GENERIC_ALL", "GA", 0x10000000},
	{"ACCESS_SYSTEM_SECURITY", "", 0x01000000},
	{"SYNCHRONIZE", "", 0x00100000}, {"WRITE_OWNER", "WO", 0x00080000}, {"WRITE_DAC", "WD", 0x00040000}, {"READ_CONTROL", "RC", 0x00020000}, {"DELETE", "SD", 0x00010000},
	{"DS_CONTROL_ACCESS", "CR", 0x100}, {"DS_LIST_OBJECT", "LO", 0x80}, {"DS_DELETE_TREE", "DT", 0x40}, {"DS_WRITE_PROP", "WP", 0x20},
	{"DS_READ_PROP", "RP", 0x10}, {"DS_SELF", "SW", 0x8}, {"DS_LIST_CONTENTS", "LC", 0x4}, {"DS_DELETE_CHILD", "DC", 0x2}, {"DS_CREATE_CHILD", "CC", 0x1},
}

// Rights 把访问掩码拆成已置位的权限位，按位从高到低排列。
func Rights(mask uint32) []Right {
	var out []Right
	for _, r := range rightBits {
		if mask&r.Mask != 0 {
			out = append(out, r)
		}
	}
	return out
}

func maskSDDL(m uint32) string {
	var sb strings.Builder
	rest := m
	// SDDL 惯例（Windows 与 Samba 一致）：从低位到高位。
	for i := len(rightBits) - 1; i >= 0; i-- {
		if r := rightBits[i]; m&r.Mask != 0 && r.Code != "" {
			sb.WriteString(r.Code)
			rest &^= r.Mask
		}
	}
	if rest != 0 {
		// 有位没有两字母代码（SYNCHRONIZE、ACCESS_SYSTEM_SECURITY）：整体写成十六进制，避免丢信息。
		return fmt.Sprintf("0x%x", m)
	}
	return sb.String()
}

// SDDL 的 SID 别名（MS-DTYP §2.5.1.1 里不依赖域 SID 的那些）。
var sddlSIDAliases = map[string]string{
	"S-1-1-0": "WD", "S-1-3-0": "CO", "S-1-3-1": "CG", "S-1-5-4": "IU", "S-1-5-6": "SU", "S-1-5-7": "AN", "S-1-5-9": "ED", "S-1-5-10": "PS",
	"S-1-5-11": "AU", "S-1-5-12": "RC", "S-1-5-18": "SY", "S-1-5-19": "LS", "S-1-5-20": "NS", "S-1-5-32-544": "BA", "S-1-5-32-545": "BU",
	"S-1-5-32-546": "BG", "S-1-5-32-547": "PU", "S-1-5-32-548": "AO", "S-1-5-32-549": "SO", "S-1-5-32-550": "PO", "S-1-5-32-551": "BO",
	"S-1-5-32-552": "RE", "S-1-5-32-554": "RU", "S-1-5-32-555": "RD", "S-1-5-32-573": "ER", "S-1-5-32-556": "NO", "S-1-5-2": "NU", "S-1-5-3": "BT", "S-1-5-1": "",
}

func sddlSID(sid string) string {
	if a := sddlSIDAliases[sid]; a != "" {
		return a
	}
	return sid
}

// 域相对 RID 的 SDDL 别名。
var sddlDomainRIDAliases = map[uint32]string{
	498: "RO", 512: "DA", 513: "DU", 514: "DG", 515: "DC", 516: "DD", 517: "CA", 518: "SA", 519: "EA", 520: "PA", 522: "CN", 526: "KA", 527: "EK", 553: "RS",
}

func sddlSIDIn(sid, domainSID string) string {
	if domainSID != "" {
		if d, rid, ok := SplitDomainSID(sid); ok && d == domainSID {
			if a := sddlDomainRIDAliases[rid]; a != "" {
				return a
			}
		}
	}
	return sddlSID(sid)
}
