package directory

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// 类型化对象管理（#18）：用户 / 计算机 / 组 / OU。
//
// 这一层只是目录读写服务之上的「按类型的视图与常用操作」：读取走 Search/ReadEntry（同一套 Guard 与敏感属性屏蔽），
// 写入一律经 ModifyEntry/AddEntry/MoveEntry/DeleteEntry/ResetPassword 等 Guard + 两段式审计路径，不另起写入通道。
// 计算机页面里的记录是目录里的计算机账户（LDAP 对象），不是在线设备：这里不做任何连通性探测，
// lastLogonTimestamp 只在约 14 天内同步一次，不能当「在线」用。

// Kind 是对象的管理类型。
type Kind string

// 对象类型。
const (
	KindUser     Kind = "user"
	KindComputer Kind = "computer"
	KindGroup    Kind = "group"
	KindOU       Kind = "ou"
	KindOther    Kind = "other"
)

// 账户状态筛选（用户/计算机）。
const (
	StatusAny      = ""
	StatusEnabled  = "enabled"
	StatusDisabled = "disabled"
	StatusLocked   = "locked"
)

// 类型化管理的错误码。
const (
	CodeKindMismatch  = "directory.kind_mismatch"  // 对象不是调用方声明的类型
	CodeMemberExists  = "directory.member_exists"  // 要加入的成员里有已经在组里的
	CodeMemberMissing = "directory.member_missing" // 要移出的成员里有不在组里的
	CodeProtected     = "directory.object_protected"
)

// uacDisabled 是 userAccountControl 的 ACCOUNTDISABLE 位；uacPasswdNotReq 是 PASSWD_NOTREQD。
const (
	uacDisabled     uint32 = 0x2
	uacPasswdNotReq uint32 = 0x20
	uacLockout      uint32 = 0x10 // msDS-User-Account-Control-Computed 里的 UF_LOCKOUT
	uacDontExpire   uint32 = 0x10000
)

// 组类型位（groupType）。
const (
	GroupGlobal      int32 = 0x2
	GroupDomainLocal int32 = 0x4
	GroupUniversal   int32 = 0x8
	GroupSecurity    int32 = -0x80000000
)

// ListRequest 是一次类型化列表查询。Cursor 非空表示继续上一页。
type ListRequest struct {
	DomainID string `json:"domainId"`
	Kind     Kind   `json:"kind"`
	BaseDN   string `json:"baseDn"`   // 空 = 默认命名上下文
	OneLevel bool   `json:"oneLevel"` // 只列直接子级（OU 树逐层展开用）
	Query    string `json:"query"`    // 名称/账号名/显示名/邮箱/描述等的子串匹配
	Status   string `json:"status"`   // 用户/计算机：enabled|disabled|locked
	OS       string `json:"os"`       // 计算机：operatingSystem 子串
	Scope    string `json:"scope"`    // 组：global|domainLocal|universal
	Security string `json:"security"` // 组：security|distribution
	MemberOf string `json:"memberOf"` // 用户/计算机/组：直接属于该组 DN
	Nested   bool   `json:"nested"`   // 与 MemberOf 合用：含嵌套（LDAP_MATCHING_RULE_IN_CHAIN）
	PageSize int    `json:"pageSize"`
	Max      int    `json:"maxResults"`
	Cursor   string `json:"cursor"`
}

// Object 是列表与详情共用的类型化对象摘要。时间字段是 RFC3339（UTC），空串表示「从未/永不/未设置」。
type DirObject struct {
	DN          string `json:"dn"`
	Kind        Kind   `json:"kind"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	SAM         string `json:"samAccountName,omitempty"`
	SID         string `json:"sid,omitempty"`
	Parent      string `json:"parentDn"`
	WhenCreated string `json:"whenCreated,omitempty"`
	WhenChanged string `json:"whenChanged,omitempty"`
	USNChanged  string `json:"usnChanged,omitempty"`
	AdminCount  bool   `json:"adminCount,omitempty"`
	Protected   bool   `json:"protected,omitempty"` // systemFlags 禁止删除（系统对象）
	ManagedBy   string `json:"managedBy,omitempty"`

	// 用户
	DisplayName string `json:"displayName,omitempty"`
	GivenName   string `json:"givenName,omitempty"`
	Surname     string `json:"surname,omitempty"`
	UPN         string `json:"userPrincipalName,omitempty"`
	Mail        string `json:"mail,omitempty"`
	Title       string `json:"title,omitempty"`
	Department  string `json:"department,omitempty"`
	Company     string `json:"company,omitempty"`
	Phone       string `json:"telephoneNumber,omitempty"`
	Office      string `json:"office,omitempty"`
	Manager     string `json:"manager,omitempty"`

	// 用户/计算机账户
	Enabled         bool   `json:"enabled"`
	Locked          bool   `json:"locked"`
	UAC             uint32 `json:"userAccountControl,omitempty"`
	PwdNeverExpires bool   `json:"passwordNeverExpires,omitempty"`
	PwdLastSet      string `json:"passwordLastSet,omitempty"`
	MustChangePwd   bool   `json:"mustChangePassword,omitempty"`
	LastLogon       string `json:"lastLogonTimestamp,omitempty"`
	AccountExpires  string `json:"accountExpires,omitempty"`
	PrimaryGroupID  string `json:"primaryGroupId,omitempty"`

	// 计算机（目录里的计算机账户，不是在线设备）
	DNSHostName string `json:"dnsHostName,omitempty"`
	OS          string `json:"operatingSystem,omitempty"`
	OSVersion   string `json:"operatingSystemVersion,omitempty"`
	Location    string `json:"location,omitempty"`
	IsDC        bool   `json:"isDomainController,omitempty"`

	// 组
	GroupScope string `json:"groupScope,omitempty"` // global|domainLocal|universal
	Security   bool   `json:"security,omitempty"`   // 安全组（false = 通讯组）
	Info       string `json:"info,omitempty"`
}

// ObjectPage 是一页列表结果。
type ObjectPage struct {
	Objects   []DirObject `json:"objects"`
	Cursor    string      `json:"cursor,omitempty"`
	Done      bool        `json:"done"`
	Truncated bool        `json:"truncated,omitempty"`
	Reason    string      `json:"truncatedReason,omitempty"`
	Returned  int         `json:"returned"`
	ElapsedMs int64       `json:"elapsedMs"`
	BaseDN    string      `json:"baseDn"`
	Filter    string      `json:"filter"` // 实际使用的 LDAP 过滤器（便于与 samba-tool/ldapsearch 对照）
}

// ObjectDetail 是详情：摘要 + 成员关系。成员列表最多 MaxValuesPerAttr 个，超出置 *Truncated。
type ObjectDetail struct {
	DirObject
	MemberOf         []string `json:"memberOf"`
	MemberOfTruncate bool     `json:"memberOfTruncated,omitempty"`
	Members          []string `json:"members,omitempty"`
	MembersTruncated bool     `json:"membersTruncated,omitempty"`
	MemberCount      int      `json:"memberCount"`
	ChildCount       int      `json:"childCount,omitempty"` // OU：直接子对象数（读取失败为 0）
	Masked           []string `json:"maskedAttributes,omitempty"`
}

var commonObjectAttrs = []string{"objectClass", "name", "description", "sAMAccountName", "objectSid", "whenCreated", "whenChanged", "uSNChanged", "adminCount", "systemFlags", "managedBy"}

var userObjectAttrs = []string{"displayName", "givenName", "sn", "userPrincipalName", "mail", "title", "department", "company", "telephoneNumber", "physicalDeliveryOfficeName", "manager",
	"userAccountControl", "msDS-User-Account-Control-Computed", "lockoutTime", "pwdLastSet", "lastLogonTimestamp", "accountExpires", "primaryGroupID"}

var computerObjectAttrs = []string{"dNSHostName", "operatingSystem", "operatingSystemVersion", "location", "userAccountControl", "msDS-User-Account-Control-Computed", "lockoutTime", "pwdLastSet", "lastLogonTimestamp", "primaryGroupID"}

var groupObjectAttrs = []string{"groupType", "mail", "info"}

func listAttrs(k Kind) []string {
	out := append([]string{}, commonObjectAttrs...)
	switch k {
	case KindUser:
		out = append(out, userObjectAttrs...)
	case KindComputer:
		out = append(out, computerObjectAttrs...)
	case KindGroup:
		out = append(out, groupObjectAttrs...)
	}
	return out
}

// escapeFilter 按 RFC 4515 转义过滤器里的断言值。
func escapeFilter(v string) string {
	var b strings.Builder
	for _, r := range v {
		switch r {
		case '\\':
			b.WriteString(`\5c`)
		case '*':
			b.WriteString(`\2a`)
		case '(':
			b.WriteString(`\28`)
		case ')':
			b.WriteString(`\29`)
		case 0:
			b.WriteString(`\00`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func kindFilter(k Kind) (string, error) {
	switch k {
	case KindUser:
		return "(&(objectCategory=person)(objectClass=user))", nil
	case KindComputer:
		return "(objectClass=computer)", nil
	case KindGroup:
		return "(objectClass=group)", nil
	case KindOU:
		return "(objectClass=organizationalUnit)", nil
	}
	return "", errs.New(errs.CodeInvalidArgument, "未知的对象类型："+string(k))
}

func queryFields(k Kind) []string {
	switch k {
	case KindUser:
		return []string{"name", "sAMAccountName", "displayName", "userPrincipalName", "mail", "description", "givenName", "sn"}
	case KindComputer:
		return []string{"name", "sAMAccountName", "dNSHostName", "description", "operatingSystem"}
	case KindGroup:
		return []string{"name", "sAMAccountName", "description", "mail"}
	}
	return []string{"name", "description"}
}

// BuildFilter 生成类型化列表的 LDAP 过滤器（导出供测试与「与 samba-tool 对照」使用）。
func BuildFilter(in ListRequest) (string, error) {
	base, err := kindFilter(in.Kind)
	if err != nil {
		return "", err
	}
	parts := []string{base}
	if q := strings.TrimSpace(in.Query); q != "" {
		var alt strings.Builder
		for _, f := range queryFields(in.Kind) {
			alt.WriteString("(" + f + "=*" + escapeFilter(q) + "*)")
		}
		parts = append(parts, "(|"+alt.String()+")")
	}
	if in.Kind == KindUser || in.Kind == KindComputer {
		switch in.Status {
		case StatusAny:
		case StatusEnabled:
			parts = append(parts, "(!(userAccountControl:1.2.840.113556.1.4.803:=2))")
		case StatusDisabled:
			parts = append(parts, "(userAccountControl:1.2.840.113556.1.4.803:=2)")
		case StatusLocked:
			parts = append(parts, "(lockoutTime>=1)")
		default:
			return "", errs.New(errs.CodeInvalidArgument, "未知的状态筛选："+in.Status)
		}
	}
	if in.Kind == KindComputer {
		if os := strings.TrimSpace(in.OS); os != "" {
			parts = append(parts, "(operatingSystem=*"+escapeFilter(os)+"*)")
		}
	}
	if in.Kind == KindGroup {
		switch in.Scope {
		case "":
		case "global":
			parts = append(parts, "(groupType:1.2.840.113556.1.4.803:=2)")
		case "domainLocal":
			parts = append(parts, "(groupType:1.2.840.113556.1.4.803:=4)")
		case "universal":
			parts = append(parts, "(groupType:1.2.840.113556.1.4.803:=8)")
		default:
			return "", errs.New(errs.CodeInvalidArgument, "未知的组作用域："+in.Scope)
		}
		switch in.Security {
		case "":
		case "security":
			parts = append(parts, "(groupType:1.2.840.113556.1.4.803:=2147483648)")
		case "distribution":
			parts = append(parts, "(!(groupType:1.2.840.113556.1.4.803:=2147483648))")
		default:
			return "", errs.New(errs.CodeInvalidArgument, "未知的组类别："+in.Security)
		}
	}
	if m := strings.TrimSpace(in.MemberOf); m != "" && in.Kind != KindOU {
		if _, err := ldapx.NormalizeDN(m); err != nil {
			return "", errs.Wrap(errs.CodeInvalidArgument, "memberOf 的 DN 格式不正确", err)
		}
		if in.Nested {
			parts = append(parts, "(memberOf:1.2.840.113556.1.4.1941:="+escapeFilter(m)+")")
		} else {
			parts = append(parts, "(memberOf="+escapeFilter(m)+")")
		}
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	return "(&" + strings.Join(parts, "") + ")", nil
}

// ListObjects 按类型列出对象（分页、筛选）。读取走 Search，权限、审计与敏感属性屏蔽与目录浏览器一致。
func (s *Service) ListObjects(ctx context.Context, actor access.Actor, in ListRequest) (ObjectPage, error) {
	if in.Cursor != "" {
		p, err := s.Search(ctx, actor, SearchRequest{DomainID: in.DomainID, Cursor: in.Cursor, PageSize: in.PageSize})
		if err != nil {
			return ObjectPage{}, err
		}
		return objectPage(p, in.Kind, ""), nil
	}
	filter, err := BuildFilter(in)
	if err != nil {
		return ObjectPage{}, err
	}
	scope := ScopeSub
	if in.OneLevel {
		scope = ScopeOne
	}
	p, err := s.Search(ctx, actor, SearchRequest{DomainID: in.DomainID, BaseDN: in.BaseDN, Scope: scope, Filter: filter,
		Attributes: listAttrs(in.Kind), PageSize: in.PageSize, MaxResults: in.Max})
	if err != nil {
		return ObjectPage{}, err
	}
	return objectPage(p, in.Kind, filter), nil
}

func objectPage(p Page, k Kind, filter string) ObjectPage {
	out := ObjectPage{Cursor: p.Cursor, Done: p.Done, Truncated: p.Truncated, Reason: p.Reason, Returned: p.Returned, ElapsedMs: p.ElapsedMs, BaseDN: p.BaseDN, Filter: filter, Objects: make([]DirObject, 0, len(p.Entries))}
	for _, e := range p.Entries {
		o := ObjectOf(e)
		if k != "" && o.Kind == KindOther {
			o.Kind = k
		}
		out.Objects = append(out.Objects, o)
	}
	return out
}

// GetObject 读取一个对象的详情（含 memberOf、组成员）。kind 非空时校验对象确实是该类型。
func (s *Service) GetObject(ctx context.Context, actor access.Actor, domainID, dn string, kind Kind) (ObjectDetail, error) {
	attrs := append(listAttrs(KindUser), listAttrs(KindComputer)...)
	attrs = append(attrs, groupObjectAttrs...)
	attrs = append(attrs, "memberOf", "member")
	r, err := s.ReadEntry(ctx, actor, domainID, dn, attrs)
	if err != nil {
		return ObjectDetail{}, err
	}
	if r.Entry.DN == "" {
		return ObjectDetail{}, errs.New(errs.CodeNotFound, "对象不存在，或当前账号看不到它")
	}
	o := ObjectOf(r.Entry)
	if kind != "" && o.Kind != kind {
		return ObjectDetail{}, errs.New(CodeKindMismatch, "该对象不是所选的类型")
	}
	d := ObjectDetail{DirObject: o, MemberOf: []string{}}
	for _, a := range r.Entry.Attributes {
		if a.Masked {
			d.Masked = append(d.Masked, a.Name)
		}
		switch strings.ToLower(a.Name) {
		case "memberof":
			d.MemberOf, d.MemberOfTruncate = valuesOf(a), a.Truncated
		case "member":
			d.Members, d.MembersTruncated, d.MemberCount = valuesOf(a), a.Truncated, a.Count
		}
	}
	sort.Strings(d.MemberOf)
	sort.Strings(d.Members)
	if o.Kind == KindOU {
		s.fillChildCount(ctx, actor, domainID, dn, &d)
	}
	return d, nil
}

func (s *Service) fillChildCount(ctx context.Context, actor access.Actor, domainID, dn string, d *ObjectDetail) {
	p, err := s.Search(ctx, actor, SearchRequest{DomainID: domainID, BaseDN: dn, Scope: ScopeOne, Filter: "(objectClass=*)", Attributes: []string{"1.1"}, PageSize: MaxPageSize, MaxResults: 1000})
	if err != nil {
		return
	}
	d.ChildCount = p.Returned
}

func valuesOf(a Attr) []string {
	out := make([]string, 0, len(a.Values))
	for _, v := range a.Values {
		out = append(out, v.Raw)
	}
	return out
}

// ObjectOf 把目录条目转成类型化摘要。
func ObjectOf(e Entry) DirObject {
	get := func(name string) string {
		for _, a := range e.Attributes {
			if strings.EqualFold(a.Name, name) && len(a.Values) > 0 && !a.Masked {
				return a.Values[0].Raw
			}
		}
		return ""
	}
	classes := map[string]bool{}
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, "objectClass") {
			for _, v := range a.Values {
				classes[strings.ToLower(v.Raw)] = true
			}
		}
	}
	o := DirObject{DN: e.DN, Kind: KindOther}
	switch {
	case classes["computer"]:
		o.Kind = KindComputer
	case classes["user"] || classes["inetorgperson"]:
		o.Kind = KindUser
	case classes["group"]:
		o.Kind = KindGroup
	case classes["organizationalunit"]:
		o.Kind = KindOU
	}
	o.Parent = parentOf(e.DN)
	o.Name = get("name")
	if o.Name == "" {
		o.Name, _ = ldapx.FirstRDN(e.DN)
	}
	o.Description = get("description")
	o.SAM = get("sAMAccountName")
	o.SID = sidOf(e)
	o.WhenCreated = timeOf(get("whenCreated"))
	o.WhenChanged = timeOf(get("whenChanged"))
	o.USNChanged = get("uSNChanged")
	o.AdminCount = get("adminCount") == "1"
	o.ManagedBy = get("managedBy")
	if n, err := strconv.ParseInt(get("systemFlags"), 10, 64); err == nil {
		o.Protected = uint32(n)&sysFlagDisallowDelete != 0
	}
	switch o.Kind {
	case KindUser:
		o.DisplayName, o.GivenName, o.Surname = get("displayName"), get("givenName"), get("sn")
		o.UPN, o.Mail, o.Title, o.Department, o.Company = get("userPrincipalName"), get("mail"), get("title"), get("department"), get("company")
		o.Phone, o.Office, o.Manager = get("telephoneNumber"), get("physicalDeliveryOfficeName"), get("manager")
		fillAccount(&o, get)
	case KindComputer:
		o.DNSHostName, o.OS, o.OSVersion, o.Location = get("dNSHostName"), get("operatingSystem"), get("operatingSystemVersion"), get("location")
		fillAccount(&o, get)
		o.IsDC = o.UAC&uacDomainController != 0
	case KindGroup:
		o.Mail, o.Info = get("mail"), get("info")
		if n, err := strconv.ParseInt(get("groupType"), 10, 64); err == nil {
			t := int32(n)
			o.Security = t&GroupSecurity != 0
			switch {
			case t&GroupGlobal != 0:
				o.GroupScope = "global"
			case t&GroupDomainLocal != 0:
				o.GroupScope = "domainLocal"
			case t&GroupUniversal != 0:
				o.GroupScope = "universal"
			}
		}
	}
	return o
}

func fillAccount(o *DirObject, get func(string) string) {
	if n, err := strconv.ParseUint(get("userAccountControl"), 10, 32); err == nil {
		o.UAC = uint32(n)
		o.Enabled = o.UAC&uacDisabled == 0
		o.PwdNeverExpires = o.UAC&uacDontExpire != 0
	} else {
		o.Enabled = true
	}
	// 锁定以服务器算出的 msDS-User-Account-Control-Computed 为准（会考虑锁定时长到期）；没有时退回 lockoutTime 非零。
	if c := get("msDS-User-Account-Control-Computed"); c != "" {
		if n, err := strconv.ParseUint(c, 10, 32); err == nil {
			o.Locked = uint32(n)&uacLockout != 0
		}
	} else if lt := get("lockoutTime"); lt != "" && lt != "0" {
		o.Locked = true
	}
	o.PwdLastSet = fileTimeOf(get("pwdLastSet"))
	o.MustChangePwd = get("pwdLastSet") == "0"
	o.LastLogon = fileTimeOf(get("lastLogonTimestamp"))
	o.AccountExpires = fileTimeOf(get("accountExpires"))
	o.PrimaryGroupID = get("primaryGroupID")
}

func sidOf(e Entry) string {
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, "objectSid") && len(a.Values) > 0 {
			return a.Values[0].Display
		}
	}
	return ""
}

func fileTimeOf(raw string) string {
	if raw == "" {
		return ""
	}
	t, ok, err := adattr.FileTime(raw)
	if err != nil || !ok {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func timeOf(raw string) string {
	if raw == "" {
		return ""
	}
	t, err := adattr.GeneralizedTime(raw)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// parentOf 取 DN 去掉第一个 RDN 后的部分，保持原有大小写（ldapx.ParentDN 会规范化属性类型）。
func parentOf(dn string) string {
	esc := false
	for i, r := range dn {
		switch {
		case esc:
			esc = false
		case r == '\\':
			esc = true
		case r == ',':
			return strings.TrimSpace(dn[i+1:])
		}
	}
	return ""
}
