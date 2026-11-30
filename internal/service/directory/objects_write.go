package directory

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// 类型化对象的写操作。全部委托给目录写服务（ModifyEntry/AddEntry/MoveEntry/DeleteEntry/ResetPassword…），
// 因此 Guard 权限、只读/写模式限时、高风险原生确认、两段式审计与乐观并发检查都是同一条路径：这里只负责
// 按类型校验对象、限定可改的属性、把「启用/禁用/解锁/加组」翻译成属性变更，并把目录的拒绝翻译成可读错误。

const maxMembersPerRequest = 500

// editableAttrs 是各类型允许经「编辑」写入的属性（小写 → 规范名）。其余属性（如 userAccountControl、member、
// servicePrincipalName、gPLink）只能经专门的操作或目录浏览器的高风险路径修改。
var editableAttrs = map[Kind][]string{
	KindUser: {"givenName", "sn", "displayName", "description", "mail", "title", "department", "company",
		"telephoneNumber", "physicalDeliveryOfficeName", "userPrincipalName", "manager"},
	KindComputer: {"description", "location", "managedBy"},
	KindGroup:    {"description", "info", "mail", "managedBy"},
	KindOU:       {"description", "managedBy"},
}

// kindOfDN 判定条目类型（objectClass）。
func kindOfEntry(e ldapx.Entry) Kind {
	switch {
	case hasClass(e, "computer"):
		return KindComputer
	case hasClass(e, "user", "inetorgperson"):
		return KindUser
	case hasClass(e, "group"):
		return KindGroup
	case hasClass(e, "organizationalunit"):
		return KindOU
	}
	return KindOther
}

// typedTarget 读取目标并确认它是 kinds 之一（不是则 CodeKindMismatch）。
func (s *Service) typedTarget(ctx context.Context, actor access.Actor, domainID, dn string, extra []string, kinds ...Kind) (ldapx.Entry, Kind, error) {
	pre, found, err := s.preflight(ctx, actor, domainID, dn, extra)
	if err != nil {
		return ldapx.Entry{}, "", err
	}
	if !found {
		return ldapx.Entry{}, "", errs.New(errs.CodeNotFound, "对象不存在，或当前账号看不到它")
	}
	k := kindOfEntry(pre)
	for _, w := range kinds {
		if w == k {
			return pre, k, nil
		}
	}
	return ldapx.Entry{}, "", errs.New(CodeKindMismatch, "该对象不是所选的类型")
}

// withHint 给结构化错误加提示（保留原错误码）。
func withHint(err error, hint string) error {
	var e *errs.Error
	if errors.As(err, &e) && e.Hint == "" {
		return e.WithHint(hint)
	}
	return err
}

// ---- 编辑 ----

// UpdateObjectRequest 修改常用属性。Set 的键必须在该类型的可编辑清单里；值为空串表示清除该属性。
type UpdateObjectRequest struct {
	DomainID string            `json:"domainId"`
	DN       string            `json:"dn"`
	Kind     Kind              `json:"kind"`
	Set      map[string]string `json:"set"`
	Expect   Expect            `json:"expect"`
}

// UpdateObject 修改常用属性：只写与现值不同的项；没有任何变化时不发请求。
func (s *Service) UpdateObject(ctx context.Context, actor access.Actor, in UpdateObjectRequest) (WriteResult, error) {
	allowed := map[string]string{}
	for _, n := range editableAttrs[in.Kind] {
		allowed[strings.ToLower(n)] = n
	}
	if len(allowed) == 0 {
		return WriteResult{}, errs.New(errs.CodeInvalidArgument, "未知的对象类型："+string(in.Kind))
	}
	dn, err := s.needTarget(in.DomainID, in.DN)
	if err != nil {
		return WriteResult{}, err
	}
	names := make([]string, 0, len(in.Set))
	canon := map[string]string{}
	for k := range in.Set {
		n, ok := allowed[strings.ToLower(k)]
		if !ok {
			return WriteResult{}, errs.New(CodeWriteInvalid, "该类型不允许在这里编辑属性："+k).WithHint("其他属性请用目录浏览器（高风险属性会要求确认）")
		}
		canon[k] = n
		names = append(names, n)
	}
	if len(names) == 0 {
		return WriteResult{}, errs.New(CodeWriteInvalid, "没有要修改的内容")
	}
	pre, _, err := s.typedTarget(ctx, actor, in.DomainID, dn, names, in.Kind)
	if err != nil {
		return WriteResult{}, err
	}
	var changes []AttrChange
	for k, v := range in.Set {
		n := canon[k]
		v = strings.TrimSpace(v)
		cur := pre.Get(n)
		switch {
		case v == "" && len(cur) == 0:
		case v == "":
			changes = append(changes, AttrChange{Op: OpDelete, Attr: n})
		case len(cur) == 1 && cur[0] == v:
		default:
			changes = append(changes, AttrChange{Op: OpReplace, Attr: n, Values: []string{v}})
		}
	}
	if len(changes) == 0 {
		return WriteResult{DN: dn, Risk: "low"}, nil
	}
	ex := in.Expect
	if ex.USNChanged == "" && ex.WhenChanged == "" {
		ex = Expect{USNChanged: first(pre, "uSNChanged"), WhenChanged: first(pre, "whenChanged")}
	}
	return s.ModifyEntry(ctx, actor, ModifyRequest{DomainID: in.DomainID, DN: dn, Changes: changes, Expect: ex})
}

// ---- 启用/禁用/解锁 ----

// SetEnabled 启用或禁用用户/计算机账户（改 userAccountControl 的 ACCOUNTDISABLE 位；该属性属于高风险属性，须原生确认）。
//
// 启用用户时：账户没有设置过口令（pwdLastSet 为 0 或缺失）且带 PASSWD_NOTREQD 时拒绝（否则会得到可用空口令登录的启用账户），
// 提示先重置口令；账户有口令而仍带 PASSWD_NOTREQD 时，启用的同一次写入里一并清除该位。
func (s *Service) SetEnabled(ctx context.Context, actor access.Actor, domainID, dn string, enabled bool, expect Expect) (WriteResult, error) {
	dn, err := s.needTarget(domainID, dn)
	if err != nil {
		return WriteResult{}, err
	}
	pre, kind, err := s.typedTarget(ctx, actor, domainID, dn, []string{"pwdLastSet"}, KindUser, KindComputer)
	if err != nil {
		return WriteResult{}, err
	}
	uac, ok := uacOf(pre.Get("userAccountControl"))
	if !ok {
		return WriteResult{}, errs.New(CodeWriteInvalid, "读不到该账户的 userAccountControl")
	}
	nu := uac
	if enabled {
		nu &^= uacDisabled
		if kind == KindUser && uac&uacPasswdNotReq != 0 {
			if !pwdSet(pre) {
				return WriteResult{}, errs.New(CodePasswordRequired, "该账户还没有设置口令（且允许空口令），不能直接启用").
					WithHint("请先在用户详情里重置口令，再启用账户")
			}
			nu &^= uacPasswdNotReq
		}
	} else {
		nu |= uacDisabled
	}
	if nu == uac {
		return WriteResult{DN: dn, Risk: "low"}, nil
	}
	if expect.USNChanged == "" && expect.WhenChanged == "" {
		expect = Expect{USNChanged: first(pre, "uSNChanged"), WhenChanged: first(pre, "whenChanged")}
	}
	res, err := s.ModifyEntry(ctx, actor, ModifyRequest{DomainID: domainID, DN: dn,
		Changes: []AttrChange{{Op: OpReplace, Attr: "userAccountControl", Values: []string{strconv.FormatUint(uint64(nu), 10)}}}, Expect: expect})
	if err != nil && enabled && ldapx.ResultKind(err) == "unwilling" {
		err = withHint(err, "目录拒绝启用：账户可能还没有满足口令要求的口令，请先重置口令")
	}
	return res, err
}

// pwdSet 判断账户是否设置过口令：pwdLastSet 有值且不为 0（0 表示从未设置，或要求下次登录改密）。
func pwdSet(pre ldapx.Entry) bool {
	v := strings.TrimSpace(first(pre, "pwdLastSet"))
	return v != "" && v != "0"
}

// UnlockAccount 解锁用户账户（lockoutTime 置 0）。
func (s *Service) UnlockAccount(ctx context.Context, actor access.Actor, domainID, dn string, expect Expect) (WriteResult, error) {
	dn, err := s.needTarget(domainID, dn)
	if err != nil {
		return WriteResult{}, err
	}
	pre, _, err := s.typedTarget(ctx, actor, domainID, dn, []string{"lockoutTime"}, KindUser, KindComputer)
	if err != nil {
		return WriteResult{}, err
	}
	if expect.USNChanged == "" && expect.WhenChanged == "" {
		expect = Expect{USNChanged: first(pre, "uSNChanged"), WhenChanged: first(pre, "whenChanged")}
	}
	return s.ModifyEntry(ctx, actor, ModifyRequest{DomainID: domainID, DN: dn,
		Changes: []AttrChange{{Op: OpReplace, Attr: "lockoutTime", Values: []string{"0"}}}, Expect: expect})
}

// ---- 组成员 ----

// MembersRequest 往组里加/移出成员。
type MembersRequest struct {
	DomainID string   `json:"domainId"`
	GroupDN  string   `json:"groupDn"`
	Members  []string `json:"members"`
	Expect   Expect   `json:"expect"`
}

func (s *Service) memberChange(ctx context.Context, actor access.Actor, in MembersRequest, op ldapx.ModOp) (WriteResult, error) {
	dn, err := s.needTarget(in.DomainID, in.GroupDN)
	if err != nil {
		return WriteResult{}, err
	}
	if len(in.Members) == 0 {
		return WriteResult{}, errs.New(CodeWriteInvalid, "没有选择成员")
	}
	if len(in.Members) > maxMembersPerRequest {
		return WriteResult{}, errs.New(CodeWriteInvalid, fmt.Sprintf("一次最多处理 %d 个成员", maxMembersPerRequest))
	}
	seen := map[string]bool{}
	vals := make([]string, 0, len(in.Members))
	for _, m := range in.Members {
		m = strings.TrimSpace(m)
		n, err := ldapx.NormalizeDN(m)
		if err != nil || m == "" {
			return WriteResult{}, errs.New(errs.CodeInvalidArgument, "成员 DN 格式不正确："+clipStr(m, 80))
		}
		if ldapx.SameDN(n, dn) {
			return WriteResult{}, errs.New(CodeWriteInvalid, "不能把组加入它自己")
		}
		if k := strings.ToLower(n); !seen[k] {
			seen[k] = true
			vals = append(vals, m)
		}
	}
	pre, _, err := s.typedTarget(ctx, actor, in.DomainID, dn, nil, KindGroup)
	if err != nil {
		return WriteResult{}, err
	}
	ex := in.Expect
	if ex.USNChanged == "" && ex.WhenChanged == "" {
		ex = Expect{USNChanged: first(pre, "uSNChanged"), WhenChanged: first(pre, "whenChanged")}
	}
	res, err := s.ModifyEntry(ctx, actor, ModifyRequest{DomainID: in.DomainID, DN: dn, Changes: []AttrChange{{Op: op, Attr: "member", Values: vals}}, Expect: ex})
	if err != nil {
		switch ldapx.ResultKind(err) {
		case "value_exists", "entry_exists": // Samba/AD 对重复的 member 值回 68
			return res, errs.Wrap(CodeMemberExists, "所选成员里有已经在该组里的", err).WithHint("刷新成员列表后只选择尚未加入的对象")
		case "no_such_attribute":
			return res, errs.Wrap(CodeMemberMissing, "所选成员里有不在该组里的", err).WithHint("刷新成员列表后再试")
		case "unwilling":
			if op == OpDelete && strings.Contains(err.Error(), "already deleted") { // Samba 对不存在的成员回 53
				return res, errs.Wrap(CodeMemberMissing, "所选成员里有不在该组里的", err).WithHint("刷新成员列表后再试")
			}
			return res, withHint(err, "组的类型限制了可加入的成员：全局组只能含同域成员，域本地组不能加入全局范围之外的约束对象")
		}
	}
	return res, err
}

// AddMembers 把成员加入组（member 属性追加；特权组的变更会被判定为高风险并要求原生确认）。
func (s *Service) AddMembers(ctx context.Context, actor access.Actor, in MembersRequest) (WriteResult, error) {
	return s.memberChange(ctx, actor, in, OpAdd)
}

// RemoveMembers 把成员移出组。
func (s *Service) RemoveMembers(ctx context.Context, actor access.Actor, in MembersRequest) (WriteResult, error) {
	return s.memberChange(ctx, actor, in, OpDelete)
}

// ---- 移动 / 改名 / 删除 ----

// MoveObject 移动对象到另一个 OU/容器。类型化移动一律是高风险（会改变适用的组策略与继承的委派）。
func (s *Service) MoveObject(ctx context.Context, actor access.Actor, domainID, dn, newParent string, kind Kind, expect Expect) (WriteResult, error) {
	dn, err := s.needTarget(domainID, dn)
	if err != nil {
		return WriteResult{}, err
	}
	if _, _, err := s.typedTarget(ctx, actor, domainID, dn, nil, kind); err != nil {
		return WriteResult{}, err
	}
	return s.MoveEntry(ctx, actor, MoveRequest{DomainID: domainID, DN: dn, NewParentDN: newParent, Expect: expect, ForceHigh: true})
}

// RenameObject 改名（RDN 的值；用户/组/计算机用 CN，OU 用 OU）。newName 是不含属性类型的名字。
func (s *Service) RenameObject(ctx context.Context, actor access.Actor, domainID, dn, newName string, kind Kind, expect Expect) (WriteResult, error) {
	dn, err := s.needTarget(domainID, dn)
	if err != nil {
		return WriteResult{}, err
	}
	if _, _, err := s.typedTarget(ctx, actor, domainID, dn, nil, kind); err != nil {
		return WriteResult{}, err
	}
	attr := "CN"
	if kind == KindOU {
		attr = "OU"
	}
	rdn, err := buildRDN(attr, newName)
	if err != nil {
		return WriteResult{}, err
	}
	return s.RenameEntry(ctx, actor, RenameRequest{DomainID: domainID, DN: dn, NewRDN: rdn, Expect: expect})
}

// DeleteObject 删除对象。删除一律是高风险（原生确认）。OU 默认不递归；系统对象/受保护对象的拒绝会附上处理提示。
func (s *Service) DeleteObject(ctx context.Context, actor access.Actor, domainID, dn string, kind Kind, recursive bool, expect Expect) (WriteResult, error) {
	dn, err := s.needTarget(domainID, dn)
	if err != nil {
		return WriteResult{}, err
	}
	pre, _, err := s.typedTarget(ctx, actor, domainID, dn, nil, kind)
	if err != nil {
		return WriteResult{}, err
	}
	if n, e := strconv.ParseInt(first(pre, "systemFlags"), 10, 64); e == nil && uint32(n)&sysFlagDisallowDelete != 0 {
		return WriteResult{}, errs.New(CodeProtected, "这是系统对象（systemFlags 禁止删除），不能删除")
	}
	res, err := s.DeleteEntry(ctx, actor, DeleteRequest{DomainID: domainID, DN: dn, Recursive: recursive, Expect: expect})
	if err != nil && kind == KindOU {
		switch errs.Code(err) {
		case CodeWriteDenied, CodeWriteUnwilling:
			err = withHint(err, "OU 可能启用了「防止意外删除」（对 Everyone 的拒绝删除权限）：先在目录里取消该保护，或用有权限的账号操作")
		}
	}
	return res, err
}

// ---- 新建 ----

// buildRDN 生成单个 RDN，值按 RFC 4514 转义。
func buildRDN(attr, value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", errs.New(CodeWriteInvalid, "名称不能为空")
	}
	if len([]rune(v)) > 64 {
		return "", errs.New(CodeWriteInvalid, "名称不能超过 64 个字符")
	}
	return attr + "=" + escapeDNValue(v), nil
}

func escapeDNValue(v string) string {
	var b strings.Builder
	rs := []rune(v)
	for i, r := range rs {
		switch {
		case r == ',' || r == '+' || r == '"' || r == '\\' || r == '<' || r == '>' || r == ';' || r == '=':
			b.WriteRune('\\')
			b.WriteRune(r)
		case r == '#' && i == 0, r == ' ' && (i == 0 || i == len(rs)-1):
			b.WriteRune('\\')
			b.WriteRune(r)
		case r == 0:
			b.WriteString(`\00`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func validSAM(sam string, computer bool) error {
	if sam == "" {
		return errs.New(CodeWriteInvalid, "账号名（sAMAccountName）不能为空")
	}
	max := 20
	if computer {
		max = 20 // 含结尾的 $
	}
	if len([]rune(sam)) > max {
		return errs.New(CodeWriteInvalid, fmt.Sprintf("账号名不能超过 %d 个字符", max))
	}
	if strings.ContainsAny(sam, "\"/\\[]:;|=,+*?<>@") {
		return errs.New(CodeWriteInvalid, `账号名不能包含 " / \ [ ] : ; | = , + * ? < > @`)
	}
	if strings.HasSuffix(sam, ".") {
		return errs.New(CodeWriteInvalid, "账号名不能以句点结尾")
	}
	return nil
}

func addAttr(dst *[]AttrChange, name, value string) {
	if v := strings.TrimSpace(value); v != "" {
		*dst = append(*dst, AttrChange{Op: OpAdd, Attr: name, Values: []string{v}})
	}
}

// CreateUserRequest 新建用户。Password 为空则创建后保持禁用且无口令；给了口令则设置口令并（Enabled 时）启用。
type CreateUserRequest struct {
	DomainID    string       `json:"domainId"`
	ParentDN    string       `json:"parentDn"`
	Name        string       `json:"name"` // CN
	SAM         string       `json:"samAccountName"`
	UPN         string       `json:"userPrincipalName"`
	GivenName   string       `json:"givenName"`
	Surname     string       `json:"surname"`
	DisplayName string       `json:"displayName"`
	Description string       `json:"description"`
	Mail        string       `json:"mail"`
	Password    secret.Bytes `json:"-"`
	MustChange  bool         `json:"mustChange"`
	Enabled     bool         `json:"enabled"`
}

// CreateUser 新建用户：先 AddEntry（目录默认建成禁用账户），再按需重置口令、启用。三步各走各自的 Guard 与审计；
// 后一步失败时返回的错误里写明用户已创建、卡在哪一步（不回滚：删除是另一个高风险动作，应由使用者决定）。
func (s *Service) CreateUser(ctx context.Context, actor access.Actor, in CreateUserRequest) (WriteResult, error) {
	defer in.Password.Zero()
	if err := validSAM(strings.TrimSpace(in.SAM), false); err != nil {
		return WriteResult{}, err
	}
	rdn, err := buildRDN("CN", in.Name)
	if err != nil {
		return WriteResult{}, err
	}
	if in.Enabled && in.Password.IsEmpty() {
		return WriteResult{}, errs.New(CodeWriteInvalid, "启用账户需要同时设置口令")
	}
	if !in.Password.IsEmpty() {
		if _, err := encodeUnicodePwd(in.Password); err != nil {
			return WriteResult{}, err // 先校验口令本身，避免创建了账户才发现口令不合法
		}
	}
	attrs := []AttrChange{}
	addAttr(&attrs, "sAMAccountName", in.SAM)
	addAttr(&attrs, "userPrincipalName", in.UPN)
	addAttr(&attrs, "givenName", in.GivenName)
	addAttr(&attrs, "sn", in.Surname)
	addAttr(&attrs, "displayName", in.DisplayName)
	addAttr(&attrs, "description", in.Description)
	addAttr(&attrs, "mail", in.Mail)
	res, err := s.AddEntry(ctx, actor, AddRequest{DomainID: in.DomainID, ParentDN: in.ParentDN, RDN: rdn,
		ObjectClasses: []string{"top", "person", "organizationalPerson", "user"}, Attributes: attrs})
	if err != nil {
		return res, err
	}
	if in.Password.IsEmpty() {
		return res, nil // 无口令：账户保持禁用；目录默认带 PASSWD_NOTREQD，启用会被拒绝，直到先重置口令
	}
	// 直接传同一份 secret.Bytes（共享底层数组），由 ResetPassword 用完清零，不产生 string 副本。
	if _, err := s.ResetPassword(ctx, actor, PasswordRequest{DomainID: in.DomainID, DN: res.DN, Password: in.Password, MustChange: in.MustChange}); err != nil {
		return res, withHint(err, "用户已创建但口令未设置，账户保持禁用：请在用户详情里重置口令")
	}
	// 口令已设置：同一次写入里清除 PASSWD_NOTREQD（并按需启用），不留下「允许空口令」的账户。
	if _, err := s.finishNewUser(ctx, actor, in.DomainID, res.DN, in.Enabled); err != nil {
		hint := "用户已创建且口令已设置，但未能清除「允许空口令」标志：请在用户详情里启用或禁用一次账户"
		if in.Enabled {
			hint = "用户已创建且口令已设置，但未能启用：请在用户详情里启用账户"
		}
		return res, withHint(err, hint)
	}
	return res, nil
}

// finishNewUser 在口令设置之后清除 PASSWD_NOTREQD；enable 为 true 时同时清除 ACCOUNTDISABLE。
func (s *Service) finishNewUser(ctx context.Context, actor access.Actor, domainID, dn string, enable bool) (WriteResult, error) {
	pre, _, err := s.typedTarget(ctx, actor, domainID, dn, nil, KindUser)
	if err != nil {
		return WriteResult{}, err
	}
	uac, ok := uacOf(pre.Get("userAccountControl"))
	if !ok {
		return WriteResult{}, errs.New(CodeWriteInvalid, "读不到该账户的 userAccountControl")
	}
	nu := uac &^ uacPasswdNotReq
	if enable {
		nu &^= uacDisabled
	}
	if nu == uac {
		return WriteResult{DN: dn, Risk: "low"}, nil
	}
	return s.ModifyEntry(ctx, actor, ModifyRequest{DomainID: domainID, DN: dn,
		Changes: []AttrChange{{Op: OpReplace, Attr: "userAccountControl", Values: []string{strconv.FormatUint(uint64(nu), 10)}}},
		Expect:  Expect{USNChanged: first(pre, "uSNChanged"), WhenChanged: first(pre, "whenChanged")}})
}

// CreateGroupRequest 新建组。
type CreateGroupRequest struct {
	DomainID    string `json:"domainId"`
	ParentDN    string `json:"parentDn"`
	Name        string `json:"name"`
	SAM         string `json:"samAccountName"` // 空则用 Name
	Scope       string `json:"scope"`          // global|domainLocal|universal
	Security    bool   `json:"security"`
	Description string `json:"description"`
	Mail        string `json:"mail"`
}

// GroupType 由作用域与类别算出 groupType 值（安全组带 0x80000000 的有符号 int32）。
func GroupType(scope string, security bool) (int32, error) {
	var t int32
	switch scope {
	case "global":
		t = GroupGlobal
	case "domainLocal":
		t = GroupDomainLocal
	case "universal":
		t = GroupUniversal
	default:
		return 0, errs.New(CodeWriteInvalid, "未知的组作用域："+scope)
	}
	if security {
		t |= GroupSecurity
	}
	return t, nil
}

// CreateGroup 新建组。
func (s *Service) CreateGroup(ctx context.Context, actor access.Actor, in CreateGroupRequest) (WriteResult, error) {
	rdn, err := buildRDN("CN", in.Name)
	if err != nil {
		return WriteResult{}, err
	}
	sam := strings.TrimSpace(in.SAM)
	if sam == "" {
		sam = strings.TrimSpace(in.Name)
	}
	if err := validSAM(sam, false); err != nil {
		return WriteResult{}, err
	}
	gt, err := GroupType(in.Scope, in.Security)
	if err != nil {
		return WriteResult{}, err
	}
	attrs := []AttrChange{{Op: OpAdd, Attr: "groupType", Values: []string{strconv.FormatInt(int64(gt), 10)}}}
	addAttr(&attrs, "sAMAccountName", sam)
	addAttr(&attrs, "description", in.Description)
	addAttr(&attrs, "mail", in.Mail)
	return s.AddEntry(ctx, actor, AddRequest{DomainID: in.DomainID, ParentDN: in.ParentDN, RDN: rdn, ObjectClasses: []string{"top", "group"}, Attributes: attrs})
}

// CreateOURequest 新建 OU。
type CreateOURequest struct {
	DomainID    string `json:"domainId"`
	ParentDN    string `json:"parentDn"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// CreateOU 新建 OU。
func (s *Service) CreateOU(ctx context.Context, actor access.Actor, in CreateOURequest) (WriteResult, error) {
	rdn, err := buildRDN("OU", in.Name)
	if err != nil {
		return WriteResult{}, err
	}
	var attrs []AttrChange
	addAttr(&attrs, "description", in.Description)
	return s.AddEntry(ctx, actor, AddRequest{DomainID: in.DomainID, ParentDN: in.ParentDN, RDN: rdn, ObjectClasses: []string{"top", "organizationalUnit"}, Attributes: attrs})
}

// CreateComputerRequest 新建计算机账户（目录里的账户记录，不会让任何机器加域）。
type CreateComputerRequest struct {
	DomainID    string `json:"domainId"`
	ParentDN    string `json:"parentDn"`
	Name        string `json:"name"`        // 计算机名（不含 $）
	DNSHostName string `json:"dnsHostName"` // 可选
	Description string `json:"description"`
}

// CreateComputer 新建计算机账户（workstation trust account，UAC=4096，禁用状态之外不设口令）。
func (s *Service) CreateComputer(ctx context.Context, actor access.Actor, in CreateComputerRequest) (WriteResult, error) {
	name := strings.TrimSpace(in.Name)
	sam := strings.TrimSuffix(name, "$") + "$"
	if err := validSAM(sam, true); err != nil {
		return WriteResult{}, err
	}
	rdn, err := buildRDN("CN", strings.TrimSuffix(name, "$"))
	if err != nil {
		return WriteResult{}, err
	}
	// 4096 WORKSTATION_TRUST_ACCOUNT | 2 ACCOUNTDISABLE：未设口令前不允许使用，由加域或「重置口令」后启用。
	attrs := []AttrChange{{Op: OpAdd, Attr: "userAccountControl", Values: []string{"4098"}}}
	addAttr(&attrs, "sAMAccountName", sam)
	addAttr(&attrs, "dNSHostName", in.DNSHostName)
	addAttr(&attrs, "description", in.Description)
	return s.AddEntry(ctx, actor, AddRequest{DomainID: in.DomainID, ParentDN: in.ParentDN, RDN: rdn, ObjectClasses: []string{"top", "person", "organizationalPerson", "user", "computer"}, Attributes: attrs})
}
