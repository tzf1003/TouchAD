package directory

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// 口令相关错误码。
const (
	CodePasswordInsecure = "directory.password_insecure_channel" // Guard 拒绝码：连接未加密，不发送口令
	CodePasswordPolicy   = "directory.password_policy"           // 目录拒绝了新口令（长度/复杂度/历史/最短使用期限）
	CodePasswordInvalid  = "directory.password_invalid"          // 口令本身不合法（空、含空字符、过长）
	CodePasswordWrongOld = "directory.password_wrong_old"        // 旧口令不正确
	CodePasswordKind     = "directory.password_not_account"      // 目标不是可设口令的账号
	CodePasswordRequired = "directory.password_required"         // 启用账户前必须先设置口令
)

// maxPasswordRunes 是 AD 接受的最长口令（256 个字符）。
const maxPasswordRunes = 256

// PasswordRequest 重置口令（管理员 Replace，不需要旧口令）。Password 在返回前被清零。
type PasswordRequest struct {
	DomainID   string       `json:"domainId"`
	DN         string       `json:"dn"`
	Password   secret.Bytes `json:"-"`
	MustChange bool         `json:"mustChange"` // 下次登录必须改密（pwdLastSet=0）
	Unlock     bool         `json:"unlock"`     // 同时解锁（lockoutTime=0）
	Expect     Expect       `json:"expect"`
	// initial 表示这是 CreateUser 刚建好的账号的初始口令：第二级确认文案按「设置初始口令」写，
	// 且不提示 PASSWD_NOTREQD 会保留（CreateUser 紧接着会在同一次 UAC 写入里清掉它）。只由服务层内部设置，不进 IPC。
	initial bool
}

// ChangePasswordRequest 修改口令（已知旧口令：同一请求里 Delete 旧值 + Add 新值）。两个口令在返回前被清零。
type ChangePasswordRequest struct {
	DomainID    string       `json:"domainId"`
	DN          string       `json:"dn"`
	OldPassword secret.Bytes `json:"-"`
	NewPassword secret.Bytes `json:"-"`
	Expect      Expect       `json:"expect"`
}

// encodeUnicodePwd 把口令编码成 unicodePwd 的值：UTF-16LE 的 "\"口令\""。这是 AD 唯一接受的口令写入方式
// （不使用 RFC 3062 PasswordModify 扩展操作）。返回值只在这次写请求里使用，不记录、不缓存。
func encodeUnicodePwd(pw secret.Bytes) (string, error) {
	raw := pw.Reveal()
	if len(raw) == 0 {
		return "", errs.New(CodePasswordInvalid, "口令不能为空")
	}
	if !utf8.Valid(raw) {
		return "", errs.New(CodePasswordInvalid, "口令必须是合法的 UTF-8 文本")
	}
	runes := []rune(string(raw))
	if len(runes) > maxPasswordRunes {
		return "", errs.New(CodePasswordInvalid, fmt.Sprintf("口令超过 %d 个字符", maxPasswordRunes))
	}
	for _, r := range runes {
		if r == 0 {
			return "", errs.New(CodePasswordInvalid, "口令不能包含空字符")
		}
	}
	u := utf16.Encode(append(append([]rune{'"'}, runes...), '"'))
	b := make([]byte, 0, len(u)*2)
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return string(b), nil
}

// requireSecureChannel 在弹出任何确认框、发出任何写请求之前确认连接已加密（LDAPS/StartTLS）；否则经 Guard 写拒绝审计。
// 这是口令流程的服务层闸门；ldapx 的 RejectPlainUnicodePwd 与 doWrite 的 Secure 检查是另外两道，哪怕域开启了「允许明文绑定」也一样。
func (s *Service) requireSecureChannel(ctx context.Context, actor access.Actor, action, domainID, dn string) error {
	secure := false
	if err := s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		secure = c.Secure()
		return nil
	}); err != nil {
		return err
	}
	if secure {
		return nil
	}
	return s.guard.Reject(ctx, s.req(actor, action, domainID, "口令写入被拒绝：连接未加密", "Password write rejected: the connection is not encrypted", dn, nil),
		CodePasswordInsecure, "当前目录连接没有加密，不会发送口令：请改用 LDAPS 或 StartTLS")
}

// passwordTarget 读取目标并确认它是可设口令的账号（用户或计算机）。
func (s *Service) passwordTarget(ctx context.Context, actor access.Actor, domainID, dn string) (ldapx.Entry, error) {
	pre, found, err := s.preflight(ctx, actor, domainID, dn, nil)
	if err != nil {
		return ldapx.Entry{}, err
	}
	if !found {
		return ldapx.Entry{}, errs.New(errs.CodeNotFound, "对象不存在，或当前账号看不到它")
	}
	if !hasClass(pre, "user", "computer") {
		return ldapx.Entry{}, errs.New(CodePasswordKind, "只能给用户或计算机账号设置口令")
	}
	return pre, nil
}

func passwordRisk(pre ldapx.Entry) WriteRisk {
	var r WriteRisk
	r.add("口令操作总是高风险：账号的原口令立即失效", "Password operations are always high risk: the account's old password stops working immediately")
	if hasClass(pre, "computer") {
		r.add("目标是计算机账户：重置会使它与域的安全通道失效，需要重新加域或重置安全通道", "The target is a computer account: resetting breaks its secure channel to the domain; it must rejoin or reset the channel")
	}
	if isPrivileged(pre) {
		r.add("目标是特权账号（adminCount=1 或特权组）", "The target is a privileged account (adminCount=1 or a privileged group)")
	}
	return r
}

// 口令写入的第二级确认（负责人 2026-12-01 决定：凡写口令类属性一律两级原生确认，#94）：
// 单账号重置/修改口令、创建用户时设初始口令、计算机账号口令都经 Guard 的 Request.Reconfirm，
// 与 LDIF 口令批次（#87，passwordReconfirm）同一套机制与措辞。文案只在 Go 侧生成，只含对象 DN 与属性名，不含口令值。
const (
	pwIrreversibleZH = "口令写入后不可撤销：账号原来的口令立即失效，原值无法恢复；要改回只能由你再重置一次"
	pwIrreversibleEN = "Writing a password cannot be undone: the account's old password stops working immediately and cannot be restored; changing it back means resetting it again"
	pwNoValueZH      = "口令值不会显示在这里，也不会写进日志与审计；审计只记录对象与属性名"
	pwNoValueEN      = "Password values are not shown here and are never written to logs or audit; the audit records only objects and attribute names"
)

// passwordOpKind 区分单账号口令写入的三种来源，决定第二级确认框的措辞。
type passwordOpKind int

const (
	pwReset   passwordOpKind = iota // 管理员重置
	pwChange                        // 用旧口令修改
	pwInitial                       // 新建账号的初始口令
)

// accountPasswordReconfirm 生成单账号口令写入的第二级确认框：强调「不可撤销」，再次列出对象与属性名；
// keepsNotReq 为真时再警示「账号原带 PASSWD_NOTREQD，写口令后仍保留」（与 LDIF 口令批次一致）。
func accountPasswordReconfirm(dn string, kind passwordOpKind, keepsNotReq bool) *access.Reconfirm {
	d := clipRunes(cleanText(dn), maxRiskDNRunes)
	rc := &access.Reconfirm{
		Risks:        []string{pwIrreversibleZH, pwNoValueZH},
		RisksEN:      []string{pwIrreversibleEN, pwNoValueEN},
		Targets:      []string{clipRunes(d+"（unicodePwd）", maxRiskLineRunes)},
		TargetsTotal: 1,
	}
	switch kind {
	case pwChange:
		rc.Summary = "再次确认：将修改 " + d + " 的口令，这不可撤销"
		rc.SummaryEN = "Confirm again: the password of " + d + " will be changed; this cannot be undone"
	case pwInitial:
		rc.Summary = "再次确认：将为新建账号 " + d + " 设置初始口令，这不可撤销"
		rc.SummaryEN = "Confirm again: an initial password will be set on the new account " + d + "; this cannot be undone"
	default:
		rc.Summary = "再次确认：将重置 " + d + " 的口令，这不可撤销"
		rc.SummaryEN = "Confirm again: the password of " + d + " will be reset; this cannot be undone"
	}
	if keepsNotReq {
		rc.Risks = append(rc.Risks, notReqWarnZH)
		rc.RisksEN = append(rc.RisksEN, notReqWarnEN)
	}
	return rc
}

// hasNotReq 报告账号当前是否带 PASSWD_NOTREQD（允许空口令）。
func hasNotReq(pre ldapx.Entry) bool {
	uac, ok := uacOf(pre.Get("userAccountControl"))
	return ok && uac&uacPasswdNotReq != 0
}

// mapPasswordErr 把目录对口令的拒绝转成可读的结构化错误（不含口令、不含服务器的原始细节）。
func mapPasswordErr(err error, changing bool) error {
	if err == nil {
		return nil
	}
	switch ldapx.ResultKind(err) {
	case "constraint", "unwilling":
		msg := "目录拒绝了新口令：不符合域的口令策略（最短长度、复杂度、历史记录或最短使用期限）"
		if changing && strings.Contains(strings.ToLower(err.Error()), "00000056") {
			return errs.Wrap(CodePasswordWrongOld, "旧口令不正确", err)
		}
		return errs.Wrap(CodePasswordPolicy, msg, err)
	case "invalid_credentials":
		return errs.Wrap(CodePasswordWrongOld, "旧口令不正确", err)
	}
	return err
}

// ResetPassword 重置账号口令（动作 directory.reset_password：恒为高风险，须 Go 侧**两级**原生确认（#94）；MCP 来源一律拒绝）。
//
// 只在已加密连接上进行：先在服务层检查（拒绝时写审计、不弹确认框、不发请求），ldapx 与 doWrite 再各挡一次。
// 口令只用 unicodePwd 写入；审计与确认框里不含口令，只记「敏感属性 unicodePwd 被替换」。
func (s *Service) ResetPassword(ctx context.Context, actor access.Actor, in PasswordRequest) (WriteResult, error) {
	defer in.Password.Zero()
	dn, err := s.needTarget(in.DomainID, in.DN)
	if err != nil {
		return WriteResult{}, err
	}
	pwd, err := encodeUnicodePwd(in.Password)
	if err != nil {
		return WriteResult{}, err
	}
	act := access.ActDirectoryResetPassword
	if err := s.readOnlyGate(ctx, actor, act, in.DomainID, dn, "重置口令", "Reset a password"); err != nil {
		return WriteResult{}, err
	}
	if err := s.requireSecureChannel(ctx, actor, act, in.DomainID, dn); err != nil {
		return WriteResult{}, err
	}
	s.ensureConfidential(ctx, actor, in.DomainID)
	pre, err := s.passwordTarget(ctx, actor, in.DomainID, dn)
	if err != nil {
		return WriteResult{}, err
	}
	if err := s.conflict(pre, pre, in.Expect); err != nil {
		return WriteResult{}, err
	}
	changes := []ldapx.Change{{Op: ldapx.ModReplace, Attr: "unicodePwd", Vals: []string{pwd}}}
	audit := []auditChange{{Op: string(ldapx.ModReplace), Attr: "unicodePwd", Sensitive: true, Count: 1}}
	touched := []string{"pwdLastSet"}
	if in.MustChange {
		changes = append(changes, ldapx.Change{Op: ldapx.ModReplace, Attr: "pwdLastSet", Vals: []string{"0"}})
		audit = append(audit, auditChange{Op: string(ldapx.ModReplace), Attr: "pwdLastSet", Count: 1, Values: []string{"0"}, Before: clip(pre.Get("pwdLastSet"), 1, 64)})
	}
	if in.Unlock {
		changes = append(changes, ldapx.Change{Op: ldapx.ModReplace, Attr: "lockoutTime", Vals: []string{"0"}})
		audit = append(audit, auditChange{Op: string(ldapx.ModReplace), Attr: "lockoutTime", Count: 1, Values: []string{"0"}})
		touched = append(touched, "lockoutTime")
	}
	risk := passwordRisk(pre)
	kind, keepsNotReq := pwReset, false
	if in.initial {
		kind = pwInitial
	} else if hasNotReq(pre) {
		// 重置不隐式改 userAccountControl：原带 PASSWD_NOTREQD 的账号重置后仍可空口令，第一级与第二级确认都点明。
		keepsNotReq = true
		risk.add(notReqWarnZH, notReqWarnEN)
	}
	risk.merge(s.location(in.DomainID, dn))
	return s.run(ctx, actor, &plan{
		action: act, domainID: in.DomainID, dn: dn, pre: pre, exists: true, risk: risk, expect: in.Expect, touched: touched,
		reconfirm: accountPasswordReconfirm(dn, kind, keepsNotReq),
		summary:   "重置 " + dn + " 的口令",
		summaryEN: "Reset the password of " + dn,
		changes:   audit,
		digest:    digestOf(dn, "reset_password", fmt.Sprint(in.MustChange), fmt.Sprint(in.Unlock)),
		extra:     map[string]any{"must_change": in.MustChange, "unlock": in.Unlock},
		exec: func(ctx context.Context, c ldapx.Conn) error {
			return mapPasswordErr(c.Modify(ctx, dn, changes), false)
		},
	})
}

// ChangePassword 修改账号口令（已知旧口令：同一请求里 Delete 旧值 + Add 新值；动作 directory.change_password，同样高风险、两级原生确认、仅加密连接）。
func (s *Service) ChangePassword(ctx context.Context, actor access.Actor, in ChangePasswordRequest) (WriteResult, error) {
	defer in.OldPassword.Zero()
	defer in.NewPassword.Zero()
	dn, err := s.needTarget(in.DomainID, in.DN)
	if err != nil {
		return WriteResult{}, err
	}
	oldV, err := encodeUnicodePwd(in.OldPassword)
	if err != nil {
		return WriteResult{}, err
	}
	newV, err := encodeUnicodePwd(in.NewPassword)
	if err != nil {
		return WriteResult{}, err
	}
	act := access.ActDirectoryChangePassword
	if err := s.readOnlyGate(ctx, actor, act, in.DomainID, dn, "修改口令", "Change a password"); err != nil {
		return WriteResult{}, err
	}
	if err := s.requireSecureChannel(ctx, actor, act, in.DomainID, dn); err != nil {
		return WriteResult{}, err
	}
	s.ensureConfidential(ctx, actor, in.DomainID)
	pre, err := s.passwordTarget(ctx, actor, in.DomainID, dn)
	if err != nil {
		return WriteResult{}, err
	}
	if err := s.conflict(pre, pre, in.Expect); err != nil {
		return WriteResult{}, err
	}
	changes := []ldapx.Change{
		{Op: ldapx.ModDelete, Attr: "unicodePwd", Vals: []string{oldV}},
		{Op: ldapx.ModAdd, Attr: "unicodePwd", Vals: []string{newV}},
	}
	audit := []auditChange{
		{Op: string(ldapx.ModDelete), Attr: "unicodePwd", Sensitive: true, Count: 1},
		{Op: string(ldapx.ModAdd), Attr: "unicodePwd", Sensitive: true, Count: 1},
	}
	risk := passwordRisk(pre)
	keepsNotReq := hasNotReq(pre)
	if keepsNotReq {
		risk.add(notReqWarnZH, notReqWarnEN)
	}
	risk.merge(s.location(in.DomainID, dn))
	return s.run(ctx, actor, &plan{
		action: act, domainID: in.DomainID, dn: dn, pre: pre, exists: true, risk: risk, expect: in.Expect, touched: []string{"pwdLastSet"},
		reconfirm: accountPasswordReconfirm(dn, pwChange, keepsNotReq),
		summary:   "修改 " + dn + " 的口令（已知旧口令）",
		summaryEN: "Change the password of " + dn + " (old password known)",
		changes:   audit,
		digest:    digestOf(dn, "change_password"),
		exec: func(ctx context.Context, c ldapx.Conn) error {
			return mapPasswordErr(c.Modify(ctx, dn, changes), true)
		},
	})
}
