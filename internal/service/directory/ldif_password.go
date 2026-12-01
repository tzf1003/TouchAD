package directory

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/protocol/ldif"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// LDIF 导入里的口令类属性（#87）。
//
// 负责人决定：导入可以写口令类属性，但每条这样的记录一律高风险，整批经 Go 侧原生确认（确认框列出对象与属性名，不含值）。
// 口令值的约束与 #18/#79 的改密路径一致，并复用同一批函数（encode/校验/错误映射）：
//   - 只在已加密连接（LDAPS/StartTLS）上写；明文连接在预览、Guard、ldapx 三层各拒绝一次；
//   - unicodePwd 的值必须是 AD 接受的格式（UTF-16LE 的 "口令"，非空、≤256 字符、无 NUL），只能写在用户/计算机账号上；
//   - 同一条记录不能一边写口令一边带 PASSWD_NOTREQD（#79：设了口令就清掉「允许空口令」，不留下可空口令登录的账户）；
//   - 值不进预览、确认框、审计、日志与错误信息；解析出的值与各处副本在使用后尽力清零。
//
// 通用属性编辑（ModifyEntry/AddEntry 直接调用）仍然一律拒绝口令类属性：放行只发生在带批次授权的 LDIF 导入 context 里。

// CodeLapsEncrypted 表示属性是 Windows LAPS 的加密口令/历史/DSRM 口令密文（msLAPS-Encrypted*），不能直接写入（#93）。
const CodeLapsEncrypted = "directory.laps_encrypted_attribute"

// CodePasswordDerived 表示属性是目录自己派生/保管的口令材料（哈希、历史、构造属性、信任口令），不能被直接写入。
const CodePasswordDerived = "directory.password_derived_attribute"

// derivedPasswordAttrs 是口令类属性里「不能直接写」的那部分（小写基名）：
//   - supplementalCredentials / dBCSPwd / ntPwdHistory / lmPwdHistory / pek / pekList：由目录依据 unicodePwd 派生或保管的哈希、历史与密钥材料，
//     直接写入等于绕过口令策略与口令校验；
//   - msDS-ManagedPassword：构造属性，只读；
//   - initialAuth* / trustAuth* / currentValue / priorValue：信任口令与密钥（不是账号口令）。
//
// 导入遇到它们明确拒绝并说明原因，不进入批次。
var derivedPasswordAttrs = map[string]bool{
	"supplementalcredentials": true, "dbcspwd": true, "ntpwdhistory": true, "lmpwdhistory": true, "pek": true, "peklist": true,
	"msds-managedpassword": true, "initialauthincoming": true, "initialauthoutgoing": true, "trustauthincoming": true, "trustauthoutgoing": true,
	"currentvalue": true, "priorvalue": true,
}

// credentialMaterialAttrs 是不属于「口令类属性」清单、但同样是目录保管/构造的凭据材料的属性（小写基名），导入里一律拒绝：
//   - msDS-KeyCredentialLink（及反向链接）：影子凭据，写入即可让攻击者以该账号免口令认证；
//   - msTPM-OwnerInformation、msFVE-KeyPackage：TPM 所有者口令哈希与 BitLocker 密钥包，由客户端按协议生成；
//   - msDS-ManagedPasswordId / PreviousId：gMSA 口令轮换状态（构造/只读）；
//   - msPKI-CredentialRoamingTokens：漫游凭据密文。
//
// 它们的值不是人写的，导入没有合法场景。清单依据 MS-ADTS 的机密/构造属性与本仓库的敏感属性清单（internal/redact）核对过。
var credentialMaterialAttrs = map[string]bool{
	"msds-keycredentiallink": true, "msds-keycredentiallink-bl": true, "ms-ds-keycredentiallink": true,
	"mstpm-ownerinformation": true, "msfve-keypackage": true,
	"msds-managedpasswordid": true, "msds-managedpasswordpreviousid": true, "mspki-credentialroamingtokens": true,
}

// derivedOIDs 是上述属性里已知的 attributeID：写入口只接受属性名（validateName），这里是第二道闸，防止以后放宽名字校验时被 OID 写法绕过。
var derivedOIDs = map[string]bool{
	"1.2.840.113556.1.4.55": true, "1.2.840.113556.1.4.94": true, "1.2.840.113556.1.4.160": true, "1.2.840.113556.1.4.125": true,
	"1.2.840.113556.1.4.129": true, "1.2.840.113556.1.4.135": true, "1.2.840.113556.1.4.539": true, "1.2.840.113556.1.4.540": true,
	"1.2.840.113556.1.4.27": true, "1.2.840.113556.1.4.2196": true, "1.2.840.113556.1.4.2328": true,
}

// isDerivedPasswordAttr 报告属性是否属于不能直接写入的口令派生/凭据材料。先经 redact.AttrBase 规范成基名
// （去 ;binary 等选项、oid. 前缀、OID 前导零、转小写），再比对清单与 OID。
func isDerivedPasswordAttr(name string) bool {
	k := attrKey(name)
	if isLapsEncryptedAttr(k) {
		return true
	}
	if derivedPasswordAttrs[k] || credentialMaterialAttrs[k] || derivedOIDs[k] {
		return true
	}
	flat := strings.ReplaceAll(k, "-", "")
	for _, m := range []map[string]bool{derivedPasswordAttrs, credentialMaterialAttrs} {
		for d := range m {
			if strings.ReplaceAll(d, "-", "") == flat {
				return true
			}
		}
	}
	return false
}

// isLapsEncryptedAttr 报告属性是否是 Windows LAPS 的加密口令类属性（msLAPS-EncryptedPassword、msLAPS-EncryptedPasswordHistory、
// msLAPS-EncryptedDSRMPassword、msLAPS-EncryptedDSRMPasswordHistory，以及将来以 msLAPS-Encrypted 开头的同类属性）。
// 它们是 LAPS 客户端用 DPAPI-NG 加密生成的密文：手写任意值会让 LAPS 无法解密、恢复失效，导入没有合法场景，默认拒绝写入。
// 明文 JSON 的 msLAPS-Password 与旧版 ms-Mcs-AdmPwd 不在此列（仍按口令类属性处理，写入走两级确认）。
// 按基名比对（先去 ;binary/OID 前缀与连字符、转小写）。
func isLapsEncryptedAttr(name string) bool {
	return strings.HasPrefix(strings.ReplaceAll(attrKey(name), "-", ""), "mslapsencrypted")
}

// isUnicodePwd 报告属性是否是 unicodePwd（账号口令本身）。
func isUnicodePwd(name string) bool { return attrKey(name) == "unicodepwd" }

// passwordNames 返回 names 里的口令类属性名（保持原写法、去重）。
func passwordNames(names []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range names {
		if IsPasswordAttribute(n) && !seen[attrKey(n)] {
			seen[attrKey(n)] = true
			out = append(out, n)
		}
	}
	return out
}

// derivedNames 返回 names 里不能直接写的口令派生/凭据材料属性（不要求属性在口令类清单里）。
func derivedNames(names []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range names {
		if k := attrKey(n); isDerivedPasswordAttr(n) && !seen[k] {
			seen[k] = true
			out = append(out, n)
		}
	}
	return out
}

// derivedPasswordErr 是写入派生口令材料的拒绝错误（只含属性名，不含值）。含 msLAPS-Encrypted* 时用专门的错误码与说明（#93）。
func derivedPasswordErr(attrs []string) error {
	code, msg, hint := derivedRejection(attrs)
	return errs.New(code, msg).WithHint(hint)
}

// derivedRejection 给出写入口令派生/凭据材料被拒时的错误码、说明与提示；属性清单里有 msLAPS-Encrypted* 就按 LAPS 说明。
func derivedRejection(attrs []string) (code, msg, hint string) {
	for _, a := range attrs {
		if isLapsEncryptedAttr(a) {
			return CodeLapsEncrypted,
				"msLAPS-Encrypted* 是 Windows LAPS 客户端加密生成的口令密文（含历史与 DSRM 口令），不能直接写入：手写的值会让 LAPS 无法解密、恢复失效（" + joinClean(attrs) + "）；要轮换本地管理员口令，请在目标机器上用 Windows LAPS 重置（Reset-LapsPassword），由客户端写入并加密",
				"要轮换本地管理员口令，请在目标机器上运行 Windows LAPS 的重置（Reset-LapsPassword），由客户端写入并加密"
		}
	}
	return CodePasswordDerived,
		"这些属性是目录依据口令派生或保管的口令/凭据材料，不能直接写入（" + joinClean(attrs) + "）：请改写 unicodePwd 让目录自己生成",
		"导入里要设置账号口令，请写 unicodePwd（base64 的 UTF-16LE 带引号口令）"
}

func joinClean(names []string) string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, clipRunes(cleanText(n), 64))
	}
	return strings.Join(out, "、")
}

// rejectOrAllowPasswordAttrs 是写服务里口令类属性的统一闸门，取代原先「一律拒绝」的 rejectPasswordAttrs：
//   - 没有口令类属性 → 放行；
//   - 不在 LDIF 导入批次里（通用属性编辑、MCP 等）→ 一律拒绝并写审计，与 #17/#18 一致；
//   - 在导入批次里：口令派生材料（derivedPasswordAttrs）拒绝并写审计，其余放行，由后面的高风险确认、加密通道与值校验把关。
func (s *Service) rejectOrAllowPasswordAttrs(ctx context.Context, actor access.Actor, action, domainID, dn string, names []string) error {
	if importCover(ctx) == nil {
		if len(passwordNames(names)) == 0 {
			return nil
		}
		return s.rejectPasswordAttrs(ctx, actor, action, domainID, dn, names)
	}
	if d := derivedNames(names); len(d) > 0 {
		code, _, _ := derivedRejection(d)
		reason := "这些属性是目录依据口令派生或保管的口令/凭据材料，不能直接写入"
		if code == CodeLapsEncrypted {
			reason = "msLAPS-Encrypted* 是 Windows LAPS 加密生成的口令密文，不能直接写入（会让 LAPS 恢复失效）"
		}
		return s.guard.Reject(ctx, s.req(actor, action, domainID, "写入口令派生属性被拒绝", "Writing a derived password attribute was rejected", dn, map[string]any{"attributes": d}),
			code, reason)
	}
	return nil
}

// validatePasswordChanges 校验一次写入里口令类属性的值与组合（预览与执行共用，保证两边判定一致）。
// classes 是目标的 objectClass 值（新增时取记录里的，修改时取目录里读到的）。
// 返回的错误只含属性名与规则，不含任何值。
func validatePasswordChanges(changes []ldapx.Change, classes []string) error {
	var pwdChange, uacChange bool
	var uacNew uint32
	for _, c := range changes {
		k := attrKey(c.Attr)
		switch {
		case isDerivedPasswordAttr(k):
			return derivedPasswordErr([]string{c.Attr})
		case k == "useraccountcontrol":
			if v, ok := uacOf(c.Vals); ok && c.Op != ldapx.ModDelete {
				uacChange, uacNew = true, v
			}
		case IsPasswordAttribute(k):
			if k == "unicodepwd" {
				pwdChange = true
				if len(c.Vals) == 0 {
					return errs.New(CodePasswordInvalid, "unicodePwd 必须带一个口令值：不能用空值清除口令")
				}
				if c.Op != ldapx.ModDelete && len(c.Vals) != 1 {
					return errs.New(CodePasswordInvalid, "unicodePwd 只能写一个值")
				}
				for _, v := range c.Vals {
					if err := validateUnicodePwdWire(v); err != nil {
						return err
					}
				}
				continue
			}
			for _, v := range c.Vals {
				if v == "" {
					return errs.New(CodePasswordInvalid, "口令类属性 "+clipRunes(cleanText(c.Attr), 64)+" 的值不能为空")
				}
			}
		}
	}
	if pwdChange {
		if !hasAccountClass(classes) {
			return errs.New(CodePasswordKind, "只能给用户或计算机账号设置口令")
		}
		if uacChange && uacNew&uacPasswdNotReq != 0 {
			return errs.New(CodePasswordInvalid, "同一条记录里写口令的同时又带 PASSWD_NOTREQD（允许空口令）：设置了口令就不应再保留该标志").
				WithHint("请把 userAccountControl 里的 0x20 位去掉")
		}
	}
	return nil
}

// hasAccountClass 报告 objectClass 值里是否有可设口令的账号类（用户、计算机；inetOrgPerson 派生自 user）。
func hasAccountClass(classes []string) bool {
	for _, c := range classes {
		switch strings.ToLower(strings.TrimSpace(c)) {
		case "user", "computer", "inetorgperson":
			return true
		}
	}
	return false
}

// validateUnicodePwdWire 校验 unicodePwd 的线上取值：UTF-16LE 的「"口令"」，口令非空、≤256 个字符、无 NUL、无孤立代理项。
// 与 encodeUnicodePwd（#18）接受的口令是同一个集合。错误不含口令内容。
func validateUnicodePwdWire(raw string) error {
	if len(raw)%2 != 0 || len(raw) < 6 {
		return errs.New(CodePasswordInvalid, "unicodePwd 的值不是合法的口令编码（应为 UTF-16LE 的「\"口令\"」）")
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	defer clear(u)
	if u[0] != '"' || u[len(u)-1] != '"' {
		return errs.New(CodePasswordInvalid, "unicodePwd 的值不是合法的口令编码（口令两侧缺少双引号）")
	}
	inner := u[1 : len(u)-1]
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		switch {
		case c == 0:
			return errs.New(CodePasswordInvalid, "口令不能包含空字符")
		case c >= 0xD800 && c < 0xDC00:
			if i+1 >= len(inner) || inner[i+1] < 0xDC00 || inner[i+1] > 0xDFFF {
				return errs.New(CodePasswordInvalid, "口令必须是合法的 Unicode 文本")
			}
			i++
		case c >= 0xDC00 && c <= 0xDFFF:
			return errs.New(CodePasswordInvalid, "口令必须是合法的 Unicode 文本")
		}
	}
	rs := utf16.Decode(inner)
	defer clear(rs)
	if len(rs) > maxPasswordRunes {
		return errs.New(CodePasswordInvalid, fmt.Sprintf("口令超过 %d 个字符", maxPasswordRunes))
	}
	for _, r := range rs {
		if r == utf8.RuneError {
			return errs.New(CodePasswordInvalid, "口令必须是合法的 Unicode 文本")
		}
	}
	return nil
}

// passwordWriteRisk 是写口令类属性的附加风险（原因只含属性名）：每个口令类属性一条，写 unicodePwd 时再加 #18 的账号口令风险（计算机账户、特权账号）。
// 预览（check）与执行（ModifyEntry/AddEntry）用同一个函数，原因集合才会一致。
func passwordWriteRisk(changes []ldapx.Change, pre ldapx.Entry) WriteRisk {
	var r WriteRisk
	var hasPwd bool
	seen := map[string]bool{}
	for _, c := range changes {
		k := attrKey(c.Attr)
		if !IsPasswordAttribute(k) || seen[k] {
			continue
		}
		seen[k] = true
		name := clipRunes(cleanText(c.Attr), 64)
		r.add(fmt.Sprintf("写入口令类属性 %s（值不会显示，也不写入日志与审计）", name), fmt.Sprintf("Writing password attribute %s (the value is never shown, logged or audited)", name))
		hasPwd = hasPwd || k == "unicodepwd"
	}
	if hasPwd {
		r.merge(passwordRisk(pre))
		if passwordKeepsNotReq(changes, pre) {
			r.add(notReqWarnZH, notReqWarnEN)
		}
	}
	return r
}

// 账号原本带 PASSWD_NOTREQD 时，导入重置口令不隐式改 userAccountControl（导入只做文件里写明的事）：
// 但确认框必须逐个列出这些账号并提示，审计也记录这条提示（它是风险原因，随判定记录一起写入）。
const (
	notReqWarnZH = "该账号允许空口令（PASSWD_NOTREQD），重置后仍保留此标志"
	notReqWarnEN = "This account allows empty passwords (PASSWD_NOTREQD); the flag is kept after the reset"
)

// passwordKeepsNotReq 报告：这次写入会设置 unicodePwd，且写入之后账号仍带 PASSWD_NOTREQD（原本带且本次没清掉）。
// 同一条记录里「写口令又置位」已被 validatePasswordChanges 拒绝，所以这里只会是「原本就带」。
func passwordKeepsNotReq(changes []ldapx.Change, pre ldapx.Entry) bool {
	var hasPwd bool
	uac, ok := uacOf(pre.Get("userAccountControl"))
	for _, c := range changes {
		switch k := attrKey(c.Attr); {
		case k == "unicodepwd":
			hasPwd = true
		case k == "useraccountcontrol" && c.Op != ldapx.ModDelete:
			if v, ok2 := uacOf(c.Vals); ok2 {
				uac, ok = v, true
			}
		}
	}
	return hasPwd && ok && uac&uacPasswdNotReq != 0
}

// withClasses 返回带指定 objectClass 的条目副本（给新建/尚不存在的对象做风险判定用）。
func withClasses(e ldapx.Entry, classes []string) ldapx.Entry {
	out := ldapx.Entry{DN: e.DN, Attributes: map[string][]string{}}
	for k, v := range e.Attributes {
		out.Attributes[k] = v
	}
	out.Attributes["objectClass"] = classes
	return out
}

// wipeChanges 清零一组 LDAP 修改里口令类属性的值（尽力而为，见 secret.WipeString）。
func wipeChanges(changes []ldapx.Change) {
	for _, c := range changes {
		if IsPasswordAttribute(c.Attr) {
			secret.WipeStrings(c.Vals)
		}
	}
}

// wipeAttrChanges 清零一组 AttrChange 里口令类属性的值（含 base64 形式的副本）。
func wipeAttrChanges(changes []AttrChange) {
	for _, c := range changes {
		if IsPasswordAttribute(c.Attr) {
			secret.WipeStrings(c.Values)
		}
	}
}

// passwordExtra 是写入口令类属性时放进审计 Detail 的附加信息：只有属性名。
//
// 键名不能带 password/passwd/pwd/credential 等字样：审计脱敏按键名遮蔽，带这些字样的键会被整个写成 ***，审计就看不到属性名了。
func passwordExtra(pwNames []string, notReq bool) map[string]any {
	if len(pwNames) == 0 {
		return nil
	}
	m := map[string]any{"restricted_attributes": pwNames}
	if notReq {
		m["notreqd_warning"] = notReqWarnZH
	}
	return m
}

// mapPasswordWriteErr 在这次写入涉及 unicodePwd 时，把目录对口令的拒绝转成 #18 同一套可读错误（不含口令）。
func mapPasswordWriteErr(err error, changes []ldapx.Change) error {
	if err == nil {
		return nil
	}
	var hasPwd, changing bool
	for _, c := range changes {
		if isUnicodePwd(c.Attr) {
			hasPwd = true
			changing = changing || c.Op == ldapx.ModDelete
		}
	}
	if !hasPwd {
		return err
	}
	return mapPasswordErr(err, changing)
}

// wipeRecord 清零 LDIF 记录里口令类属性的值（解析结果里的副本）。调用后该记录不得再用于写入。
func wipeRecord(rec *ldif.Record) {
	for _, a := range rec.Attrs {
		if IsPasswordAttribute(a.Name) {
			secret.WipeStrings(a.Values)
		}
	}
	for _, m := range rec.Mods {
		if IsPasswordAttribute(m.Attr) {
			secret.WipeStrings(m.Values)
		}
	}
}
