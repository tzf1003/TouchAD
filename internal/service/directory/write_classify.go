package directory

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
)

// passwordAttrs 是只允许经「专门的改密流程」（#18）写入的口令类属性（小写基名）。
// 通用目录写入对它们一律拒绝：这些值的写入有专门的加密通道要求与二次确认，不能混在属性编辑里。
var passwordAttrs = map[string]bool{
	"unicodepwd": true, "userpassword": true, "unixuserpassword": true, "mssfu30password": true, "dbcspwd": true,
	"ntpwdhistory": true, "lmpwdhistory": true, "supplementalcredentials": true, "pek": true, "peklist": true,
	"ms-mcs-admpwd": true, "mslaps-password": true, "mslaps-encryptedpassword": true, "mslaps-encryptedpasswordhistory": true,
	"mslaps-encrypteddsrmpassword": true, "mslaps-encrypteddsrmpasswordhistory": true, "msds-managedpassword": true,
	"msfve-recoverypassword": true, "currentvalue": true, "priorvalue": true,
	"initialauthincoming": true, "initialauthoutgoing": true, "trustauthincoming": true, "trustauthoutgoing": true,
	"cleartextpassword": true, "msds-executescriptpassword": true, "ms-ds-executescriptpassword": true,
	"mspki-accountcredentials": true, "mspki-dpapimasterkeys": true, "mspki-roamingtimestamp": true,
}

// IsPasswordAttribute 报告属性是否必须经专门改密流程写入。
//   - 名字按小写基名比对（去掉 `;binary` 等选项与 `OID.` 前缀）；
//   - 数字 OID 写法（如 1.2.840.113556.1.4.90 = unicodePwd）按 internal/redact 的静态敏感 OID 清单判断，不能靠换写法绕过；
//   - 去掉连字符后再比一次（`msPKIAccountCredentials` 与 `msPKI-AccountCredentials` 等价）；
//   - `msLAPS-*` 里名字含 password 的一律算（含将来新增的加密口令/历史属性）。
func IsPasswordAttribute(name string) bool {
	k := attrKey(name)
	if passwordAttrs[k] {
		return true
	}
	if isNumericOID(k) {
		return IsSensitiveStatic(k)
	}
	flat := strings.ReplaceAll(k, "-", "")
	if strings.HasPrefix(flat, "mslaps") && strings.Contains(flat, "password") {
		return true
	}
	for pw := range passwordAttrs {
		if strings.ReplaceAll(pw, "-", "") == flat {
			return true
		}
	}
	return false
}

var attrNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,127}$`)

// 限额：防止一次写入塞进失控的数据量。
const (
	maxChangesPerWrite = 100
	maxValuesPerChange = 5000
	maxValueBytes      = 64 * 1024
)

// uacDanger 是 userAccountControl 里「放宽安全」的位（新置位时在确认框里逐条列出）。
var uacDanger = []struct {
	mask   uint32
	zh, en string
}{
	{0x20, "PASSWD_NOTREQD：账户可以没有口令", "PASSWD_NOTREQD: the account may have no password"},
	{0x80, "ENCRYPTED_TEXT_PWD_ALLOWED：允许可逆加密口令", "ENCRYPTED_TEXT_PWD_ALLOWED: reversible-encrypted password allowed"},
	{0x10000, "DONT_EXPIRE_PASSWORD：口令永不过期", "DONT_EXPIRE_PASSWORD: the password never expires"},
	{0x80000, "TRUSTED_FOR_DELEGATION：不受约束的委派", "TRUSTED_FOR_DELEGATION: unconstrained delegation"},
	{0x200000, "USE_DES_KEY_ONLY：只用弱的 DES 密钥", "USE_DES_KEY_ONLY: weak DES keys only"},
	{0x400000, "DONT_REQ_PREAUTH：不要求 Kerberos 预认证（可被离线爆破）", "DONT_REQ_PREAUTH: Kerberos pre-authentication not required (offline cracking)"},
	{0x1000000, "TRUSTED_TO_AUTH_FOR_DELEGATION：协议转换委派", "TRUSTED_TO_AUTH_FOR_DELEGATION: protocol-transition delegation"},
}

// privilegedRIDs 是特权组的 RID（Domain/Enterprise/Schema Admins、Administrators、各类 Operators、Group Policy Creator Owners、Cert Publishers 等）。
// 局限：只认「众所周知的 RID」与 adminCount=1。间接特权（经嵌套组成员关系获得）不靠 adminCount 识别：SDProp 只给受保护组的直接成员设置 adminCount（且约 60 分钟才生效），
// 嵌套进来的组不会被标记；这类情况由 write_membership.go 的 membershipRisk 沿 member 链（LDAP_MATCHING_RULE_IN_CHAIN）判定。
// DnsAdmins 之类 RID 不固定的组也识别不出来——这类组的成员变更按普通写处理，使用者需自行留意。
var privilegedRIDs = map[uint32]bool{512: true, 516: true, 517: true, 518: true, 519: true, 520: true, 526: true, 527: true, 544: true, 548: true, 549: true, 550: true, 551: true, 552: true}

// highRiskAttrs 是写入即视为高风险的属性（小写基名）→ 一句话原因（中, 英）。
var highRiskAttrs = map[string][2]string{
	"admincount":               {"adminCount：改变 AdminSDHolder 对该对象的保护状态", "adminCount: changes AdminSDHolder protection of this object"},
	"ntsecuritydescriptor":     {"nTSecurityDescriptor：改写访问控制（权限）", "nTSecurityDescriptor: rewrites the access control list (permissions)"},
	"sidhistory":               {"sIDHistory：可使账户继承其他域/账户的权限", "sIDHistory: lets the account inherit another identity's privileges"},
	"msds-allowedtodelegateto": {"msDS-AllowedToDelegateTo：配置约束委派", "msDS-AllowedToDelegateTo: configures constrained delegation"},
	"msds-allowedtoactonbehalfofotheridentity": {"msDS-AllowedToActOnBehalfOfOtherIdentity：配置基于资源的约束委派", "msDS-AllowedToActOnBehalfOfOtherIdentity: configures resource-based constrained delegation"},
	"primarygroupid":                {"primaryGroupID：改变主要组（可隐式加入特权组）", "primaryGroupID: changes the primary group (may implicitly join a privileged group)"},
	"objectclass":                   {"objectClass：改变对象类型", "objectClass: changes the object's type"},
	"gplink":                        {"gPLink：链接/取消链接组策略，影响范围内所有计算机与用户", "gPLink: links/unlinks Group Policy, affecting every computer and user in scope"},
	"gpoptions":                     {"gPOptions：改变组策略继承", "gPOptions: changes Group Policy inheritance"},
	"altsecurityidentities":         {"altSecurityIdentities：增加可映射到该账户的证书/凭据", "altSecurityIdentities: adds certificates/credentials that map to this account"},
	"msds-keycredentiallink":        {"msDS-KeyCredentialLink：影子凭据，可用于该账户的免口令认证", "msDS-KeyCredentialLink: shadow credentials enabling passwordless authentication as this account"},
	"serviceprincipalname":          {"servicePrincipalName：改变服务主体（Kerberos 服务身份）", "servicePrincipalName: changes the Kerberos service identity"},
	"msds-supportedencryptiontypes": {"msDS-SupportedEncryptionTypes：改变允许的 Kerberos 加密类型", "msDS-SupportedEncryptionTypes: changes allowed Kerberos encryption types"},
	"scriptpath":                    {"scriptPath：登录脚本，会在用户登录时执行", "scriptPath: logon script executed at user logon"},
	"gpcfilesyspath":                {"gPCFileSysPath：改变 GPO 的 SYSVOL 路径（可劫持组策略内容）", "gPCFileSysPath: changes the GPO's SYSVOL path (can hijack Group Policy content)"},
	"dnshostname":                   {"dNSHostName：改变计算机的 DNS 主机名（证书/Kerberos 冒充风险）", "dNSHostName: changes the computer's DNS host name (certificate/Kerberos impersonation risk)"},
	"msds-groupmsamembership":       {"msDS-GroupMSAMembership：决定谁能取回 gMSA 口令", "msDS-GroupMSAMembership: controls who can retrieve the gMSA password"},
	"msds-hostserviceaccount":       {"msDS-HostServiceAccount：把服务账户关联到主机", "msDS-HostServiceAccount: associates a service account with the host"},
	"userparameters":                {"userParameters：旧式用户参数（终端服务等）", "userParameters: legacy user parameters (Terminal Services etc.)"},
	"profilepath":                   {"profilePath：用户配置文件路径（UNC 路径劫持）", "profilePath: user profile path (UNC path hijacking)"},
	"homedirectory":                 {"homeDirectory：用户主目录路径（UNC 路径劫持）", "homeDirectory: user home directory path (UNC path hijacking)"},
}

// highRiskOnModify 是只在「修改已有对象」时算高风险的属性：新建用户时设置它们是常规操作，不必每次都弹框。
var highRiskOnModify = map[string][2]string{
	"grouptype":         {"groupType：改变组的类型与作用域（安全组/通讯组）", "groupType: changes the group's type and scope (security/distribution)"},
	"userprincipalname": {"userPrincipalName：改变已有账户的登录名（证书映射冒充风险）", "userPrincipalName: changes an existing account's logon name (certificate-mapping impersonation risk)"},
}

// structuralClasses 是「容器类」对象：移动/改名会影响其下全部对象的路径与组策略范围。
var structuralClasses = map[string]bool{"organizationalunit": true, "container": true, "builtindomain": true, "domaindns": true, "configuration": true, "lostandfound": true}

// WriteRisk 是对一次写入的风险判定结果。
type WriteRisk struct {
	High    bool
	Risks   []string
	RisksEN []string
}

func (r *WriteRisk) add(zh, en string) {
	r.High = true
	r.Risks = append(r.Risks, zh)
	r.RisksEN = append(r.RisksEN, en)
}

func hasClass(e ldapx.Entry, classes ...string) bool {
	for _, v := range e.Get("objectClass") {
		l := strings.ToLower(v)
		for _, c := range classes {
			if l == c {
				return true
			}
		}
	}
	return false
}

func isStructural(e ldapx.Entry) bool {
	for _, v := range e.Get("objectClass") {
		if structuralClasses[strings.ToLower(v)] {
			return true
		}
	}
	return false
}

// ridOf 取条目 objectSid 的末段（RID）。
func ridOf(e ldapx.Entry) (uint32, bool) {
	v := e.Get("objectSid")
	if len(v) == 0 {
		return 0, false
	}
	sid, err := adattr.SIDString([]byte(v[0]))
	if err != nil {
		return 0, false
	}
	i := strings.LastIndexByte(sid, '-')
	n, err := strconv.ParseUint(sid[i+1:], 10, 32)
	return uint32(n), err == nil && i >= 0
}

// isPrivileged 报告条目是特权组或受 AdminSDHolder 保护（adminCount=1）。
func isPrivileged(e ldapx.Entry) bool {
	if v := e.Get("adminCount"); len(v) > 0 && strings.TrimSpace(v[0]) == "1" {
		return true
	}
	if hasClass(e, "group") {
		if rid, ok := ridOf(e); ok && privilegedRIDs[rid] {
			return true
		}
	}
	return false
}

func uacOf(vals []string) (uint32, bool) {
	if len(vals) == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(vals[0]), 10, 64)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

// classifyChanges 判定对条目 pre（新建时为空条目）施加 changes 的风险。
// protected 是目标所在位置的附加风险（如位于 Configuration/Schema 命名上下文）。
func classifyChanges(pre ldapx.Entry, changes []ldapx.Change, sensitive map[string]bool) WriteRisk {
	var r WriteRisk
	seen := map[string]bool{}
	for _, c := range changes {
		k := attrKey(c.Attr)
		if seen[k] {
			continue
		}
		seen[k] = true
		if why, ok := highRiskAttrs[k]; ok && why[0] != "" {
			r.add(why[0], why[1])
		}
		if why, ok := highRiskOnModify[k]; ok && pre.DN != "" {
			r.add(why[0], why[1])
		}
		if sensitive[k] && !IsPasswordAttribute(k) {
			r.add(fmt.Sprintf("敏感属性 %s 的写入（值不会写入日志与审计）", c.Attr), fmt.Sprintf("Writing sensitive attribute %s (the value is never logged or audited)", c.Attr))
		}
		switch k {
		case "useraccountcontrol":
			oldV, _ := uacOf(pre.Get("userAccountControl"))
			newV, ok := uacOf(c.Vals)
			if !ok || c.Op == ldapx.ModDelete {
				r.add("userAccountControl 被清除或写入非法值", "userAccountControl is cleared or set to an invalid value")
				break
			}
			r.add(fmt.Sprintf("userAccountControl：%d → %d（账户状态与安全选项）", oldV, newV), fmt.Sprintf("userAccountControl: %d → %d (account state and security options)", oldV, newV))
			for _, d := range uacDanger {
				if newV&d.mask != 0 && oldV&d.mask == 0 {
					r.add("新置位 "+d.zh, "Newly set "+d.en)
				}
			}
			// 启用一个仍带 PASSWD_NOTREQD 的账户：可能得到可用空口令登录的启用账户（类型化的启用会先清除该位或拒绝）。
			if oldV&uacDisabled != 0 && newV&uacDisabled == 0 && newV&uacPasswdNotReq != 0 && oldV&uacPasswdNotReq != 0 {
				r.add("启用的账户仍带 PASSWD_NOTREQD：它可能没有口令，启用后可用空口令登录", "Enabling an account that still has PASSWD_NOTREQD: it may have no password and could sign in with an empty one")
			}
		case "member":
			if isPrivileged(pre) {
				r.add("修改特权组/受保护组的成员（会授予或收回管理权限）", "Changing membership of a privileged/protected group (grants or revokes administrative rights)")
			}
		}
	}
	return r
}

// systemFlags 里「禁止删除/移动/改名」的位，数值对照 MS-ADTS §2.2.10 systemFlags：
//
//	FLAG_DISALLOW_DELETE        0x80000000
//	FLAG_CONFIG_ALLOW_RENAME    0x40000000（配置 NC：允许改名，与本判断无关）
//	FLAG_CONFIG_ALLOW_MOVE      0x20000000（配置 NC：允许移动，与本判断无关）
//	FLAG_CONFIG_ALLOW_LIMITED_MOVE 0x10000000
//	FLAG_DOMAIN_DISALLOW_RENAME 0x08000000
//	FLAG_DOMAIN_DISALLOW_MOVE   0x04000000
//
// 配置 NC 对象默认禁止改名/移动、需 ALLOW 位才放行，这里不据此升级（服务器本身会拒绝）。
const (
	sysFlagDisallowDelete = 0x80000000
	sysFlagDisallowRename = 0x08000000
	sysFlagDisallowMove   = 0x04000000
)

// 域控计算机账户的 userAccountControl 位（SERVER_TRUST_ACCOUNT、PARTIAL_SECRETS_ACCOUNT=RODC）。
const uacDomainController = 0x2000 | 0x4000000

// classifyStructural 判定目标对象本身（op = delete/move/rename）带来的风险。
func classifyStructural(pre ldapx.Entry, op string) WriteRisk {
	var r WriteRisk
	if isStructural(pre) {
		r.add("目标是容器/OU：其下对象的路径与组策略范围会随之改变", "The target is a container/OU: paths and Group Policy scope of everything below it change")
	}
	if isPrivileged(pre) {
		r.add("目标是特权组或受 AdminSDHolder 保护（adminCount=1）的对象", "The target is a privileged group or AdminSDHolder-protected (adminCount=1)")
	}
	if strings.EqualFold(strings.TrimSpace(first(pre, "isCriticalSystemObject")), "TRUE") {
		r.add("目标是关键系统对象（isCriticalSystemObject=TRUE，如内置账户/组）：改动可能破坏域的基本功能", "The target is a critical system object (isCriticalSystemObject=TRUE, e.g. built-in accounts/groups): changing it can break core domain functions")
	}
	if u, ok := uacOf(pre.Get("userAccountControl")); ok && u&uacDomainController != 0 {
		r.add("目标是域控制器的计算机账户：移动/改名/删除会破坏该域控的复制与认证", "The target is a domain controller's computer account: moving/renaming/deleting it breaks that DC's replication and authentication")
	}
	if v := pre.Get("systemFlags"); len(v) > 0 {
		if n, err := strconv.ParseInt(strings.TrimSpace(v[0]), 10, 64); err == nil {
			f := uint32(n)
			if (op == "delete" && f&sysFlagDisallowDelete != 0) || (op == "move" && f&sysFlagDisallowMove != 0) || (op == "rename" && f&sysFlagDisallowRename != 0) {
				r.add("systemFlags 标明该对象禁止此操作（系统对象），服务器通常会拒绝", "systemFlags marks this object as disallowing this operation (a system object); the server will usually refuse")
			}
		}
	}
	return r
}

func (r *WriteRisk) merge(o WriteRisk) {
	r.High = r.High || o.High
	r.Risks = append(r.Risks, o.Risks...)
	r.RisksEN = append(r.RisksEN, o.RisksEN...)
}
