package ldapx

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// CodePinMismatch 是服务器证书公钥与固定值不符的错误码。
const CodePinMismatch = "ldap.tls.pin_mismatch"

var adDataCode = regexp.MustCompile(`(?i)data ([0-9a-f]{3})`)

// classifyBind 把绑定失败翻译成诊断（LDAP 结果码 + AD 扩展 data 子码）。
func classifyBind(err error) *diag.Error {
	var le *goldap.Error
	if !errors.As(err, &le) {
		if errors.Is(err, context.Canceled) {
			return diag.New(diag.StageBind, "ldap.cancelled", "绑定已取消", "", false, err)
		}
		return diag.New(diag.StageBind, "ldap.bind.failed", "绑定失败", "检查网络与服务器状态", true, err)
	}
	text := le.Error()
	if le.Err != nil {
		text = le.Err.Error()
	}
	// 真实 Windows 域控在 LdapEnforceChannelBinding=2 时以 result code 49 + 80090346 拒绝（winlab 实测），
	// 必须先于按结果码的分支判断，否则会被当成口令错误。
	if strings.Contains(text, "80090346") {
		return diag.New(diag.StageBind, "ldap.bind.channel_binding", "域控拒绝了 Kerberos 绑定的 TLS 通道绑定（channel binding）",
			"TouchAD 已在 LDAPS/StartTLS 上发送 tls-server-end-point 通道绑定；被拒多半是 TLS 在中间被终止（负载均衡、代理、安全设备），"+
				"导致我们看到的证书不是域控自己出示的证书。请直连域控，或让 TLS 透传到域控", false, err)
	}
	switch le.ResultCode {
	case goldap.LDAPResultStrongAuthRequired:
		return diag.New(diag.StageBind, "ldap.bind.strong_auth_required", "域控要求签名或加密，不接受这条连接上的绑定",
			"域控要求签名或加密。TouchAD 不在明文 389 上做 SASL 签名/封装，请改用 LDAPS 或 StartTLS；"+
				"若该域控没有可用证书，需先给域控签发服务器证书（如 AD CS）——不要为此放宽域控的「LDAP 服务器签名要求」", false, err)
	case goldap.LDAPResultInvalidCredentials:
		if m := adDataCode.FindStringSubmatch(text); m != nil {
			switch strings.ToLower(m[1]) {
			case "52e":
				return diag.New(diag.StageBind, "ldap.bind.invalid_credentials", "用户名或口令错误", "核对用户名与口令；使用 DN 或 UPN（user@domain）", false, err)
			case "525":
				return diag.New(diag.StageBind, "ldap.bind.user_not_found", "用户不存在", "核对用户名与域", false, err)
			case "530", "531":
				return diag.New(diag.StageBind, "ldap.bind.logon_restricted", "该账户当前不允许登录（时间或工作站限制）", "联系域管理员", false, err)
			case "532", "701":
				return diag.New(diag.StageBind, "ldap.bind.password_expired", "口令或账户已过期", "先修改口令或联系域管理员", false, err)
			case "533":
				return diag.New(diag.StageBind, "ldap.bind.account_disabled", "账户已被禁用", "联系域管理员启用该账户", false, err)
			case "773":
				return diag.New(diag.StageBind, "ldap.bind.must_change_password", "必须先修改口令", "先修改口令后再重试", false, err)
			case "775":
				return diag.New(diag.StageBind, "ldap.bind.account_locked", "账户已被锁定", "等待锁定时间结束或联系域管理员解锁", false, err)
			}
		}
		return diag.New(diag.StageBind, "ldap.bind.invalid_credentials", "用户名或口令错误", "核对用户名与口令", false, err)
	case goldap.LDAPResultInappropriateAuthentication:
		return diag.New(diag.StageBind, "ldap.bind.inappropriate_auth", "服务器不接受这种认证方式", "换用其他认证方式", false, err)
	case goldap.LDAPResultUnwillingToPerform:
		return diag.New(diag.StageBind, "ldap.bind.unwilling", "服务器拒绝执行绑定", "多半是服务器策略要求加密连接；改用 LDAPS 或 StartTLS", false, err)
	}
	return diag.New(diag.StageBind, "ldap.bind.failed", "绑定失败", "查看本地日志获取详情", false, err)
}

// classifyTLS 把握手失败翻译成诊断。
// 固定模式下 pin 不符优先于一切其他分类：不给出「跳过校验」之类的退路（只提示核对后替换 pin 或导入 CA）。
func classifyTLS(err error, ep Endpoint, startTLS bool, obs *certpin.Observer) *diag.Error {
	host := ep.Host
	var me *certpin.MismatchError
	if errors.As(err, &me) || (obs != nil && obs.Mismatched()) {
		return diag.New(diag.StageTLS, CodePinMismatch, "服务器证书的公钥与已固定的指纹不一致，连接已中止，未发送任何凭据",
			"可能是证书正常轮换（换了密钥），也可能是中间人攻击。请带外核对新证书的指纹；确认无误后「替换固定」，或导入签发它的 CA", false, err)
	}
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	code := "ldap.tls.handshake_failed"
	msg, hint := "TLS 握手失败", "确认该端口确实提供 TLS；检查证书与服务器配置"
	switch {
	case errors.As(err, &ua):
		code, msg, hint = "ldap.tls.unknown_authority", "服务器证书不受信任（颁发者未知）", "在域设置里导入域的根 CA 证书；不建议关闭证书校验"
	case errors.As(err, &hn):
		code, msg, hint = "ldap.tls.hostname_mismatch", "服务器证书与主机名 "+host+" 不匹配", "用证书里列出的主机名连接（FQDN），而不是 IP；IP 连接时用「服务器地址」覆盖"
	case errors.As(err, &ci) && ci.Reason == x509.Expired:
		code, msg, hint = "ldap.tls.cert_expired", "服务器证书已过期或尚未生效", "更换域控证书；同时检查本机时间"
	// go-ldap 的 StartTLS 把握手错误用 %v 格式化成字符串，类型信息丢失，只能按文本兜底。
	case strings.Contains(err.Error(), "x509: certificate signed by unknown authority"):
		code, msg, hint = "ldap.tls.unknown_authority", "服务器证书不受信任（颁发者未知）", "在域设置里导入域的根 CA 证书；不建议关闭证书校验"
	case strings.Contains(err.Error(), "x509: certificate is valid for"), strings.Contains(err.Error(), "x509: certificate is not valid for"):
		code, msg, hint = "ldap.tls.hostname_mismatch", "服务器证书与主机名 "+host+" 不匹配", "用证书里列出的主机名连接（FQDN），而不是 IP；IP 连接时用「服务器地址」覆盖"
	case strings.Contains(err.Error(), "x509: certificate has expired"):
		code, msg, hint = "ldap.tls.cert_expired", "服务器证书已过期或尚未生效", "更换域控证书；同时检查本机时间"
	case errors.Is(err, context.DeadlineExceeded):
		code, msg, hint = "ldap.tls.timeout", "TLS 握手超时", "检查网络与防火墙"
	}
	if startTLS && code == "ldap.tls.handshake_failed" {
		code, msg, hint = "ldap.tls.starttls_failed", "服务器不接受 StartTLS 升级", "确认域控已配置证书并允许 StartTLS；不会自动回退到明文"
	}
	return diag.New(diag.StageTLS, code, msg, hint, false, err)
}

// PlaintextRefusal 返回明文绑定被策略拒绝的诊断，供上层（Guard 已先行拒绝时）在分阶段结果里展示同样的文案。
func PlaintextRefusal(kind AuthKind) *diag.Error { return refusePlaintext(kind) }

// refusePlaintext 是明文绑定的策略拒绝（发生在任何网络 I/O 之前）。
func refusePlaintext(kind AuthKind) *diag.Error {
	what := "口令"
	if kind == AuthKerberos || kind == AuthKerberosSSPI {
		what = "Kerberos 认证"
	}
	return diag.New(diag.StageBind, "ldap.bind.plaintext_refused", "明文 LDAP 连接上默认不发送"+what,
		"请改用 LDAPS 或 StartTLS；确实无法加密时，可在域设置里开启「允许明文绑定」（高风险，Kerberos 在此只保护口令，不保护会话内容）", false,
		fmt.Errorf("plaintext %s bind refused by client policy", kind))
}

// RejectPlainUnicodePwd 预留给 Phase 3 的重置密码：unicodePwd 修改只允许在已加密连接上进行。
func RejectPlainUnicodePwd(secure bool, attrs []string) error {
	if secure {
		return nil
	}
	for _, a := range attrs {
		if strings.EqualFold(a, "unicodePwd") {
			return diag.New(diag.StageBind, "ldap.modify.insecure_password", "重置口令必须经 LDAPS 或 StartTLS", "改用加密连接", false, nil)
		}
	}
	return nil
}

// IsConnError 报告 err 是否意味着连接本身已不可用（对端断开、超时、网络错误），而非目录对该请求的业务性拒绝。
// 连接池据此丢弃并重建连接。
func IsConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false // 调用方取消不代表连接坏了
	}
	if goldap.IsErrorWithCode(err, goldap.ErrorNetwork) || goldap.IsErrorWithCode(err, goldap.LDAPResultBusy) ||
		goldap.IsErrorWithCode(err, goldap.LDAPResultUnavailable) || goldap.IsErrorWithCode(err, goldap.ErrorUnexpectedResponse) {
		return true
	}
	var ne net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.As(err, &ne)
}

// ResultKind 把 LDAP 结果码归类为稳定的短名，服务层据此映射用户可读错误；无法归类返回空串。
func ResultKind(err error) string {
	switch {
	case err == nil:
		return ""
	case goldap.IsErrorWithCode(err, goldap.LDAPResultNoSuchObject):
		return "no_such_object"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultInsufficientAccessRights):
		return "insufficient_access"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded):
		return "size_limit"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultTimeLimitExceeded):
		return "time_limit"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidDNSyntax):
		return "invalid_dn"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultFilterError), goldap.IsErrorWithCode(err, goldap.LDAPResultProtocolError):
		return "invalid_filter"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultOperationsError):
		return "operations_error"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultUnwillingToPerform):
		return "unwilling"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultEntryAlreadyExists):
		return "entry_exists"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultConstraintViolation):
		return "constraint"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultNotAllowedOnNonLeaf):
		return "not_leaf"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultNoSuchAttribute):
		return "no_such_attribute"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultAttributeOrValueExists):
		return "value_exists"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultUndefinedAttributeType):
		return "undefined_attribute"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidAttributeSyntax):
		return "invalid_syntax"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultObjectClassViolation):
		return "object_class_violation"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultNamingViolation):
		return "naming_violation"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultNotAllowedOnRDN):
		return "not_allowed_on_rdn"
	}
	return ""
}
