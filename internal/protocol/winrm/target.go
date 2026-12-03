// Package winrm 是 WinRM（WS-Management / WinRS）协议客户端的 spike 原型（#23），后续由 #27 产品化。
//
// 它是协议层：不依赖业务、权限与存储；写操作与远程操作的 Guard/审计由 service 层负责（ARCHITECTURE.md §3、§6.3）。
// 当前封装 github.com/masterzen/winrm（Apache-2.0）的 WinRS 能力，对外只暴露本包类型，换底层实现不影响调用方。
// 结论与取舍见 docs/spikes/winrm-psrp.md。
package winrm

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
	"github.com/tzf1003/touchad/internal/secret"
)

// Auth 是 WinRM 认证方式。绝不支持以哈希/票据代替口令（ARCHITECTURE.md §6.2）。
type Auth string

const (
	// AuthNTLM 是 NTLMv2 + 消息级加密（HTTP 5985 上封装；HTTPS 上依赖 TLS）。口令认证，不是 pass-the-hash。
	AuthNTLM Auth = "ntlm"
	// AuthKerberos 是 Kerberos（Negotiate）+ 消息级加密，仅 HTTP；SPN 为 HTTP/<Host>，Host 必须是 FQDN。
	AuthKerberos Auth = "kerberos"
	// AuthBasic 是 HTTP Basic，只允许在 HTTPS 上使用（本地账号）。
	AuthBasic Auth = "basic"
)

// TLSOptions 是 HTTPS 的校验选项；语义与 ldapx.TLSOptions 一致（ARCHITECTURE.md §6.1）。
type TLSOptions struct {
	CAPEM      string // 额外信任的 CA（PEM，可多段）；与系统根证书并用
	SkipVerify bool   // 跳过证书校验（高风险，须经 Guard 与原生确认）
	// Pins 非空即固定模式：只比对叶证书 SPKI SHA-256，不符即握手失败，绝不回退（见 certpin.Apply）。
	Pins     []string
	Observer *certpin.Observer
}

// Target 描述一个要连接的 WinRM 端点。
type Target struct {
	Host string // 主机名；Kerberos 的 SPN HTTP/<Host> 与 TLS 校验用，Kerberos 必须是 FQDN；本包不用它拨号
	// Addr 是已授权的拨号地址，必填（零值在 Validate 中拒绝）：只能由 access.Guard.AuthorizeDial 给出，
	// 本包不做 DNS，也不自己决定连哪个地址（#26，ARCHITECTURE.md §6.3）。
	Addr     dialaddr.Addr
	Port     int // 0 → HTTP 5985 / HTTPS 5986
	HTTPS    bool
	Auth     Auth
	Username string // NTLM/Basic：本地账号 "user"、"HOST\\user" 或 "DOMAIN\\user"；Kerberos：sAMAccountName（不带域）
	Password secret.Bytes

	Realm string     // Kerberos：凭据 realm（krb5 的 default_realm），大写
	KDCs  []kerb.KDC // Kerberos：凭据 realm 的已放行 KDC 地址（必填；由 access.Guard 从已保存的域配置解析，本包不做 DNS）
	// Kerberos：资产所在域（及凭据 realm 所在域）的其它区域与 [domain_realm] 映射，由 access.Guard.AuthorizeKDC 给出（T17）。
	// 区域与映射只来自已保存的域配置；没有就只用凭据 realm。
	Realms       []kerb.Realm
	DomainRealms []kerb.DomainRealm

	TLS TLSOptions

	// OperationTimeout 是 WS-Man 单次 Receive 长轮询的服务器侧超时，默认 15s。
	// 取消与 stdin 写入要等当前长轮询返回（底层传输串行化请求），所以它也是取消延迟的上限，见 docs/spikes/winrm-psrp.md。
	OperationTimeout time.Duration
}

// Validate 检查组合是否合法，并拒绝不安全的组合。
func (t Target) Validate() error {
	if strings.TrimSpace(t.Host) == "" {
		return errors.New("winrm: host is required")
	}
	if t.Username == "" || t.Password.IsEmpty() {
		return errors.New("winrm: username and password are required")
	}
	switch t.Auth {
	case AuthNTLM:
	case AuthBasic:
		if !t.HTTPS {
			return errors.New("winrm: basic auth is only allowed over HTTPS (would send the password in clear text)")
		}
	case AuthKerberos:
		if t.HTTPS {
			return errors.New("winrm: kerberos over HTTPS is not supported by this prototype (no pinning hook in the transport); use HTTP with message encryption")
		}
		if strings.TrimSpace(t.Realm) == "" || len(t.KDCs) == 0 {
			return errors.New("winrm: kerberos needs realm and at least one KDC")
		}
		// 区域名/KDC 会被原样写进 krb5.conf：在这里（大写化之前）就校验，不等到建连接——
		// 先转大写再校验会让 ı(U+0131)、ſ(U+017F) 这类字符悄悄变成 ASCII 的 I、S。Krb5Conf 对原始值校验。
		if _, err := kerb.KrbConf(t.Realm, t.kerbRealms(), t.DomainRealms); err != nil {
			return fmt.Errorf("winrm: %w", err)
		}
		if !strings.Contains(strings.Trim(t.Host, "."), ".") {
			return fmt.Errorf("winrm: kerberos needs a fully-qualified host name for the HTTP/%s SPN", t.Host)
		}
	default:
		return fmt.Errorf("winrm: unknown auth %q", t.Auth)
	}
	if !t.Addr.Valid() {
		return errors.New("winrm: no authorized dial address (addresses come from access.Guard)")
	}
	return nil
}

// krbRealm 是规范化（去空白、大写）后的 Kerberos 区域名；只在 Validate 通过之后使用。
func (t Target) krbRealm() string { return strings.ToUpper(strings.TrimSpace(t.Realm)) }

// kerbRealms 是 krb5.conf [realms] 要列出的区域：凭据 realm（带 KDC）加上 AuthorizeKDC 给出的其它区域。
func (t Target) kerbRealms() []kerb.Realm {
	return append([]kerb.Realm{{Name: t.Realm, KDCs: t.KDCs}}, t.Realms...)
}

func (t Target) port() int {
	if t.Port != 0 {
		return t.Port
	}
	if t.HTTPS {
		return 5986
	}
	return 5985
}

func (t Target) opTimeout() time.Duration {
	if t.OperationTimeout > 0 {
		return t.OperationTimeout
	}
	return 15 * time.Second
}
