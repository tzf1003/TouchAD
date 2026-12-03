// Package kerb 用 gokrb5 以口令向 KDC 取 TGT，并把失败翻译成可读诊断。
//
// 配置全部在内存里生成，不读也不写 krb5.conf 或凭据缓存。KDC 只接受已放行的地址（dialaddr.Addr）；
// 名字解析与 SRV 发现只在 access.Guard 里完成，本包不做任何 DNS。
// Initiator（gss.go）是我们自己的 SASL/GSSAPI 发起方：带 mutual-required 与 TLS channel binding，并校验 AP-REP；上层只允许 Kerberos 走 LDAPS/StartTLS（ARCHITECTURE.md §6.2）。
package kerb

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/secret"
)

// KDC 是一台已放行的 KDC 地址。Port 为 0 时用 Kerberos 默认端口 88。
type KDC struct {
	Addr dialaddr.Addr
	Port int
}

// Realm 是 krb5.conf 的一个 [realms] 条目；KDC 只能是已放行的地址。
type Realm struct {
	Name string // 区域名，大小写不敏感（输出时大写）
	KDCs []KDC
}

// DomainRealm 是 [domain_realm] 的一条：该 DNS 域下的主机属于哪个区域。服务主体据此落到资产所属区域，不做 DNS 查询。
type DomainRealm struct {
	Domain string // 小写 DNS 域名，不带前导点，如 win.test
	Realm  string // 区域名
}

// Config 是一次登录所需的全部信息。
type Config struct {
	Realm        string // 凭据所在区域（default_realm），如 CORP.EXAMPLE.COM
	Username     string // 不带域前缀的主体名（sAMAccountName 或 UPN 的用户部分）
	Password     secret.Bytes
	KDCs         []KDC         // 凭据区域的已放行 KDC；为空则登录失败，不做 SRV 发现
	Realms       []Realm       // 其余已放行的区域（资产所属域）；不得与 Realm 重名
	DomainRealms []DomainRealm // [domain_realm] 映射
	Timeout      time.Duration
}

// Session 是登录后的会话，可交给 gssapi 做 SASL 绑定。
type Session struct {
	Client *client.Client
	KDC    string
}

// Close 销毁会话（清掉内存里的票据与密钥）。
func (s *Session) Close() {
	if s != nil && s.Client != nil {
		s.Client.Destroy()
	}
}

// Login 执行 AS 交换并上报 kerberos 阶段。
func Login(ctx context.Context, cfg Config, report diag.Reporter) (*Session, error) {
	start := time.Now()
	fail := func(e *diag.Error) (*Session, error) {
		report.Report(diag.Fail(diag.StageKerberos, time.Since(start), e))
		return nil, e
	}
	realm := strings.TrimSpace(cfg.Realm)
	if realm == "" {
		return fail(diag.New(diag.StageKerberos, "ldap.kerberos.no_realm", "未配置 Kerberos 区域（Realm）",
			"在域设置里填写大写的区域名，通常就是 DNS 域名的大写形式", false, nil))
	}
	if cfg.Username == "" || cfg.Password.IsEmpty() {
		return fail(diag.New(diag.StageKerberos, "ldap.kerberos.no_credential", "Kerberos 需要用户名和口令",
			"为该域选择一个口令凭据", false, nil))
	}
	if len(cfg.KDCs) == 0 {
		return fail(diag.New(diag.StageKerberos, "ldap.kerberos.kdc_not_found", "没有可用的 KDC",
			"在域设置里填写 KDC 地址（通常就是域控）；KDC 只从已保存的域配置里解析", false, nil))
	}
	realms := append([]Realm{{Name: realm, KDCs: cfg.KDCs}}, cfg.Realms...)
	for _, r := range realms {
		for _, k := range r.KDCs {
			if !k.Addr.Valid() {
				return fail(diag.New(diag.StageKerberos, diag.CodeAddrUnauthorized, "没有已授权的 KDC 地址",
					"KDC 必须来自已保存的域配置并经过授权检查", false, nil))
			}
		}
	}
	// KrbConf 先校验原始区域名再大写（见其注释）。
	text, kerr := KrbConf(realm, realms, cfg.DomainRealms)
	if kerr != nil {
		return fail(diag.New(diag.StageKerberos, "ldap.kerberos.config", "生成 Kerberos 配置失败", "检查区域名与 KDC 地址格式", false, kerr))
	}
	conf, cerr := config.NewFromString(text)
	if cerr != nil {
		return fail(diag.New(diag.StageKerberos, "ldap.kerberos.config", "生成 Kerberos 配置失败", "检查区域名与 KDC 地址格式", false, cerr))
	}
	realm = strings.ToUpper(realm)
	kdcs := make([]string, 0, len(cfg.KDCs))
	for _, k := range cfg.KDCs {
		kdcs = append(kdcs, hostPort(k))
	}

	cl := client.NewWithPassword(cfg.Username, realm, string(cfg.Password.Reveal()), conf, client.DisablePAFXFAST(true))
	done := make(chan error, 1)
	go func() { done <- cl.Login() }()
	var lerr error
	select {
	case lerr = <-done:
	case <-ctx.Done():
		go func() { <-done; cl.Destroy() }() // gokrb5 不支持取消：放弃等待，登录结束后再销毁
		return fail(diag.New(diag.StageKerberos, "ldap.kerberos.cancelled", "Kerberos 登录已取消", "", false, ctx.Err()))
	}
	if lerr != nil {
		cl.Destroy()
		return fail(Classify(lerr, realm))
	}
	report.Report(diag.OK(diag.StageKerberos, time.Since(start), fmt.Sprintf("已获得 %s@%s 的 TGT（KDC %s）", cfg.Username, realm, strings.Join(kdcs, ", "))))
	return &Session{Client: cl, KDC: kdcs[0]}, nil
}

// hostPort 返回 KDC 的 "IP:端口"（IPv6 带方括号）；端口为 0 时用 88。
func hostPort(k KDC) string {
	port := k.Port
	if port == 0 {
		port = 88
	}
	return net.JoinHostPort(k.Addr.String(), strconv.Itoa(port))
}

// ValidRealm 检查去掉首尾空白后的区域名：非空，只含 ASCII 可见字符，且不含 krb5.conf 的语法字符 = { } # ;（防止配置注入）。
// 必须对原始输入调用，不能先大写：ı(U+0131)、ſ(U+017F) 大写后会变成 ASCII 的 I、S。
func ValidRealm(realm string) error {
	realm = strings.TrimSpace(realm)
	if realm == "" {
		return errors.New("kerb: 区域名为空")
	}
	for _, r := range realm {
		if r <= ' ' || r >= 0x7f || strings.ContainsRune("={}#;", r) {
			return fmt.Errorf("kerb: 区域名含非法字符 %q", r)
		}
	}
	return nil
}

// KrbConf 生成内存中的多区域 krb5.conf（winrm 的 Kerberos 也复用它）。
// defaultRealm 是凭据所在区域；realms 列出可用区域及其已放行 KDC，必须包含 defaultRealm；domains 把 DNS 域映射到区域（[domain_realm]），映射目标必须在 realms 里。
// 区域名先校验再大写（大写化写在 ValidRealm 之后）。dns_lookup_kdc 与 dns_lookup_realm 都关闭：KDC 只能是这里给出的 IP 字面量，本包不做任何 DNS。
// udp_preference_limit=1 强制走 TCP，避免大票据在 UDP 上分片失败。
func KrbConf(defaultRealm string, realms []Realm, domains []DomainRealm) (string, error) {
	if err := ValidRealm(defaultRealm); err != nil {
		return "", err
	}
	def := strings.ToUpper(strings.TrimSpace(defaultRealm))
	var b strings.Builder
	b.WriteString("[libdefaults]\n  default_realm = " + def + "\n  dns_lookup_kdc = false\n  dns_lookup_realm = false\n  udp_preference_limit = 1\n  forwardable = true\n  rdns = false\n")
	b.WriteString("[realms]\n")
	listed := make(map[string]bool, len(realms))
	for _, r := range realms {
		if err := ValidRealm(r.Name); err != nil {
			return "", err
		}
		name := strings.ToUpper(strings.TrimSpace(r.Name))
		if listed[name] {
			return "", fmt.Errorf("kerb: 区域 %s 重复", name)
		}
		listed[name] = true
		if len(r.KDCs) == 0 {
			return "", errors.New("kerb: 没有 KDC")
		}
		b.WriteString("  " + name + " = {\n")
		for _, k := range r.KDCs {
			if !k.Addr.Valid() {
				return "", errors.New("kerb: KDC 地址未经授权")
			}
			if k.Port < 0 || k.Port > 65535 {
				return "", fmt.Errorf("kerb: KDC 端口越界 %d", k.Port)
			}
			b.WriteString("    kdc = " + hostPort(k) + "\n")
		}
		b.WriteString("  }\n")
	}
	if !listed[def] {
		return "", errors.New("kerb: 默认区域 " + def + " 没有列出 KDC")
	}
	if len(domains) > 0 {
		b.WriteString("[domain_realm]\n")
		for _, d := range domains {
			dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.Domain), "."))
			if !validDomain(dom) {
				return "", fmt.Errorf("kerb: 域名非法 %q", d.Domain)
			}
			if err := ValidRealm(d.Realm); err != nil {
				return "", err
			}
			r := strings.ToUpper(strings.TrimSpace(d.Realm))
			if !listed[r] {
				return "", fmt.Errorf("kerb: 域 %s 所属区域 %s 没有列出 KDC", dom, r)
			}
			b.WriteString("  " + dom + " = " + r + "\n  ." + dom + " = " + r + "\n")
		}
	}
	return b.String(), nil
}

// validDomain 只接受小写的 LDH 标签组成的 DNS 名（调用方先转小写），不让配置语法字符进入 [domain_realm]。
func validDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Krb5Conf 是只有一个区域的 KrbConf（凭据区域即唯一区域）。
func Krb5Conf(realm string, kdcs []KDC) (string, error) {
	return KrbConf(realm, []Realm{{Name: realm, KDCs: kdcs}}, nil)
}

// Classify 把 gokrb5 的错误翻译成诊断。
func Classify(err error, realm string) *diag.Error {
	msg := err.Error()
	has := func(s string) bool { return strings.Contains(msg, s) }
	switch {
	case has("KDC_ERR_PREAUTH_FAILED"):
		return diag.New(diag.StageKerberos, "ldap.kerberos.bad_credentials", "Kerberos 认证失败：用户名或口令错误",
			"核对用户名与口令；注意口令大小写与 Caps Lock", false, err)
	case has("KDC_ERR_C_PRINCIPAL_UNKNOWN"):
		return diag.New(diag.StageKerberos, "ldap.kerberos.principal_unknown", "KDC 不认识该用户",
			"核对用户名与 Realm（"+realm+"）；用户名不要带域前缀", false, err)
	case has("KRB_AP_ERR_SKEW"), has("KDC_ERR_CLOCK_SKEW"), has("Clock skew"):
		return diag.New(diag.StageKerberos, "ldap.kerberos.clock_skew", "本机与域控的时间相差过大（Kerberos 允许约 5 分钟）",
			"同步本机时间（NTP）后重试", false, err)
	case has("KDC_ERR_S_PRINCIPAL_UNKNOWN"):
		return diag.New(diag.StageKerberos, "ldap.kerberos.service_principal_unknown", "KDC 不认识该服务主体（SPN ldap/<服务器地址> 不存在）",
			"用域控的真实 FQDN 连接；通过别名、CNAME、负载均衡名或 IP 连接时，在域设置里用「服务器地址」覆盖为域控的 FQDN", false, err)
	case has("KDC_ERR_CLIENT_REVOKED"):
		return diag.New(diag.StageKerberos, "ldap.kerberos.account_disabled", "账户已被锁定或禁用", "联系域管理员解锁或启用该账户", false, err)
	case has("KDC_ERR_KEY_EXPIRED"), has("KDC_ERR_KEY_EXP"):
		return diag.New(diag.StageKerberos, "ldap.kerberos.password_expired", "口令已过期", "先修改口令再重试", false, err)
	case has("KDC_ERR_ETYPE_NOSUPP"):
		return diag.New(diag.StageKerberos, "ldap.kerberos.etype_unsupported", "KDC 与客户端没有共同支持的加密类型",
			"域控可能只允许 AES；检查账户的加密类型设置", false, err)
	case has("no KDCs defined in configuration for realm"):
		return diag.New(diag.StageKerberos, "ldap.kerberos.realm_unlisted", "票据交换需要一个没有配置 KDC 的区域",
			"P3 只支持凭据区域与资产所属域之间的直接转介；在域设置里为该区域配置 KDC，或改用该区域的凭据", false, err)
	case has("Networking_Error"), has("communicating with KDC"), has("connection refused"), has("i/o timeout"):
		return diag.New(diag.StageKerberos, "ldap.kerberos.kdc_unreachable", "无法连接 KDC（TCP/UDP 88）",
			"检查 KDC 地址与防火墙；KDC 通常就是域控", true, err)
	}
	return diag.New(diag.StageKerberos, "ldap.kerberos.failed", "Kerberos 登录失败", "查看本地日志获取详情", false, err)
}
