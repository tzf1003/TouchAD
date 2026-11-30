// Package kerb 用 gokrb5 以口令向 KDC 取 TGT，并把失败翻译成可读诊断。
//
// 配置全部在内存里生成，不读也不写 krb5.conf 或凭据缓存；KDC 优先用显式指定，否则按 SRV 记录发现。
// Initiator（gss.go）是我们自己的 SASL/GSSAPI 发起方：带 mutual-required 与 TLS channel binding，并校验 AP-REP；上层只允许 Kerberos 走 LDAPS/StartTLS（ARCHITECTURE.md §6.2）。
package kerb

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/netprobe"
	"github.com/tzf1003/touchad/internal/secret"
)

// Config 是一次登录所需的全部信息。
type Config struct {
	Realm    string // 大写区域名，如 CORP.EXAMPLE.COM
	Username string // 不带域前缀的主体名（sAMAccountName 或 UPN 的用户部分）
	Password secret.Bytes
	KDCs     []string // 显式 KDC，"host" 或 "host:port"；为空则按 SRV 发现
	Resolver netprobe.Resolver
	Timeout  time.Duration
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
	realm := strings.ToUpper(strings.TrimSpace(cfg.Realm))
	if realm == "" {
		return fail(diag.New(diag.StageKerberos, "ldap.kerberos.no_realm", "未配置 Kerberos 区域（Realm）",
			"在域设置里填写大写的区域名，通常就是 DNS 域名的大写形式", false, nil))
	}
	if cfg.Username == "" || cfg.Password.IsEmpty() {
		return fail(diag.New(diag.StageKerberos, "ldap.kerberos.no_credential", "Kerberos 需要用户名和口令",
			"为该域选择一个口令凭据", false, nil))
	}
	res := cfg.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	kdcs, err := discoverKDCs(ctx, res, realm, cfg.KDCs)
	if err != nil {
		return fail(err)
	}
	conf, cerr := config.NewFromString(krb5Conf(realm, kdcs))
	if cerr != nil {
		return fail(diag.New(diag.StageKerberos, "ldap.kerberos.config", "生成 Kerberos 配置失败", "检查区域名与 KDC 地址格式", false, cerr))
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

// discoverKDCs 返回 KDC 列表：显式指定优先，否则查 _kerberos._tcp.<realm> SRV。
func discoverKDCs(ctx context.Context, r netprobe.Resolver, realm string, explicit []string) ([]string, *diag.Error) {
	var out []string
	for _, k := range explicit {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, k)
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	_, srvs, err := r.LookupSRV(ctx, "kerberos", "tcp", strings.ToLower(realm))
	if err != nil || len(srvs) == 0 {
		return nil, diag.New(diag.StageKerberos, "ldap.kerberos.kdc_not_found", "找不到 "+realm+" 的 KDC",
			"在域设置里手工填写 KDC 地址，或检查本机 DNS 是否能解析 _kerberos._tcp."+strings.ToLower(realm), false, err)
	}
	sort.SliceStable(srvs, func(i, j int) bool { return srvs[i].Priority < srvs[j].Priority })
	for _, s := range srvs {
		out = append(out, net.JoinHostPort(strings.TrimSuffix(s.Target, "."), fmt.Sprint(s.Port)))
	}
	return out, nil
}

// krb5Conf 生成内存中的 krb5.conf。udp_preference_limit=1 强制走 TCP，避免大票据在 UDP 上分片失败。
func krb5Conf(realm string, kdcs []string) string {
	var b strings.Builder
	b.WriteString("[libdefaults]\n  default_realm = " + realm + "\n  dns_lookup_kdc = false\n  dns_lookup_realm = false\n  udp_preference_limit = 1\n  forwardable = true\n  rdns = false\n")
	b.WriteString("[realms]\n  " + realm + " = {\n")
	for _, k := range kdcs {
		if !strings.Contains(k, ":") {
			k += ":88"
		}
		b.WriteString("    kdc = " + k + "\n")
	}
	b.WriteString("  }\n")
	return b.String()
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
	case has("Networking_Error"), has("communicating with KDC"), has("connection refused"), has("i/o timeout"):
		return diag.New(diag.StageKerberos, "ldap.kerberos.kdc_unreachable", "无法连接 KDC（TCP/UDP 88）",
			"检查 KDC 地址与防火墙；KDC 通常就是域控", true, err)
	}
	return diag.New(diag.StageKerberos, "ldap.kerberos.failed", "Kerberos 登录失败", "查看本地日志获取详情", false, err)
}
