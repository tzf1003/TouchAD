//go:build winlab

package ldapx

// 对本机 Windows 域实验环境（deploy/windows-lab，Windows Server 2022 评估版域控）的真实协议测试。
// 不进 CI（需要 KVM 与评估版 ISO），本机手动运行：
//
//	deploy/windows-lab/winlab.sh up        # 首次搭建
//	deploy/windows-lab/winlab.sh test      # = eval "$(winlab.sh env)" && go test -tags winlab ./internal/protocol/...
//
// 环境变量由 `winlab.sh env` 输出；没设 TOUCHAD_WINLAB=1 时整组跳过。
// 域控的 LDAP 策略可用 `winlab.sh dc-policy default|sign|strict` 切换，并用 TOUCHAD_WINLAB_POLICY 告诉测试当前是哪一档，
// 这样断言能按策略给出期望（默认 default = Windows Server 2022 出厂：LDAP 签名在 2022 上默认仍是「协商」，不是「要求」）。

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/secret"
)

type winlabEnv struct {
	dcHost, dcAddr, memberAddr, domain, realm, baseDN string
	user, pass, adminUser, adminPass, caFile, policy  string
	ca                                                string
}

func requireWinlab(t *testing.T) winlabEnv {
	t.Helper()
	if os.Getenv("TOUCHAD_WINLAB") != "1" {
		t.Skip("未设置 TOUCHAD_WINLAB=1；先 deploy/windows-lab/winlab.sh up，再用 `winlab.sh test` 运行")
	}
	e := winlabEnv{
		dcHost: os.Getenv("TOUCHAD_WINLAB_DC_HOST"), dcAddr: os.Getenv("TOUCHAD_WINLAB_DC_ADDR"),
		memberAddr: os.Getenv("TOUCHAD_WINLAB_MEMBER_ADDR"),
		domain:     os.Getenv("TOUCHAD_WINLAB_DOMAIN"), realm: os.Getenv("TOUCHAD_WINLAB_REALM"), baseDN: os.Getenv("TOUCHAD_WINLAB_BASE_DN"),
		user: os.Getenv("TOUCHAD_WINLAB_USER"), pass: os.Getenv("TOUCHAD_WINLAB_PASSWORD"),
		adminUser: os.Getenv("TOUCHAD_WINLAB_ADMIN_USER"), adminPass: os.Getenv("TOUCHAD_WINLAB_ADMIN_PASSWORD"),
		caFile: os.Getenv("TOUCHAD_WINLAB_CA_FILE"), policy: os.Getenv("TOUCHAD_WINLAB_POLICY"),
	}
	if e.policy == "" {
		e.policy = "default"
	}
	for k, v := range map[string]string{"DC_HOST": e.dcHost, "DC_ADDR": e.dcAddr, "DOMAIN": e.domain, "REALM": e.realm, "BASE_DN": e.baseDN, "USER": e.user, "PASSWORD": e.pass, "CA_FILE": e.caFile} {
		if v == "" {
			t.Fatalf("缺少环境变量 TOUCHAD_WINLAB_%s（用 eval \"$(winlab.sh env)\"）", k)
		}
	}
	b, err := os.ReadFile(e.caFile)
	if err != nil {
		t.Fatalf("读取实验 CA 失败：%v", err)
	}
	e.ca = string(b)
	return e
}

func (e winlabEnv) ep(tr Transport, port int, tls bool) Endpoint {
	ep := withAddr(Endpoint{Host: e.dcHost, Port: port, Transport: tr}, e.dcAddr+":"+strconv.Itoa(port))
	if tls {
		ep.TLS = TLSOptions{CAPEM: e.ca}
	}
	return ep
}

func (e winlabEnv) simple(user string) Auth {
	return Auth{Kind: AuthSimple, Username: user + "@" + e.domain, Password: secret.FromString(e.pass)}
}

func (e winlabEnv) krb(user string) Auth {
	return Auth{Kind: AuthKerberos, Username: user, Password: secret.FromString(e.pass), Realm: e.realm, KDCs: kdcsOf(e.dcAddr + ":88")}
}

func wlDial(t *testing.T, ep Endpoint, a Auth) (Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	rep, _ := collect()
	c, err := NetDialer{}.Dial(ctx, ep, a, rep)
	if c != nil {
		t.Cleanup(func() { c.Close() })
	}
	return c, err
}

// LDAPS 636：实验 CA 签发的 DC 证书，校验链与主机名，简单绑定后能读到种子数据；Windows 的 NetBIOS 名应被发现。
func TestWinlabLDAPSSimpleBindAndSeed(t *testing.T) {
	e := requireWinlab(t)
	c, err := wlDial(t, e.ep(TransportLDAPS, 636, true), e.simple(e.user))
	if err != nil {
		t.Fatalf("LDAPS 简单绑定失败：%v", err)
	}
	if !c.Secure() {
		t.Fatal("LDAPS 应报告已加密")
	}
	entries, err := c.Search(context.Background(), SearchRequest{BaseDN: "OU=Users,OU=Corp," + e.baseDN, Scope: ScopeOne, Filter: "(objectClass=user)", Attributes: []string{"sAMAccountName"}})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, en := range entries {
		for _, v := range en.Attributes["sAMAccountName"] {
			names[v] = true
		}
	}
	for _, want := range []string{"alice", "bob", "svc-ldap", "locked"} {
		if !names[want] {
			t.Errorf("缺少种子用户 %s，得到 %v", want, names)
		}
	}
	disc, err := Discover(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(disc.DNSName, e.domain) || disc.NetBIOSName != "WINLAB" {
		t.Errorf("发现结果不符：%+v", disc)
	}
}

// StartTLS 389：同一张证书，升级后绑定。
func TestWinlabStartTLS(t *testing.T) {
	e := requireWinlab(t)
	c, err := wlDial(t, e.ep(TransportStartTLS, 389, true), e.simple("bob"))
	if err != nil {
		t.Fatalf("StartTLS 失败：%v", err)
	}
	if !c.Secure() {
		t.Fatal("StartTLS 之后应报告已加密")
	}
}

// 证书校验：不信任 CA、主机名不符、跳过校验。
func TestWinlabTLSDiagnostics(t *testing.T) {
	e := requireWinlab(t)
	if _, err := wlDial(t, e.ep(TransportLDAPS, 636, false), e.simple(e.user)); wlCode(err) != "ldap.tls.unknown_authority" {
		t.Errorf("未信任 CA：期望 ldap.tls.unknown_authority，得到 %s（%v）", wlCode(err), err)
	}
	wrong := e.ep(TransportLDAPS, 636, true)
	wrong.Host = "wrong.example.test"
	if _, err := wlDial(t, wrong, e.simple(e.user)); wlCode(err) != "ldap.tls.hostname_mismatch" {
		t.Errorf("主机名不符：期望 ldap.tls.hostname_mismatch，得到 %s（%v）", wlCode(err), err)
	}
	wrong.TLS = TLSOptions{SkipVerify: true}
	if _, err := wlDial(t, wrong, e.simple(e.user)); err != nil {
		t.Errorf("SkipVerify 应能连上：%v", err)
	}
	// Host 是 IP：DC 证书带 IP SAN
	ip := e.ep(TransportLDAPS, 636, true)
	ip.Host = e.dcAddr
	if _, err := wlDial(t, ip, e.simple(e.user)); err != nil {
		t.Errorf("按 IP 连接并校验证书失败：%v", err)
	}
}

// 全局编录：LDAPS 3269 与 StartTLS 3268。
func TestWinlabGlobalCatalog(t *testing.T) {
	e := requireWinlab(t)
	for _, tc := range []struct {
		name string
		ep   Endpoint
	}{
		{"ldaps-3269", e.ep(TransportLDAPS, 3269, true)},
		{"starttls-3268", e.ep(TransportStartTLS, 3268, true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := wlDial(t, tc.ep, e.simple(e.user))
			if err != nil {
				t.Fatalf("全局编录连接失败：%v", err)
			}
			rd, err := c.RootDSE(context.Background())
			if err != nil || rd.DefaultNamingContext == "" {
				t.Fatalf("RootDSE：%v %+v", err, rd)
			}
		})
	}
}

// 绑定失败诊断：错误口令、被禁用的账号。
func TestWinlabBindFailures(t *testing.T) {
	e := requireWinlab(t)
	ep := e.ep(TransportLDAPS, 636, true)
	bad := e.simple(e.user)
	bad.Password = secret.FromString("wrong-password")
	if _, err := wlDial(t, ep, bad); wlCode(err) != "ldap.bind.invalid_credentials" {
		t.Errorf("错误口令：得到 %s（%v）", wlCode(err), err)
	}
	if _, err := wlDial(t, ep, e.simple("locked")); wlCode(err) != "ldap.bind.account_disabled" {
		t.Errorf("禁用账号：得到 %s（%v）", wlCode(err), err)
	}
}

// 明文 LDAP 默认拒绝：客户端自己拒绝，线上没有任何 BindRequest（对真实 Windows 域控，经计数代理验证）。
func TestWinlabPlaintextBindRefusedByDefault(t *testing.T) {
	e := requireWinlab(t)
	proxy := newCountingProxy(t, e.dcAddr+":389")
	_, err := wlDial(t, withAddr(Endpoint{Host: e.dcHost, Transport: TransportLDAP}, proxy.Addr()), e.simple(e.user))
	if got := wlCode(err); got != "ldap.bind.plaintext_refused" {
		t.Fatalf("期望 ldap.bind.plaintext_refused，得到 %s", got)
	}
	time.Sleep(200 * time.Millisecond)
	if proxy.binds.Load() != 0 || proxy.conns.Load() != 0 {
		t.Fatalf("拒绝应发生在任何网络连接之前：binds=%d conns=%d", proxy.binds.Load(), proxy.conns.Load())
	}
	// Kerberos 在明文上同样默认拒绝
	proxy2 := newCountingProxy(t, e.dcAddr+":389")
	_, err = wlDial(t, withAddr(Endpoint{Host: e.dcHost, Transport: TransportLDAP}, proxy2.Addr()), e.krb(e.user))
	if got := wlCode(err); got != "ldap.bind.plaintext_refused" || proxy2.conns.Load() != 0 {
		t.Fatalf("Kerberos 明文：得到 %s conns=%d", got, proxy2.conns.Load())
	}
}

// 显式允许明文简单绑定时 Windows 域控的真实反应：
//   - default 策略（2022 出厂，签名「协商」）：接受简单绑定；
//   - sign / strict（要求 LDAP 签名）：拒绝并返回 strongerAuthRequired（resultCode 8），应映射为 ldap.bind.strong_auth_required。
func TestWinlabPlaintextSimpleBindWhenAllowed(t *testing.T) {
	e := requireWinlab(t)
	proxy := newCountingProxy(t, e.dcAddr+":389")
	_, err := wlDial(t, withAddr(Endpoint{Host: e.dcHost, Transport: TransportLDAP, AllowPlaintextBind: true}, proxy.Addr()), e.simple(e.user))
	t.Logf("策略=%s：明文简单绑定（已显式允许）结果=%s err=%v binds=%d", e.policy, wlCode(err), err, proxy.binds.Load())
	switch e.policy {
	case "default":
		if err != nil {
			t.Errorf("default 策略下 Windows 应接受：%v", err)
		}
	default:
		if got := wlCode(err); got != "ldap.bind.strong_auth_required" {
			t.Errorf("%s 策略期望 ldap.bind.strong_auth_required，得到 %s（%v）", e.policy, got, err)
		}
	}
}

// StartTLS 握手失败不降级、不绑定。
func TestWinlabStartTLSFailureNeverBinds(t *testing.T) {
	e := requireWinlab(t)
	proxy := newCountingProxy(t, e.dcAddr+":389")
	_, err := wlDial(t, withAddr(Endpoint{Host: e.dcHost, Transport: TransportStartTLS}, proxy.Addr()), e.simple(e.user))
	if wlCode(err) != "ldap.tls.unknown_authority" {
		t.Fatalf("得到 %s（%v）", wlCode(err), err)
	}
	if proxy.binds.Load() != 0 {
		t.Fatal("StartTLS 握手失败后出现了 BindRequest")
	}
}

// Kerberos（kerb.Initiator：mutual-required + tls-server-end-point 通道绑定 + AP-REP 校验）在真实 Windows 域控上的行为（#21）：
// TLS 之上的 GSSAPI 绑定在所有策略下都应成功，包括 LdapEnforceChannelBinding=2（strict，「总是」）。
// 这是 #21 的实机验收：此前（#51 实测）strict 下无通道绑定会被 80090346 拒绝。
// 本测试须在 winlab 环境重建后实跑并回填 ARCHITECTURE §6.2；没跑过的结论一律标「待实机验证」。
func TestWinlabKerberosOverTLS(t *testing.T) {
	e := requireWinlab(t)
	for _, tc := range []struct {
		name string
		ep   Endpoint
	}{
		{"ldaps", e.ep(TransportLDAPS, 636, true)},
		{"starttls", e.ep(TransportStartTLS, 389, true)},
		{"gc-ldaps-3269", e.ep(TransportLDAPS, 3269, true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := wlDial(t, tc.ep, e.krb(e.user))
			t.Logf("策略=%s：Kerberos over %s 结果=%s err=%v", e.policy, tc.name, wlCode(err), err)
			if e.policy == "strict" && err != nil && wlCode(err) == "ldap.bind.channel_binding" {
				t.Fatalf("strict 下带 tls-server-end-point 通道绑定仍被 80090346 拒绝：%v（检查 Bnd 计算与证书是否为 DC 出示的叶证书）", err)
			}
			if err != nil {
				t.Fatalf("Kerberos 绑定失败：%v", err)
			}
			rd, err := c.RootDSE(context.Background())
			if err != nil || rd.DefaultNamingContext != e.baseDN {
				t.Fatalf("绑定后读取 RootDSE：%v %+v", err, rd)
			}
		})
	}
}

// Kerberos 诊断：错误口令、未知主体、SPN 错误、KDC 不可达。
// 显式允许明文后在 389 上做 Kerberos（GSSAPI 无安全层）：默认策略下 Windows 接受；
// 要求签名（sign/strict）时拒绝。结果记在 ARCHITECTURE §6.2。
func TestWinlabKerberosPlaintext(t *testing.T) {
	e := requireWinlab(t)
	ep := e.ep(TransportLDAP, 389, false)
	ep.AllowPlaintextBind = true
	_, err := wlDial(t, ep, e.krb(e.user))
	t.Logf("策略=%s：明文 389 上的 Kerberos 结果=%s err=%v", e.policy, wlCode(err), err)
	if e.policy == "sign" || e.policy == "strict" {
		if err == nil {
			t.Fatal("要求签名时，无安全层的 GSSAPI 不应在明文 389 上成功")
		}
		return
	}
	if err != nil {
		t.Fatalf("默认策略下明文 Kerberos 应成功：%v", err)
	}
}

func TestWinlabKerberosDiagnostics(t *testing.T) {
	e := requireWinlab(t)
	ep := e.ep(TransportLDAPS, 636, true)

	bad := e.krb(e.user)
	bad.Password = secret.FromString("wrong-password")
	if _, err := wlDial(t, ep, bad); wlCode(err) != "ldap.kerberos.bad_credentials" {
		t.Errorf("错误口令：得到 %s（%v）", wlCode(err), err)
	}
	if _, err := wlDial(t, ep, e.krb("no-such-user")); wlCode(err) != "ldap.kerberos.principal_unknown" {
		t.Errorf("未知主体：得到 %s（%v）", wlCode(err), err)
	}
	spn := ep
	spn.Host = "nosuch." + e.domain
	spn.TLS = TLSOptions{CAPEM: e.ca, SkipVerify: true}
	if _, err := wlDial(t, spn, e.krb(e.user)); wlCode(err) != "ldap.kerberos.service_principal_unknown" {
		t.Errorf("SPN 错误：得到 %s（%v）", wlCode(err), err)
	}
	down := e.krb(e.user)
	down.KDCs = kdcsOf("127.0.0.1:1")
	if _, err := wlDial(t, ep, down); wlCode(err) != "ldap.kerberos.kdc_unreachable" {
		t.Errorf("KDC 不可达：得到 %s（%v）", wlCode(err), err)
	}
}

// 读 GPO 与 ACL：种子里有 WinLab-Baseline（CN=Policies,CN=System 下的 groupPolicyContainer，gPCFileSysPath 指向 SYSVOL），
// 以及 dsacls 授予 HelpDesk 的 OU 委派（nTSecurityDescriptor 非空）。
func TestWinlabGPOAndACL(t *testing.T) {
	e := requireWinlab(t)
	adm := e.simple(e.user)
	if e.adminUser != "" && e.adminPass != "" {
		adm = Auth{Kind: AuthSimple, Username: e.adminUser + "@" + e.domain, Password: secret.FromString(e.adminPass)}
	}
	c, err := wlDial(t, e.ep(TransportLDAPS, 636, true), adm)
	if err != nil {
		t.Fatalf("绑定失败：%v", err)
	}
	gpos, err := c.Search(context.Background(), SearchRequest{BaseDN: "CN=Policies,CN=System," + e.baseDN, Scope: ScopeOne, Filter: "(&(objectClass=groupPolicyContainer)(displayName=WinLab-Baseline))", Attributes: []string{"displayName", "gPCFileSysPath"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(gpos) != 1 {
		t.Fatalf("应有 1 个 WinLab-Baseline GPO，得到 %d", len(gpos))
	}
	if p := strings.ToLower(strings.Join(gpos[0].Get("gPCFileSysPath"), "")); !strings.Contains(p, "\\sysvol\\") {
		t.Errorf("gPCFileSysPath 应指向 SYSVOL：%q", p)
	}
	ou, err := c.Search(context.Background(), SearchRequest{BaseDN: "OU=Users,OU=Corp," + e.baseDN, Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: []string{"nTSecurityDescriptor"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(ou) != 1 || len(ou[0].Attributes["nTSecurityDescriptor"]) == 0 {
		t.Fatalf("应读到 OU=Users 的 nTSecurityDescriptor：%+v", ou)
	}
}

// wlCode 是 code() 的 nil 安全版本：成功时返回 "ok"，便于把「成功」也作为一种结果记录。
func wlCode(err error) string {
	if err == nil {
		return "ok"
	}
	return code(err)
}

// 证书固定（#60/#68）对真实 Windows 域控：不给 CA、不跳过校验，靠 SPKI pin 单独建立信任；
// pin 跟主机走（LDAPS 636、GC-SSL 3269、StartTLS 389/3268 共用）；不符时中止握手、不发任何凭据，且 skip_verify 不得放行。
func TestWinlabCertPin(t *testing.T) {
	e := requireWinlab(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	info, err := NetDialer{}.FetchCert(ctx, e.ep(TransportLDAPS, 636, false))
	if err != nil {
		t.Fatalf("取域控证书失败：%v", err)
	}
	if len(info.SPKISHA256) != 64 {
		t.Fatalf("SPKI 指纹格式不对：%+v", info)
	}
	pinEP := func(tr Transport, port int, pins ...string) Endpoint {
		ep := e.ep(tr, port, false)
		ep.TLS = TLSOptions{Pins: pins}
		return ep
	}
	stagesOf := func(ep Endpoint) (Conn, []diag.StageResult, error) {
		c2, cancel2 := context.WithTimeout(context.Background(), 45*time.Second)
		t.Cleanup(cancel2)
		var got []diag.StageResult
		c, err := NetDialer{}.Dial(c2, ep, e.simple(e.user), func(s diag.StageResult) { got = append(got, s) })
		if c != nil {
			t.Cleanup(func() { c.Close() })
		}
		return c, got, err
	}
	reached := func(st []diag.StageResult, s diag.Stage) bool {
		for _, r := range st {
			if r.Stage == s {
				return true
			}
		}
		return false
	}
	for _, tc := range []struct {
		name string
		tr   Transport
		port int
	}{{"ldaps 636", TransportLDAPS, 636}, {"gc-ssl 3269", TransportLDAPS, 3269}, {"starttls 389", TransportStartTLS, 389}, {"starttls gc 3268", TransportStartTLS, 3268}} {
		t.Run(tc.name, func(t *testing.T) {
			c, st, err := stagesOf(pinEP(tc.tr, tc.port, info.SPKISHA256))
			if err != nil {
				t.Fatalf("pin 命中应连接成功（无 CA）：%v %+v", err, st)
			}
			if !c.Secure() {
				t.Fatal("应报告已加密")
			}
			bad := pinEP(tc.tr, tc.port, strings.Repeat("0", 64))
			bad.TLS.SkipVerify = true // 有 pin 时不得放行
			_, st, err = stagesOf(bad)
			if wlCode(err) != CodePinMismatch || reached(st, diag.StageBind) {
				t.Fatalf("错误 pin：应 %s 且未到 bind，得到 %s %v %+v", CodePinMismatch, wlCode(err), err, st)
			}
		})
	}
	// 对照：没有 pin、没有 CA，同一台服务器因颁发者不受信任而失败。
	if _, _, err := stagesOf(pinEP(TransportLDAPS, 636)); wlCode(err) != "ldap.tls.unknown_authority" {
		t.Errorf("无 pin 应 unknown_authority，得到 %s", wlCode(err))
	}
	// 错误 pin 时 StartTLS 明文阶段只发一个 StartTLS 扩展请求，之后没有 BindRequest。
	p := newCountingProxy(t, e.dcAddr+":389")
	bad := pinEP(TransportStartTLS, 389, strings.Repeat("ab", 32))
	bad = withAddr(bad, p.Addr())
	if _, _, err := stagesOf(bad); wlCode(err) != CodePinMismatch {
		t.Fatalf("得到 %s（%v）", wlCode(err), err)
	}
	if p.binds.Load() != 0 || p.exts.Load() != 1 {
		t.Fatalf("StartTLS pin 不符：binds=%d exts=%d（期望 0 / 1）", p.binds.Load(), p.exts.Load())
	}
}

// 不合域口令策略的 unicodePwd：Windows 回 53（unwilling）+ 0000052D，Samba 回 19（constraint）；
// 服务层 mapPasswordErr 两种都映射成口令策略错误。这里确认真实 Windows 域控上的返回形态（需要管理员账户；不进 CI）。
func TestWinlabPasswordPolicyViolationReturns52D(t *testing.T) {
	e := requireWinlab(t)
	if e.adminUser == "" || e.adminPass == "" {
		t.Skip("需要 TOUCHAD_WINLAB_ADMIN_USER / TOUCHAD_WINLAB_ADMIN_PASSWORD")
	}
	adm := Auth{Kind: AuthSimple, Username: e.adminUser + "@" + e.domain, Password: secret.FromString(e.adminPass)}
	c, err := wlDial(t, e.ep(TransportLDAPS, 636, true), adm)
	if err != nil {
		t.Fatalf("管理员 LDAPS 绑定失败：%v", err)
	}
	ctx := context.Background()
	sam := "t18p" + strconv.FormatInt(time.Now().UnixNano()%1e9, 10)
	dn := "CN=" + sam + ",OU=Users,OU=Corp," + e.baseDN
	if err := c.Add(ctx, dn, []NewAttr{{Name: "objectClass", Vals: []string{"top", "person", "organizationalPerson", "user"}},
		{Name: "sAMAccountName", Vals: []string{sam}}, {Name: "userAccountControl", Vals: []string{"514"}}}); err != nil {
		t.Fatalf("新建临时用户失败：%v", err)
	}
	t.Cleanup(func() { _ = c.Delete(context.Background(), dn) })
	// 过短、不满足复杂度的口令：AD 拒绝。
	short := utf16LEQuoted("a1!")
	err = c.Modify(ctx, dn, []Change{{Op: ModReplace, Attr: "unicodePwd", Vals: []string{short}}})
	if err == nil {
		t.Fatal("不合策略的口令应被拒绝")
	}
	if k := ResultKind(err); k != "unwilling" && k != "constraint" {
		t.Fatalf("应是 unwilling/constraint，实际 %q: %v", k, err)
	}
	if !strings.Contains(strings.ToUpper(err.Error()), "0000052D") {
		t.Fatalf("Windows 应带 0000052D（口令不满足策略）: %v", err)
	}
}

func utf16LEQuoted(pw string) string {
	u := utf16.Encode([]rune(`"` + pw + `"`))
	b := make([]byte, 0, len(u)*2)
	for _, r := range u {
		b = append(b, byte(r), byte(r>>8))
	}
	return string(b)
}
