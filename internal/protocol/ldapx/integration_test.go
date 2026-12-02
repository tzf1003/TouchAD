//go:build integration

package ldapx

// 对 deploy/samba-ad 靶场的真实协议测试：
//
//	docker compose -f deploy/samba-ad/compose.yaml up -d --build --wait
//	go test -tags integration ./internal/protocol/...
//
// 靶场没起来时，默认跳过；设置 TOUCHAD_REQUIRE_LAB=1（CI）则改为失败，防止「静默没测」。

import (
	"context"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/secret"
)

const (
	labHost  = "dc1.lab.touchad.test"
	labRealm = "LAB.TOUCHAD.TEST"
	labBase  = "DC=lab,DC=touchad,DC=test"
	labPass  = "TouchAD-Lab-User1!" // 公开的靶场测试口令，仅用于隔离环境
)

type labDC struct {
	service string
	ldap    int
	ldaps   int
	gc      int
	gcs     int
	kdc     int
}

var (
	strictDC  = labDC{"dc-strict", 10389, 10636, 13268, 13269, 10088}
	lenientDC = labDC{"dc-lenient", 11389, 11636, 11268, 11269, 11088}
)

func (d labDC) addr(port int) string { return net.JoinHostPort("127.0.0.1", itoa(port)) }

func itoa(n int) string { return strconv.Itoa(n) }

func requireLab(t *testing.T, d labDC) {
	t.Helper()
	c, err := net.DialTimeout("tcp", d.addr(d.ldap), 2*time.Second)
	if err != nil {
		if os.Getenv("TOUCHAD_REQUIRE_LAB") == "1" {
			t.Fatalf("靶场 %s 不可达：%v", d.service, err)
		}
		t.Skipf("靶场 %s 未启动（%v）；见 deploy/samba-ad/README.md", d.service, err)
	}
	c.Close()
}

// labCA 经 docker compose cp 取出靶场 CA 公钥证书（私钥在构建时已丢弃）。
func labCA(t *testing.T, d labDC) string {
	t.Helper()
	dst := t.TempDir() + "/ca.pem"
	out, err := exec.Command("docker", "compose", "-f", "../../../deploy/samba-ad/compose.yaml", "cp", d.service+":/etc/touchad-lab/tls/ca.pem", dst).CombinedOutput()
	if err != nil {
		t.Fatalf("取靶场 CA 失败：%v\n%s", err, out)
	}
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func simpleAuth(user string) Auth {
	return Auth{Kind: AuthSimple, Username: user + "@lab.touchad.test", Password: secret.FromString(labPass)}
}

func krbAuth(user string, d labDC) Auth {
	return Auth{Kind: AuthKerberos, Username: user, Password: secret.FromString(labPass), Realm: labRealm, KDCs: kdcsOf(d.addr(d.kdc))}
}

func dial(t *testing.T, ep Endpoint, a Auth) (Conn, []diag.StageResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	rep, stages := collect()
	c, err := NetDialer{}.Dial(ctx, ep, a, rep)
	if c != nil {
		t.Cleanup(func() { c.Close() })
	}
	return c, *stages, err
}

func TestLabAnonymousRootDSE(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	c, stages, err := dial(t, withAddr(Endpoint{Host: labHost, Transport: TransportLDAP}, d.addr(d.ldap)), Auth{Kind: AuthAnonymous})
	if err != nil {
		t.Fatalf("匿名读取 RootDSE 失败：%v", err)
	}
	if c.Secure() {
		t.Fatal("明文连接不应报告已加密")
	}
	disc, err := Discover(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if disc.RootDSE.DefaultNamingContext != labBase || disc.DNSName != "lab.touchad.test" {
		t.Fatalf("发现结果不符：%+v", disc)
	}
	if len(stages) == 0 {
		t.Fatal("没有阶段上报")
	}
}

func TestLabLDAPSSimpleBindAndSearch(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	ca := labCA(t, d)
	c, stages, err := dial(t, withAddr(Endpoint{Host: labHost, Port: d.ldaps, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.ldaps)), simpleAuth("alice"))
	if err != nil {
		t.Fatalf("LDAPS 简单绑定失败：%v（阶段 %+v）", err, stages)
	}
	if !c.Secure() {
		t.Fatal("LDAPS 应报告已加密")
	}
	entries, err := c.Search(context.Background(), SearchRequest{BaseDN: "OU=Users,OU=Corp," + labBase, Scope: ScopeOne, Filter: "(objectClass=user)", Attributes: []string{"sAMAccountName"}})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, e := range entries {
		for _, v := range e.Attributes["sAMAccountName"] {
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
	if disc.NetBIOSName != "LAB" {
		t.Errorf("NetBIOS 应为 LAB，得到 %q（warnings %v）", disc.NetBIOSName, disc.Warnings)
	}
}

func TestLabStartTLS(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	ca := labCA(t, d)
	c, _, err := dial(t, withAddr(Endpoint{Host: labHost, Port: d.ldap, Transport: TransportStartTLS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.ldap)), simpleAuth("bob"))
	if err != nil {
		t.Fatalf("StartTLS 失败：%v", err)
	}
	if !c.Secure() {
		t.Fatal("StartTLS 之后应报告已加密")
	}
}

func TestLabTLSDiagnostics(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	ca := labCA(t, d)

	// 不信任靶场 CA → 证书链未知
	_, _, err := dial(t, withAddr(Endpoint{Host: labHost, Port: d.ldaps, Transport: TransportLDAPS}, d.addr(d.ldaps)), simpleAuth("alice"))
	if got := code(err); got != "ldap.tls.unknown_authority" {
		t.Errorf("未信任 CA：期望 ldap.tls.unknown_authority，得到 %s", got)
	}
	// 信任 CA 但主机名不符 → 主机名不匹配
	_, _, err = dial(t, withAddr(Endpoint{Host: "wrong.example.test", Port: d.ldaps, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.ldaps)), simpleAuth("alice"))
	if got := code(err); got != "ldap.tls.hostname_mismatch" {
		t.Errorf("主机名不符：期望 ldap.tls.hostname_mismatch，得到 %s", got)
	}
	// 跳过校验可连上（高风险开关，Guard 与确认框在服务层）
	if _, _, err = dial(t, withAddr(Endpoint{Host: "wrong.example.test", Port: d.ldaps, Transport: TransportLDAPS, TLS: TLSOptions{SkipVerify: true}}, d.addr(d.ldaps)), simpleAuth("alice")); err != nil {
		t.Errorf("SkipVerify 应能连上：%v", err)
	}
}

func TestLabBindFailures(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	ca := labCA(t, d)
	ep := withAddr(Endpoint{Host: labHost, Port: d.ldaps, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.ldaps))

	bad := simpleAuth("alice")
	bad.Password = secret.FromString("wrong-password")
	if _, _, err := dial(t, ep, bad); code(err) != "ldap.bind.invalid_credentials" {
		t.Errorf("错误口令：得到 %s", code(err))
	}
	// locked 账号在种子里被禁用 → 账号已禁用
	if _, _, err := dial(t, ep, simpleAuth("locked")); code(err) != "ldap.bind.account_disabled" {
		t.Errorf("禁用账号：得到 %s", code(err))
	}
}

// 严格 DC 上明文 389 的简单绑定：即使显式允许明文，服务器也应以 strongAuthRequired 拒绝，并给出可读诊断。
func TestLabStrictDCRejectsPlaintextSimpleBind(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	_, _, err := dial(t, withAddr(Endpoint{Host: labHost, Transport: TransportLDAP, AllowPlaintextBind: true}, d.addr(d.ldap)), simpleAuth("alice"))
	if got := code(err); got != "ldap.bind.strong_auth_required" {
		t.Fatalf("严格 DC 明文简单绑定：期望 ldap.bind.strong_auth_required，得到 %s", got)
	}
}

// 验收用例：宽松 DC（允许明文简单绑定）上，默认策略下客户端自己拒绝，且线上没有发出任何 BindRequest。
func TestLabLenientDCPlaintextSimpleBindRejectedClientSide(t *testing.T) {
	d := lenientDC
	requireLab(t, d)
	proxy := newCountingProxy(t, d.addr(d.ldap))

	_, _, err := dial(t, withAddr(Endpoint{Host: labHost, Transport: TransportLDAP}, proxy.Addr()), simpleAuth("alice"))
	if got := code(err); got != "ldap.bind.plaintext_refused" {
		t.Fatalf("期望 ldap.bind.plaintext_refused，得到 %s", got)
	}
	time.Sleep(200 * time.Millisecond)
	if n := proxy.binds.Load(); n != 0 {
		t.Fatalf("线上出现了 %d 个 BindRequest，口令可能已明文发出", n)
	}
	if n := proxy.conns.Load(); n != 0 {
		t.Fatalf("拒绝应发生在任何网络连接之前，但代理看到 %d 条连接", n)
	}

	// 对照：显式开启「允许明文绑定」后，宽松 DC 会接受，代理能看到 BindRequest——证明上面的 0 不是代理坏了。
	proxy2 := newCountingProxy(t, d.addr(d.ldap))
	if _, _, err := dial(t, withAddr(Endpoint{Host: labHost, Transport: TransportLDAP, AllowPlaintextBind: true}, proxy2.Addr()), simpleAuth("alice")); err != nil {
		t.Fatalf("宽松 DC 在允许明文绑定时应接受：%v", err)
	}
	if proxy2.binds.Load() == 0 {
		t.Fatal("对照组应观察到 BindRequest，说明计数代理有效")
	}
}

// StartTLS 被服务器拒绝时不降级：在宽松 DC 上用代理确认没有 BindRequest。这里用「不信任 CA」模拟升级后握手失败。
func TestLabStartTLSFailureNeverBinds(t *testing.T) {
	d := lenientDC
	requireLab(t, d)
	proxy := newCountingProxy(t, d.addr(d.ldap))
	_, _, err := dial(t, withAddr(Endpoint{Host: labHost, Transport: TransportStartTLS}, proxy.Addr()), simpleAuth("alice"))
	if code(err) != "ldap.tls.unknown_authority" {
		t.Fatalf("得到 %s", code(err))
	}
	if proxy.binds.Load() != 0 {
		t.Fatal("StartTLS 握手失败后出现了 BindRequest")
	}
}

func TestLabKerberosOverTLS(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	ca := labCA(t, d)
	for _, tc := range []struct {
		name string
		ep   Endpoint
	}{
		{"ldaps", withAddr(Endpoint{Host: labHost, Port: d.ldaps, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.ldaps))},
		{"starttls", withAddr(Endpoint{Host: labHost, Port: d.ldap, Transport: TransportStartTLS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.ldap))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, stages, err := dial(t, tc.ep, krbAuth("alice", d))
			if err != nil {
				t.Fatalf("Kerberos 绑定失败：%v（阶段 %+v）", err, stages)
			}
			rd, err := c.RootDSE(context.Background())
			if err != nil || rd.DefaultNamingContext != labBase {
				t.Fatalf("绑定后读取 RootDSE：%v %+v", err, rd)
			}
		})
	}
}

func TestLabKerberosDiagnostics(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	ca := labCA(t, d)
	ep := withAddr(Endpoint{Host: labHost, Port: d.ldaps, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.ldaps))

	bad := krbAuth("alice", d)
	bad.Password = secret.FromString("wrong-password")
	if _, _, err := dial(t, ep, bad); code(err) != "ldap.kerberos.bad_credentials" {
		t.Errorf("错误口令：得到 %s", code(err))
	}
	if _, _, err := dial(t, ep, krbAuth("no-such-user", d)); code(err) != "ldap.kerberos.principal_unknown" {
		t.Errorf("未知主体：得到 %s", code(err))
	}
}

// Kerberos 在明文连接上同样默认拒绝（只保护口令、不保护会话）。
func TestLabKerberosPlaintextRefusedByDefault(t *testing.T) {
	d := lenientDC
	requireLab(t, d)
	proxy := newCountingProxy(t, d.addr(d.ldap))
	_, _, err := dial(t, withAddr(Endpoint{Host: labHost, Transport: TransportLDAP}, proxy.Addr()), krbAuth("alice", d))
	if code(err) != "ldap.bind.plaintext_refused" {
		t.Fatalf("得到 %s", code(err))
	}
	if proxy.conns.Load() != 0 {
		t.Fatal("拒绝前不应有网络连接")
	}
}

// Host 是 IP（证书带 IP SAN）：开启校验的 LDAPS 与 StartTLS 都应通过（评审 #56：ServerName 不得置空）。
func TestLabTLSWithIPHost(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	ca := labCA(t, d)
	for _, tc := range []struct {
		name string
		ep   Endpoint
	}{
		{"ldaps", withAddr(Endpoint{Host: "127.0.0.1", Port: d.ldaps, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.ldaps))},
		{"starttls", withAddr(Endpoint{Host: "127.0.0.1", Port: d.ldap, Transport: TransportStartTLS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.ldap))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, stages, err := dial(t, tc.ep, simpleAuth("alice"))
			if err != nil {
				t.Fatalf("按 IP 连接并校验证书失败：%v（阶段 %+v）", err, stages)
			}
			if !c.Secure() {
				t.Fatal("应已加密")
			}
		})
	}
}

// SPN 错误（Host 不是域控 FQDN）：KDC 返回 KDC_ERR_S_PRINCIPAL_UNKNOWN，应是 kerberos 阶段的专用错误码，而不是 bind.failed。
func TestLabKerberosUnknownSPN(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	ca := labCA(t, d)
	ep := withAddr(Endpoint{Host: "nosuch.lab.touchad.test", Port: d.ldaps, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: ca, SkipVerify: true}}, d.addr(d.ldaps))
	_, stages, err := dial(t, ep, krbAuth("alice", d))
	if got := code(err); got != "ldap.kerberos.service_principal_unknown" {
		t.Fatalf("得到 %s（阶段 %+v）", got, stages)
	}
	// 阶段列表要闭合：kerberos 阶段给出 TGT 成功与服务票据失败，bind 阶段如实标为跳过（未发送 SASL 请求）。
	var krbFailed, bindSkipped bool
	for _, st := range stages {
		krbFailed = krbFailed || (st.Stage == diag.StageKerberos && st.Status == diag.StatusFailed)
		bindSkipped = bindSkipped || (st.Stage == diag.StageBind && st.Status == diag.StatusSkipped)
	}
	if !krbFailed || !bindSkipped {
		t.Fatalf("阶段列表应含 kerberos 失败与 bind 跳过: %+v", stages)
	}
}

// KDC 不可达（KDC 指向无人监听的端口）：Kerberos 阶段错误码 ldap.kerberos.kdc_unreachable。
func TestLabKerberosKDCUnreachable(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	ca := labCA(t, d)
	a := krbAuth("alice", d)
	a.KDCs = kdcsOf("127.0.0.1:1")
	_, _, err := dial(t, withAddr(Endpoint{Host: labHost, Port: d.ldaps, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.ldaps)), a)
	if got := code(err); got != "ldap.kerberos.kdc_unreachable" {
		t.Fatalf("得到 %s", got)
	}
}

// 验收：Kerberos 在明文连接上、即便显式允许明文绑定，严格 DC 仍拒绝未签名的 GSSAPI 绑定。
func TestLabKerberosPlaintextToStrictDC(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	_, _, err := dial(t, withAddr(Endpoint{Host: labHost, Transport: TransportLDAP, AllowPlaintextBind: true}, d.addr(d.ldap)), krbAuth("alice", d))
	if err == nil {
		t.Fatal("严格 DC 不应接受明文上的 GSSAPI 绑定")
	}
	t.Logf("明文 Kerberos 连严格 DC：%s", code(err))
	if got := code(err); got != "ldap.bind.strong_auth_required" {
		t.Fatalf("期望 ldap.bind.strong_auth_required，得到 %s", got)
	}
}

// 验收：全局编录端口（LDAPS 3269 / StartTLS 3268）可连接并读取 RootDSE。
func TestLabGlobalCatalog(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	ca := labCA(t, d)
	for _, tc := range []struct {
		name string
		ep   Endpoint
	}{
		{"ldaps-3269", withAddr(Endpoint{Host: labHost, Port: d.gcs, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.gcs))},
		{"starttls-3268", withAddr(Endpoint{Host: labHost, Port: d.gc, Transport: TransportStartTLS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.gc))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, stages, err := dial(t, tc.ep, simpleAuth("alice"))
			if err != nil {
				t.Fatalf("全局编录连接失败：%v（阶段 %+v）", err, stages)
			}
			rd, err := c.RootDSE(context.Background())
			if err != nil || rd.DefaultNamingContext == "" {
				t.Fatalf("RootDSE：%v %+v", err, rd)
			}
		})
	}
}

// SDFlags 控件：只取 OWNER/GROUP/DACL 时，返回的安全描述符不含 SACL（Control 的 SACL_PRESENT 位为 0）；
// 不带控件时（管理员有审计权限）则含 SACL。证明控件真的发到了服务器并生效。
func TestLabSDFlagsControl(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	ca := labCA(t, d)
	c, _, err := dial(t, withAddr(Endpoint{Host: labHost, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: ca}}, d.addr(d.ldaps)),
		Auth{Kind: AuthSimple, Username: "Administrator@lab.touchad.test", Password: secret.FromString("TouchAD-Lab-Admin1!")})
	if err != nil {
		t.Fatal(err)
	}
	get := func(flags int32) []byte {
		ents, err := c.Search(context.Background(), SearchRequest{BaseDN: "OU=Corp," + labBase, Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: []string{"nTSecurityDescriptor"}, SDFlags: flags})
		if err != nil || len(ents) != 1 {
			t.Fatalf("读取失败：%v %d", err, len(ents))
		}
		v := ents[0].Get("nTSecurityDescriptor")
		if len(v) != 1 {
			t.Fatalf("没有返回 nTSecurityDescriptor：%v", ents[0].Attributes)
		}
		return []byte(v[0])
	}
	const saclPresent, daclPresent = 0x0010, 0x0004
	ctl := func(b []byte) uint16 { return uint16(b[2]) | uint16(b[3])<<8 }
	acl := get(SDFlagsReadACL)
	if acl[0] != 1 || ctl(acl)&daclPresent == 0 || ctl(acl)&saclPresent != 0 {
		t.Fatalf("OWNER|GROUP|DACL 应含 DACL 且不含 SACL：control=%#x", ctl(acl))
	}
	if all := get(SDFlagsReadACL | SDFlagSACL); ctl(all)&saclPresent == 0 {
		t.Fatalf("带 SACL 位时管理员应能读到 SACL：control=%#x", ctl(all))
	}
	if p := os.Getenv("TOUCHAD_DUMP_SD"); p != "" {
		_ = os.WriteFile(p, []byte(hex.EncodeToString(acl)+"\n"), 0o600)
	}
}
