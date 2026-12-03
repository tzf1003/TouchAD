package kerb

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/config"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/secret"
)

func TestClassify(t *testing.T) {
	cases := map[string]string{
		"KDC_ERR_PREAUTH_FAILED":      "ldap.kerberos.bad_credentials",
		"KDC_ERR_C_PRINCIPAL_UNKNOWN": "ldap.kerberos.principal_unknown",
		"KDC_ERR_S_PRINCIPAL_UNKNOWN": "ldap.kerberos.service_principal_unknown",
		"KRB_AP_ERR_SKEW":             "ldap.kerberos.clock_skew",
		"KDC_ERR_CLIENT_REVOKED":      "ldap.kerberos.account_disabled",
		"KDC_ERR_KEY_EXPIRED":         "ldap.kerberos.password_expired",
		"KDC_ERR_ETYPE_NOSUPP":        "ldap.kerberos.etype_unsupported",
		"Networking_Error: dial":      "ldap.kerberos.kdc_unreachable",
		"something else":              "ldap.kerberos.failed",
	}
	for in, want := range cases {
		if got := Classify(errors.New(in), "CORP.EXAMPLE.TEST").Code; got != want {
			t.Errorf("%q → %s，期望 %s", in, got, want)
		}
	}
}

// KDC 只能是已放行的 IP 字面量；默认端口 88；关闭 DNS 发现；强制 TCP。
func TestKrb5ConfUsesOnlyAuthorizedAddressesAndDisablesDNS(t *testing.T) {
	kdcs := []KDC{
		{Addr: authorized(t, "10.0.0.1")},
		{Addr: authorized(t, "10.0.0.2"), Port: 8888},
		{Addr: authorized(t, "2001:db8::1")},
	}
	c, err := Krb5Conf("CORP.EXAMPLE.TEST", kdcs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"udp_preference_limit = 1", "default_realm = CORP.EXAMPLE.TEST",
		"dns_lookup_kdc = false", "dns_lookup_realm = false",
		"kdc = 10.0.0.1:88", "kdc = 10.0.0.2:8888", "kdc = [2001:db8::1]:88",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("krb5.conf 缺少 %q：\n%s", want, c)
		}
	}
}

func TestKrb5ConfRejectsUnauthorizedAndUnsafeInput(t *testing.T) {
	ok := []KDC{{Addr: authorized(t, "10.0.0.1")}}
	cases := map[string]struct {
		realm string
		kdcs  []KDC
	}{
		"空 KDC 列表":    {"CORP.EXAMPLE.TEST", nil},
		"零地址（未授权）":    {"CORP.EXAMPLE.TEST", []KDC{{}}},
		"端口越界":        {"CORP.EXAMPLE.TEST", []KDC{{Addr: authorized(t, "10.0.0.1"), Port: 70000}}},
		"区域名含换行注入":    {"CORP.EXAMPLE.TEST\n[evil]", ok},
		"区域名含 = 语法字符": {"CORP=EVIL", ok},
		"区域名为空":       {"", ok},
	}
	for name, c := range cases {
		if _, err := Krb5Conf(c.realm, c.kdcs); err == nil {
			t.Errorf("%s：应拒绝", name)
		}
	}
}

// 没有已放行的 KDC 时登录必须失败，且不做任何 SRV 或其它解析（本包已没有解析器）。
func TestLoginWithoutAuthorizedKDCFails(t *testing.T) {
	cfg := Config{Realm: "CORP.EXAMPLE.TEST", Username: "svc", Password: secret.FromString("x")}
	if _, err := Login(context.Background(), cfg, nil); err == nil || codeOf(err) != "ldap.kerberos.kdc_not_found" {
		t.Fatalf("空 KDC 应报 ldap.kerberos.kdc_not_found，实际 %v", err)
	}
	cfg.KDCs = []KDC{{}}
	if _, err := Login(context.Background(), cfg, nil); err == nil || codeOf(err) != "net.addr.unauthorized" {
		t.Fatalf("零地址 KDC 应报 net.addr.unauthorized，实际 %v", err)
	}
}

// 取票据时 gokrb5 只用 krb5.conf 的 [realms] 找 KDC（sendKDCTCP/sendKDCUDP 调 GetKDCs）。
// 区域没列出时必须直接报错：dns_lookup_kdc 关闭，不做 SRV 发现，也就不会向别的地址发包。
func TestTicketRequestForUnlistedRealmFailsDirectly(t *testing.T) {
	text, err := Krb5Conf("CORP.EXAMPLE.TEST", []KDC{{Addr: authorized(t, "10.0.0.1")}})
	if err != nil {
		t.Fatal(err)
	}
	conf, err := config.NewFromString(text)
	if err != nil {
		t.Fatal(err)
	}
	if conf.LibDefaults.DNSLookupKDC || conf.LibDefaults.DNSLookupRealm {
		t.Fatal("dns_lookup_kdc 与 dns_lookup_realm 必须关闭")
	}
	for _, tcp := range []bool{true, false} {
		if n, kdcs, err := conf.GetKDCs("OTHER.TEST", tcp); err == nil || n != 0 || len(kdcs) != 0 {
			t.Fatalf("未列出的区域（tcp=%v）应直接报错，实际 n=%d kdcs=%v err=%v", tcp, n, kdcs, err)
		}
	}
	// 正面对照：已列出的区域解析到放行的那台 KDC。
	n, kdcs, err := conf.GetKDCs("CORP.EXAMPLE.TEST", true)
	if err != nil || n != 1 {
		t.Fatalf("已列出的区域应解析到 1 台 KDC：n=%d err=%v", n, err)
	}
	for _, addr := range kdcs {
		if addr != "10.0.0.1:88" {
			t.Fatalf("KDC 应为放行地址 10.0.0.1:88，实际 %s", addr)
		}
	}
}

func TestValidRealm(t *testing.T) {
	if err := ValidRealm("CORP.EXAMPLE.TEST"); err != nil {
		t.Fatalf("合法区域名被拒绝：%v", err)
	}
	for _, bad := range []string{"", "A B", "A{B", "A#B", "A;B", "A=B", "中文"} {
		if ValidRealm(bad) == nil {
			t.Errorf("%q 应被拒绝", bad)
		}
	}
}

func authorized(t *testing.T, s string) dialaddr.Addr {
	t.Helper()
	return dialaddr.Authorized(netip.MustParseAddr(s))
}

func codeOf(err error) string {
	if e, ok := diag.As(err); ok {
		return e.Code
	}
	return ""
}
