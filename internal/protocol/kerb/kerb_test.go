package kerb

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

type fakeResolver struct{ srvs []*net.SRV }

func (f fakeResolver) LookupHost(context.Context, string) ([]string, error) {
	return nil, errors.New("unused")
}
func (f fakeResolver) LookupSRV(_ context.Context, svc, proto, name string) (string, []*net.SRV, error) {
	if svc != "kerberos" || proto != "tcp" || name != "corp.example.test" {
		return "", nil, errors.New("no such record")
	}
	return "", f.srvs, nil
}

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

func TestDiscoverKDCsExplicitWinsAndSRVSorted(t *testing.T) {
	got, derr := discoverKDCs(context.Background(), fakeResolver{}, "CORP.EXAMPLE.TEST", []string{" 10.0.0.1:88 ", ""})
	if derr != nil || len(got) != 1 || got[0] != "10.0.0.1:88" {
		t.Fatalf("显式 KDC：%v %v", got, derr)
	}
	r := fakeResolver{srvs: []*net.SRV{{Target: "b.corp.example.test.", Port: 88, Priority: 20}, {Target: "a.corp.example.test.", Port: 88, Priority: 10}}}
	got, derr = discoverKDCs(context.Background(), r, "CORP.EXAMPLE.TEST", nil)
	if derr != nil || len(got) != 2 || got[0] != "a.corp.example.test:88" {
		t.Fatalf("SRV 排序：%v %v", got, derr)
	}
	if _, derr = discoverKDCs(context.Background(), fakeResolver{}, "OTHER.TEST", nil); derr == nil || derr.Code != "ldap.kerberos.kdc_not_found" {
		t.Fatalf("没有 KDC 应报 kdc_not_found：%v", derr)
	}
}

func TestKrb5ConfForcesTCPAndDefaultsPort(t *testing.T) {
	c := krb5Conf("CORP.EXAMPLE.TEST", []string{"10.0.0.1", "10.0.0.2:8888"})
	for _, want := range []string{"udp_preference_limit = 1", "default_realm = CORP.EXAMPLE.TEST", "kdc = 10.0.0.1:88", "kdc = 10.0.0.2:8888", "dns_lookup_kdc = false"} {
		if !strings.Contains(c, want) {
			t.Errorf("krb5.conf 缺少 %q：\n%s", want, c)
		}
	}
}
