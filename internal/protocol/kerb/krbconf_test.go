package kerb

import (
	"testing"

	"github.com/jcmturner/gokrb5/v8/config"
)

// 凭据区域与资产所属域各有一台已放行 KDC：配置只列这两个区域，资产域的主机经 [domain_realm] 落到自己的区域，且 DNS 发现关闭。
func TestKrbConfMapsAssetDomainToItsOwnRealm(t *testing.T) {
	cred := []KDC{{Addr: authorized(t, "10.0.0.1")}}
	asset := []KDC{{Addr: authorized(t, "10.0.0.2")}}
	text, err := KrbConf("CORP.EXAMPLE.TEST",
		[]Realm{{Name: "CORP.EXAMPLE.TEST", KDCs: cred}, {Name: "win.test", KDCs: asset}},
		[]DomainRealm{{Domain: "Win.Test", Realm: "WIN.TEST"}})
	if err != nil {
		t.Fatal(err)
	}
	conf, err := config.NewFromString(text)
	if err != nil {
		t.Fatalf("生成的配置无法解析: %v\n%s", err, text)
	}
	if conf.LibDefaults.DNSLookupKDC || conf.LibDefaults.DNSLookupRealm {
		t.Fatalf("DNS 发现必须关闭:\n%s", text)
	}
	if got := conf.ResolveRealm("wlws1.win.test"); got != "WIN.TEST" {
		t.Fatalf("资产域主机应落到 WIN.TEST，得到 %q", got)
	}
	if got := conf.ResolveRealm("wlws1.other.test"); got != "" {
		t.Fatalf("未映射的域不应有区域，得到 %q", got)
	}
	n, kdcs, err := conf.GetKDCs("WIN.TEST", true)
	if err != nil || n != 1 || kdcs[1] != "10.0.0.2:88" {
		t.Fatalf("资产区域的 KDC 应只有 10.0.0.2:88，得到 n=%d kdcs=%v err=%v", n, kdcs, err)
	}
	n, kdcs, err = conf.GetKDCs("CORP.EXAMPLE.TEST", true)
	if err != nil || n != 1 || kdcs[1] != "10.0.0.1:88" {
		t.Fatalf("凭据区域的 KDC 应只有 10.0.0.1:88，得到 n=%d kdcs=%v err=%v", n, kdcs, err)
	}
}

func TestKrbConfRejectsBadRealmLayouts(t *testing.T) {
	kdc := []KDC{{Addr: authorized(t, "10.0.0.1")}}
	cases := []struct {
		name    string
		def     string
		realms  []Realm
		domains []DomainRealm
	}{
		{"default realm not listed", "CORP.TEST", []Realm{{Name: "WIN.TEST", KDCs: kdc}}, nil},
		{"duplicate realm ignoring case", "CORP.TEST", []Realm{{Name: "CORP.TEST", KDCs: kdc}, {Name: "corp.test", KDCs: kdc}}, nil},
		{"realm without KDC", "CORP.TEST", []Realm{{Name: "CORP.TEST", KDCs: kdc}, {Name: "WIN.TEST"}}, nil},
		{"realm name injection", "CORP.TEST", []Realm{{Name: "CORP.TEST", KDCs: kdc}, {Name: "WIN} x", KDCs: kdc}}, nil},
		{"domain maps to unlisted realm", "CORP.TEST", []Realm{{Name: "CORP.TEST", KDCs: kdc}}, []DomainRealm{{Domain: "win.test", Realm: "WIN.TEST"}}},
		{"domain name injection", "CORP.TEST", []Realm{{Name: "CORP.TEST", KDCs: kdc}}, []DomainRealm{{Domain: "win.test}", Realm: "CORP.TEST"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if text, err := KrbConf(c.def, c.realms, c.domains); err == nil {
				t.Fatalf("应当拒绝，却生成了配置:\n%s", text)
			}
		})
	}
}
