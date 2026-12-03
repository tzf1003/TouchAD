package access

import (
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// 目录设备的基准事实：域 dom-1 的门已开（见各用例的 gate）。
func dirFact() store.ScopeFact {
	return store.ScopeFact{
		ID: "a-1", ProjectID: "p", Source: store.AssetSourceLDAP, DomainID: "dom-1", DomainName: "corp.example",
		DirState: "present", DN: "CN=ws01,OU=Sales,OU=HQ,DC=corp,DC=example",
		Hostname: "ws01", FQDN: "ws01.corp.example", IP: "10.1.2.3",
	}
}

func manualFact() store.ScopeFact {
	return store.ScopeFact{ID: "m-1", ProjectID: "p", Source: store.AssetSourceManual, Hostname: "lab01", FQDN: "lab01.lab.test", IP: "10.9.0.5"}
}

var gateOpen = map[string]bool{"dom-1": true}

func rule(kind, effect, domain, asset, pattern string) store.HostScope {
	return store.HostScope{Kind: kind, Effect: effect, DomainID: domain, AssetID: asset, Pattern: pattern}
}

func TestDecideDefaultDenyAndDomainGate(t *testing.T) {
	allowAll := []store.HostScope{rule(store.ScopeKindCIDR, store.ScopeAllow, "", "", "10.0.0.0/8")}
	if v := Decide(dirFact(), map[string]bool{}, allowAll); v.Authorized || v.Reason != ReasonDomainOut {
		t.Fatalf("域门关闭时即使有允许规则也必须未授权（域不在范围内）: %+v", v)
	}
	orphan := dirFact()
	orphan.DomainID = ""
	if v := Decide(orphan, gateOpen, allowAll); v.Authorized || v.Reason != ReasonDomainOut {
		t.Fatalf("孤儿目录设备必须未授权: %+v", v)
	}
	if v := Decide(manualFact(), gateOpen, nil); v.Authorized || v.Reason != ReasonUnauthorized {
		t.Fatalf("没有规则时默认拒绝: %+v", v)
	}
	deleted := dirFact()
	deleted.DirState = store.DirStateDeleted
	byAsset := []store.HostScope{rule(store.ScopeKindAsset, store.ScopeAllow, "", "a-1", "")}
	if v := Decide(deleted, gateOpen, byAsset); v.Authorized {
		t.Fatalf("已标记删除的资产不得授权: %+v", v)
	}
}

func TestDecideDenyBeatsAllow(t *testing.T) {
	rules := []store.HostScope{
		rule(store.ScopeKindOU, store.ScopeAllow, "dom-1", "", "OU=Sales,OU=HQ,DC=corp,DC=example"),
		rule(store.ScopeKindAsset, store.ScopeDeny, "", "a-1", ""),
	}
	v := Decide(dirFact(), gateOpen, rules)
	if v.Authorized || !v.Excluded || v.Rule == nil || v.Rule.Kind != store.ScopeKindAsset {
		t.Fatalf("排除优先于允许，且要记下排除的规则: %+v", v)
	}
	v = Decide(dirFact(), gateOpen, rules[:1])
	if !v.Authorized || v.Rule == nil || v.Rule.Kind != store.ScopeKindOU {
		t.Fatalf("只有 OU 允许时应授权并记下规则: %+v", v)
	}
}

func TestOUMatchesRDNWiseNotBySuffix(t *testing.T) {
	ou := func(dn string) bool {
		f := dirFact()
		f.DN = dn
		return Decide(f, gateOpen, []store.HostScope{rule(store.ScopeKindOU, store.ScopeAllow, "dom-1", "", "OU=A,DC=corp,DC=example")}).Authorized
	}
	if !ou("CN=ws01,OU=BA,OU=A,DC=corp,DC=example") {
		t.Fatal("子 OU 应落在规则子树内")
	}
	if ou("CN=ws01,OU=XA,DC=corp,DC=example") {
		t.Fatal("字符串后缀相同但不是同一 RDN 的 OU 不得命中（OU=XA 不是 OU=A 的子树）")
	}
	if ou("CN=ws01,DC=corp,DC=example") {
		t.Fatal("上级容器不在子树内")
	}
}

func TestHostnameAllowDoesNotApplyToManualDevices(t *testing.T) {
	// 手工设备的主机名正好匹配 lab*，允许规则也不适用（T10）。
	allow := []store.HostScope{rule(store.ScopeKindHostname, store.ScopeAllow, "", "", "lab*")}
	if v := Decide(manualFact(), gateOpen, allow); v.Authorized {
		t.Fatalf("手工设备的主机名允许规则不适用（T10）: %+v", v)
	}
	deny := []store.HostScope{rule(store.ScopeKindHostname, store.ScopeDeny, "", "", "lab*"), rule(store.ScopeKindCIDR, store.ScopeAllow, "", "", "10.0.0.0/8")}
	if v := Decide(manualFact(), gateOpen, deny); v.Authorized || !v.Excluded {
		t.Fatalf("排除规则对手工设备照常适用: %+v", v)
	}
	// 目录设备（主机名 ws01）用 ws* 允许才生效。
	if v := Decide(dirFact(), gateOpen, []store.HostScope{rule(store.ScopeKindHostname, store.ScopeAllow, "", "", "ws*")}); !v.Authorized {
		t.Fatalf("目录设备的主机名允许规则应生效: %+v", v)
	}
}

func TestHostnamePatternMatchesShortNameOrFQDN(t *testing.T) {
	cases := []struct {
		pattern string
		want    bool
	}{
		{"ws*", true},                // 不含点：比对短主机名
		{"*.corp.example", true},     // 含点：比对 FQDN，* 匹配 ws01
		{"*.example", false},         // * 不跨 '.'：ws01.corp.example 不匹配 *.example
		{"ws0?", true},               // ? 匹配一个字符
		{"ws?.corp.example", false},  // ? 不匹配 ws01 中的两个字符
		{"WS01.CORP.EXAMPLE.", true}, // 规范化前的大小写与尾部点（规则入库前已规范化，这里再次确认比对不敏感）
	}
	for _, c := range cases {
		r := rule(store.ScopeKindHostname, store.ScopeAllow, "dom-1", "", c.pattern)
		got := Decide(dirFact(), gateOpen, []store.HostScope{r}).Authorized
		if got != c.want {
			t.Errorf("pattern %q: got %v want %v", c.pattern, got, c.want)
		}
	}
}

func TestGlobStarNeverCrossesDot(t *testing.T) {
	if !globMatch("*", "ws01") || globMatch("*", "a.b") {
		t.Fatal("* 只匹配不含 '.' 的段")
	}
	if globMatch("ws?", "ws.1") {
		t.Fatal("? 不得匹配 '.'")
	}
}

func TestCIDRNeedsAnIPAndMatchesPrefix(t *testing.T) {
	cidr := []store.HostScope{rule(store.ScopeKindCIDR, store.ScopeAllow, "", "", "10.1.0.0/16")}
	f := manualFact()
	f.IP = "10.1.2.3"
	if !Decide(f, gateOpen, cidr).Authorized {
		t.Fatal("IP 落在前缀内应授权")
	}
	f.IP = "10.2.0.1"
	if Decide(f, gateOpen, cidr).Authorized {
		t.Fatal("IP 不在前缀内不得授权")
	}
	f.IP = ""
	if Decide(f, gateOpen, cidr).Authorized {
		t.Fatal("没有 IP 的资产不匹配 cidr")
	}
	f.IP = "::ffff:10.1.2.3"
	if !Decide(f, gateOpen, cidr).Authorized {
		t.Fatal("IPv4 映射的 IPv6 地址应先还原再比对")
	}
}

func TestNormalizeHostPattern(t *testing.T) {
	for _, bad := range []string{"", "*", "*.*", "??", "ws_01", "ws01..corp", ".corp", "ws01中文", "a b"} {
		if _, err := NormalizeHostPattern(bad); err == nil {
			t.Errorf("应拒绝 %q", bad)
		}
	}
	if got, err := NormalizeHostPattern(" WS*.Corp.Example. "); err != nil || got != "ws*.corp.example" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestNormalizeCIDR(t *testing.T) {
	cases := map[string]string{
		"10.1.2.3/16":         "10.1.0.0/16",
		"10.1.2.3":            "10.1.2.3/32",
		"::ffff:10.1.2.3":     "10.1.2.3/32",
		"2001:db8::1":         "2001:db8::1/128",
		"2001:db8::/32":       "2001:db8::/32",
		"10.1.2.3/32":         "10.1.2.3/32",
		"192.168.1.1/255.0":   "",
		"fe80::1%eth0":        "",
		"0.0.0.0/0":           "",
		"::/0":                "",
		"not-an-address":      "",
		"::ffff:0.0.0.0/64":   "",
		"10.0.0.0/8, 1.1.1.1": "",
	}
	for in, want := range cases {
		got, err := NormalizeCIDR(in)
		if want == "" {
			if err == nil {
				t.Errorf("应拒绝 %q，得到 %q", in, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestNormalizeOU(t *testing.T) {
	if _, err := NormalizeOU(""); err == nil {
		t.Fatal("空 DN 不是合法的 OU 规则")
	}
	got, err := NormalizeOU("OU=Sales,DC=Corp,DC=Example")
	if err != nil || got != "ou=sales,dc=corp,dc=example" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestDialNamePrefersFQDNThenDomainThenShortName(t *testing.T) {
	f := dirFact()
	if got := DialName(f, "corp.example"); got != "ws01.corp.example" {
		t.Fatalf("got %q", got)
	}
	f.FQDN = ""
	if got := DialName(f, "corp.example"); got != "ws01.corp.example" {
		t.Fatalf("目录设备无 FQDN 时补上域 DNS 名: got %q", got)
	}
	m := manualFact()
	m.FQDN = ""
	if got := DialName(m, ""); got != "lab01" {
		t.Fatalf("手工设备无 FQDN 时用主机名: got %q", got)
	}
	m.Hostname = ""
	if got := DialName(m, ""); got != "10.9.0.5" {
		t.Fatalf("没有名字时用 IP: got %q", got)
	}
}
