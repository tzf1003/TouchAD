package winrm

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
	"github.com/tzf1003/touchad/internal/secret"
)

// krbKDCs 返回测试用的单个已放行 KDC；hp 为 "ip" 或 "ip:port"（无端口时 Port 为 0，即 88）。
// 产品代码里放行地址只能经 access.Guard 得到；测试直接构造。
func krbKDCs(hp string) []kerb.KDC {
	host, port, err := net.SplitHostPort(hp)
	if err != nil {
		host, port = hp, "0"
	}
	n, _ := strconv.Atoi(port)
	return []kerb.KDC{{Addr: dialaddr.Authorized(netip.MustParseAddr(host)), Port: n}}
}

// writeKrbFor 与 Target 的 Kerberos 路径一样：先由 kerb.KrbConf 渲染并校验，再落盘。
func writeKrbFor(realm string, kdcs []kerb.KDC) (string, error) {
	conf, err := kerb.KrbConf(realm, []kerb.Realm{{Name: realm, KDCs: kdcs}}, nil)
	if err != nil {
		return "", err
	}
	return writeKrb5Conf(conf)
}

func TestTargetValidate(t *testing.T) {
	pw := secret.FromString("x")
	cases := []struct {
		name    string
		t       Target
		wantErr string
	}{
		{"ntlm http ok", Target{Host: "h", Addr: loopbackAddr(), Auth: AuthNTLM, Username: "u", Password: pw}, ""},
		{"basic https ok", Target{Host: "h", Addr: loopbackAddr(), HTTPS: true, Auth: AuthBasic, Username: "u", Password: pw}, ""},
		{"no authorized address", Target{Host: "h", Auth: AuthNTLM, Username: "u", Password: pw}, "no authorized dial address"},
		{"basic over http rejected", Target{Host: "h", Auth: AuthBasic, Username: "u", Password: pw}, "only allowed over HTTPS"},
		{"no password", Target{Host: "h", Auth: AuthNTLM, Username: "u"}, "required"},
		{"no host", Target{Auth: AuthNTLM, Username: "u", Password: pw}, "host is required"},
		{"unknown auth", Target{Host: "h", Auth: "hash", Username: "u", Password: pw}, "unknown auth"},
		{"kerberos ok", Target{Host: "dc.example.test", Addr: loopbackAddr(), Auth: AuthKerberos, Username: "u", Password: pw, Realm: "EXAMPLE.TEST", KDCs: krbKDCs("10.0.0.1")}, ""},
		{"kerberos short host", Target{Host: "dc", Auth: AuthKerberos, Username: "u", Password: pw, Realm: "EXAMPLE.TEST", KDCs: krbKDCs("10.0.0.1")}, "fully-qualified"},
		{"kerberos no kdc", Target{Host: "dc.example.test", Auth: AuthKerberos, Username: "u", Password: pw, Realm: "EXAMPLE.TEST"}, "realm and at least one KDC"},
		{"kerberos realm 含换行", Target{Host: "dc.example.test", Auth: AuthKerberos, Username: "u", Password: pw, Realm: "A.TEST\n[realms]", KDCs: krbKDCs("10.0.0.1")}, "区域名含非法字符"},
		{"kerberos realm 含 Unicode", Target{Host: "dc.example.test", Auth: AuthKerberos, Username: "u", Password: pw, Realm: "wın.test", KDCs: krbKDCs("10.0.0.1")}, "区域名含非法字符"},
		{"kerberos kdc 未授权（零值）", Target{Host: "dc.example.test", Auth: AuthKerberos, Username: "u", Password: pw, Realm: "A.TEST", KDCs: []kerb.KDC{{}}}, "未经授权"},
		{"kerberos https", Target{Host: "dc.example.test", HTTPS: true, Auth: AuthKerberos, Username: "u", Password: pw, Realm: "R", KDCs: krbKDCs("10.0.0.1")}, "not supported"},
		{"kerberos 资产域区域（T17）ok", Target{Host: "dc.win.test", Addr: loopbackAddr(), Auth: AuthKerberos, Username: "u", Password: pw, Realm: "CORP.TEST", KDCs: krbKDCs("10.0.0.1"),
			Realms: []kerb.Realm{{Name: "WIN.TEST", KDCs: krbKDCs("10.0.0.2")}}, DomainRealms: []kerb.DomainRealm{{Domain: "win.test", Realm: "WIN.TEST"}}}, ""},
		{"kerberos 域映射到未列出的区域", Target{Host: "dc.win.test", Addr: loopbackAddr(), Auth: AuthKerberos, Username: "u", Password: pw, Realm: "CORP.TEST", KDCs: krbKDCs("10.0.0.1"),
			DomainRealms: []kerb.DomainRealm{{Domain: "win.test", Realm: "WIN.TEST"}}}, "没有列出 KDC"},
	}
	for _, c := range cases {
		err := c.t.Validate()
		if c.wantErr == "" && err != nil || c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
			t.Errorf("%s: err=%v want %q", c.name, err, c.wantErr)
		}
	}
}

func TestTargetDefaults(t *testing.T) {
	if (Target{}).port() != 5985 || (Target{HTTPS: true}).port() != 5986 || (Target{Port: 9}).port() != 9 {
		t.Fatal("port defaults")
	}
	if (Target{}).opTimeout() != 15*time.Second || (Target{OperationTimeout: time.Second}).opTimeout() != time.Second {
		t.Fatal("timeout defaults")
	}
}

func TestWriteKrb5Conf(t *testing.T) {
	p, err := writeKrbFor("win.example.test", append(krbKDCs("10.0.0.1"), krbKDCs("10.0.0.2:8088")...))
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(p)
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o600 && !isWindows() {
		t.Fatalf("mode: %v %v", st, err)
	}
	b, _ := os.ReadFile(p)
	s := string(b)
	for _, want := range []string{"default_realm = WIN.EXAMPLE.TEST", "kdc = 10.0.0.1:88", "kdc = 10.0.0.2:8088", "dns_lookup_kdc = false"} {
		if !strings.Contains(s, want) {
			t.Errorf("krb5.conf 缺少 %q:\n%s", want, s)
		}
	}
}

// realm/KDC 会被原样写进 krb5.conf：换行等控制字符可注入额外配置项（例如改写 KDC），必须拒绝，且不留下临时文件。
func TestWriteKrb5ConfRejectsInjection(t *testing.T) {
	cases := []struct {
		name  string
		realm string
		kdcs  []kerb.KDC
	}{
		{"realm 含换行", "WIN.TEST\n[realms]\n", krbKDCs("10.0.0.1")},
		{"realm 含花括号", "WIN.TEST}", krbKDCs("10.0.0.1")},
		{"realm 为空", "  ", krbKDCs("10.0.0.1")},
		{"realm 含 Unicode（大写后会变成 ASCII）", "WİN.TEST", krbKDCs("10.0.0.1")},
		{"realm 含 ı（U+0131）", "wın.test", krbKDCs("10.0.0.1")},
		{"realm 含 ſ（U+017F）", "ſales.test", krbKDCs("10.0.0.1")},
		{"realm 含全角字符", "ＷＩＮ.TEST", krbKDCs("10.0.0.1")},
		{"KDC 零值（未经授权）", "WIN.TEST", []kerb.KDC{{}}},
		{"KDC 端口越界", "WIN.TEST", []kerb.KDC{{Addr: dialaddr.Authorized(netip.MustParseAddr("10.0.0.1")), Port: 70000}}},
		{"没有 KDC", "WIN.TEST", nil},
	}
	for _, c := range cases {
		if p, err := writeKrbFor(c.realm, c.kdcs); err == nil {
			_ = os.Remove(p)
			t.Errorf("%s：应被拒绝", c.name)
		}
	}
}

func TestCleanErrStripsBinary(t *testing.T) {
	long := "kerberos request returned HTTP 500: " + strings.Repeat("\x00\x01\xffabc\n", 200)
	got := cleanErr(errString(long)).Error()
	if len(got) > 400 || strings.ContainsAny(got, "\x00\x01\n") {
		t.Fatalf("未清理: %q", got)
	}
	if cleanErr(nil) != nil {
		t.Fatal("nil")
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func isWindows() bool { return os.PathSeparator == '\\' }

// 明文通道上不允许 Basic（口令会以明文发出）；Kerberos 目标要求 FQDN 与 KDC。
func TestValidateRejectsBasicOverHTTP(t *testing.T) {
	tg := Target{Host: "h.example.test", Addr: loopbackAddr(), Auth: AuthBasic, Username: "u", Password: secret.FromString("p")}
	if err := tg.Validate(); err == nil || !strings.Contains(err.Error(), "only allowed over HTTPS") {
		t.Fatalf("HTTP 上的 Basic 应被拒绝: %v", err)
	}
	tg.HTTPS = true
	if err := tg.Validate(); err != nil {
		t.Fatalf("HTTPS 上的 Basic 应允许: %v", err)
	}
}
