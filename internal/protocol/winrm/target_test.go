package winrm

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/secret"
)

func TestTargetValidate(t *testing.T) {
	pw := secret.FromString("x")
	cases := []struct {
		name    string
		t       Target
		wantErr string
	}{
		{"ntlm http ok", Target{Host: "h", Auth: AuthNTLM, Username: "u", Password: pw}, ""},
		{"basic https ok", Target{Host: "h", HTTPS: true, Auth: AuthBasic, Username: "u", Password: pw}, ""},
		{"basic over http rejected", Target{Host: "h", Auth: AuthBasic, Username: "u", Password: pw}, "only allowed over HTTPS"},
		{"no password", Target{Host: "h", Auth: AuthNTLM, Username: "u"}, "required"},
		{"no host", Target{Auth: AuthNTLM, Username: "u", Password: pw}, "host is required"},
		{"unknown auth", Target{Host: "h", Auth: "hash", Username: "u", Password: pw}, "unknown auth"},
		{"kerberos ok", Target{Host: "dc.example.test", Auth: AuthKerberos, Username: "u", Password: pw, Realm: "EXAMPLE.TEST", KDCs: []string{"10.0.0.1"}}, ""},
		{"kerberos short host", Target{Host: "dc", Auth: AuthKerberos, Username: "u", Password: pw, Realm: "EXAMPLE.TEST", KDCs: []string{"10.0.0.1"}}, "fully-qualified"},
		{"kerberos no kdc", Target{Host: "dc.example.test", Auth: AuthKerberos, Username: "u", Password: pw, Realm: "EXAMPLE.TEST"}, "realm and at least one KDC"},
		{"kerberos realm 含换行", Target{Host: "dc.example.test", Auth: AuthKerberos, Username: "u", Password: pw, Realm: "A.TEST\n[realms]", KDCs: []string{"10.0.0.1"}}, "invalid kerberos realm"},
		{"kerberos realm 含 Unicode", Target{Host: "dc.example.test", Auth: AuthKerberos, Username: "u", Password: pw, Realm: "wın.test", KDCs: []string{"10.0.0.1"}}, "invalid kerberos realm"},
		{"kerberos kdc 含空白", Target{Host: "dc.example.test", Auth: AuthKerberos, Username: "u", Password: pw, Realm: "A.TEST", KDCs: []string{"10.0.0.1 x"}}, "invalid kerberos KDC"},
		{"kerberos https", Target{Host: "dc.example.test", HTTPS: true, Auth: AuthKerberos, Username: "u", Password: pw, Realm: "R", KDCs: []string{"k"}}, "not supported"},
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
	p, err := writeKrb5Conf("win.example.test", []string{"10.0.0.1", "10.0.0.2:8088"})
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
		kdcs  []string
	}{
		{"realm 含换行", "WIN.TEST\n[realms]\n", []string{"10.0.0.1"}},
		{"realm 含花括号", "WIN.TEST}", []string{"10.0.0.1"}},
		{"realm 为空", "  ", []string{"10.0.0.1"}},
		{"realm 含 Unicode（大写后会变成 ASCII）", "WİN.TEST", []string{"10.0.0.1"}},
		{"realm 含 ı（U+0131）", "wın.test", []string{"10.0.0.1"}},
		{"realm 含 ſ（U+017F）", "ſales.test", []string{"10.0.0.1"}},
		{"realm 含全角字符", "ＷＩＮ.TEST", []string{"10.0.0.1"}},
		{"kdc 含 Unicode", "WIN.TEST", []string{"ｋｄｃ.test"}},
		{"kdc 含换行", "WIN.TEST", []string{"10.0.0.1\n    kdc = 6.6.6.6"}},
		{"kdc 含空格", "WIN.TEST", []string{"10.0.0.1 x"}},
	}
	for _, c := range cases {
		if p, err := writeKrb5Conf(c.realm, c.kdcs); err == nil {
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
	tg := Target{Host: "h.example.test", Auth: AuthBasic, Username: "u", Password: secret.FromString("p")}
	if err := tg.Validate(); err == nil || !strings.Contains(err.Error(), "only allowed over HTTPS") {
		t.Fatalf("HTTP 上的 Basic 应被拒绝: %v", err)
	}
	tg.HTTPS = true
	if err := tg.Validate(); err != nil {
		t.Fatalf("HTTPS 上的 Basic 应允许: %v", err)
	}
}
