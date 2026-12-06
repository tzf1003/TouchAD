package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestStringPatterns(t *testing.T) {
	cases := []struct{ name, in, leak string }{
		{"key=value", "bind failed password=hunter2 for user", "hunter2"},
		{"冒号", `pwd: "Sup3r Secret"`, "Sup3r"},
		{"json", `{"password":"p@ss","user":"a"}`, "p@ss"},
		{"url 口令", "ldap://admin:Zz9!x@dc1.corp.example:389", "Zz9!x"},
		{"bearer", "Authorization: Bearer abcdef0123456789.token", "abcdef0123456789"},
		{"negotiate", "Negotiate YIIGhgYGKwYBBQUCoIIGejCCBnagDTALBgkqhkiG9xIBAgKhBAMCAQ6i", "YIIGhgYG"},
		{"私钥", "x\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\ny", "MIIEpAIBAAKCAQEA"},
		{"私钥截断", "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq", "MIIEvQIBADANBgkq"},
		{"unicodePwd", "unicodePwd=\"AAAA\"", "AAAA"},
		{"gss base64", "ticket " + "YII" + strings.Repeat("A", 80), strings.Repeat("A", 80)},
	}
	for _, c := range cases {
		got := String(c.in)
		if strings.Contains(got, c.leak) {
			t.Errorf("%s: 仍含明文 %q: %q", c.name, c.leak, got)
		}
		if !strings.Contains(got, Mask) {
			t.Errorf("%s: 应含占位符: %q", c.name, got)
		}
	}
	if got := String("connected to dc1.corp.example in 12ms"); got != "connected to dc1.corp.example in 12ms" {
		t.Errorf("普通文本不应被改动: %q", got)
	}
}

func TestValueNested(t *testing.T) {
	in := map[string]any{
		"host":  "dc1",
		"auth":  map[string]any{"Password": "p1", "bind-pw": "p2", "user": "u"},
		"list":  []any{map[string]any{"api_key": "k"}, "token=zzz", 3},
		"attrs": map[string]any{"ms-Mcs-AdmPwd": "laps!", "msLAPS-EncryptedPassword;range=0-1": "x", "cn": "pc1"},
		"err":   errors.New("password=oops"),
	}
	out := Value(in)
	b, _ := json.Marshal(out)
	s := string(b)
	for _, leak := range []string{"p1", "p2", `"k"`, "zzz", "laps!", "oops", `"x"`} {
		if strings.Contains(s, leak) {
			t.Errorf("嵌套结构仍含 %q: %s", leak, s)
		}
	}
	for _, keep := range []string{"dc1", `"u"`, "pc1"} {
		if !strings.Contains(s, keep) {
			t.Errorf("不应遮蔽 %q: %s", keep, s)
		}
	}
	// 不修改入参。
	if in["auth"].(map[string]any)["Password"] != "p1" {
		t.Error("Value 不应修改入参")
	}
}

func TestSensitiveAttributes(t *testing.T) {
	for _, a := range []string{"ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msFVE-RecoveryPassword", "msDS-ManagedPassword", "unicodePwd", "userPassword", "msLAPS-Password;range=0-0"} {
		if !IsSensitiveAttribute(a) {
			t.Errorf("%s 应被识别为敏感属性", a)
		}
	}
	for _, a := range []string{"cn", "sAMAccountName", "memberOf", "description"} {
		if IsSensitiveAttribute(a) {
			t.Errorf("%s 不应敏感", a)
		}
	}
}

func TestHandler(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(NewHandler(slog.NewJSONHandler(&buf, nil))).With("token", "t0k3n")
	l.Info("login password=abc123", "user", "alice", "password", "hunter2",
		slog.Group("req", slog.String("Authorization", "Bearer xxxxxxxxxxxx"), slog.String("path", "/x")),
		"err", errors.New("bind: secret=s3"),
		slog.Any("headers", map[string]string{"Cookie": "sid=1", "Accept": "a"}))
	out := buf.String()
	for _, leak := range []string{"t0k3n", "abc123", "hunter2", "xxxxxxxxxxxx", "s3\"", "sid=1"} {
		if strings.Contains(out, leak) {
			t.Errorf("日志仍含 %q: %s", leak, out)
		}
	}
	for _, keep := range []string{"alice", "/x"} {
		if !strings.Contains(out, keep) {
			t.Errorf("不应遮蔽 %q: %s", keep, out)
		}
	}
}

// ARCHITECTURE.md §8.3 的敏感属性清单必须全部被覆盖（大小写不敏感，含 ;range=/;binary 选项后缀）。
func TestSensitiveAttributesCoverArchitectureList(t *testing.T) {
	list := []string{
		"unicodePwd", "userPassword", "unixUserPassword", "msSFU30Password", "dBCSPwd", "ntPwdHistory", "lmPwdHistory",
		"supplementalCredentials", "trustAuthIncoming", "trustAuthOutgoing", "initialAuthIncoming", "initialAuthOutgoing",
		"currentValue", "priorValue",
		"ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory",
		"msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory",
		"msFVE-RecoveryPassword", "msFVE-KeyPackage", "msDS-ManagedPassword",
	}
	for _, a := range list {
		if !IsSensitiveAttribute(a) || !IsSensitiveAttribute(strings.ToUpper(a)) || !IsSensitiveAttribute(a+";binary") {
			t.Errorf("%s 未被识别为敏感属性", a)
		}
		if got := Value(map[string]any{a: "s3cr3t"}); strings.Contains(fmt.Sprint(got), "s3cr3t") {
			t.Errorf("%s 的值未被遮蔽: %v", a, got)
		}
	}
	if IsSensitiveAttribute("cn") || IsSensitiveAttribute("sAMAccountName") {
		t.Error("普通属性不应被遮蔽")
	}
}

// credential_id 是引用而非秘密：审计排障需要看到域引用的是哪条凭据。
func TestCredentialIDNotMasked(t *testing.T) {
	for _, k := range []string{"credential_id", "credentialId", "credential-id"} {
		if IsSensitiveKey(k) {
			t.Errorf("%s 不应被遮蔽", k)
		}
	}
	for _, k := range []string{"credential", "credentials", "credential_secret", "credentialPassword"} {
		if !IsSensitiveKey(k) {
			t.Errorf("%s 应被遮蔽", k)
		}
	}
}

// 带选项、大小写混写、OID 写法都按同一个基名判断（请求与返回两侧共用这一个函数）。
func TestSensitiveAttributeDescriptions(t *testing.T) {
	yes := []string{
		"ms-Mcs-AdmPwd;range=0-*", "MS-MCS-ADMPWD", "UNICODEPWD;binary", " unicodePwd ", "userPassword;lang-en;binary",
		"1.2.840.113556.1.4.90", "1.2.840.113556.1.4.90;binary", "OID.1.2.840.113556.1.4.90", "2.5.4.35",
	}
	for _, a := range yes {
		if !IsSensitiveAttribute(a) {
			t.Errorf("%q 应被识别为敏感属性", a)
		}
	}
	no := []string{"cn", "member;range=0-1499", "ms-Mcs-AdmPwdExpirationTime", "2.5.4.3", "1.2.840.113556.1.4.221", ""}
	for _, a := range no {
		if IsSensitiveAttribute(a) {
			t.Errorf("%q 不应敏感", a)
		}
	}
	if !IsNumericOID("1.2.3") || !IsNumericOID("oid.1.2.3;binary") || IsNumericOID("cn") || IsNumericOID("1") || IsNumericOID("1.2.x") {
		t.Error("IsNumericOID 判断有误")
	}
}

func TestAttrBaseNormalizesOID(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.840.113556.1.4.090":         "1.2.840.113556.1.4.90",
		"OID.1.2.840.113556.1.4.090;bin": "1.2.840.113556.1.4.90",
		"oid.2.5.04.3":                   "2.5.4.3",
		"1.0.0":                          "1.0.0",
		"1..2":                           "1..2",
		"cn":                             "cn",
	} {
		if got := AttrBase(in); got != want {
			t.Errorf("AttrBase(%q) = %q，想要 %q", in, got, want)
		}
	}
	if !IsSensitiveAttribute("1.2.840.113556.1.4.090") || !IsSensitiveAttribute("OID.1.2.840.113556.1.4.90") {
		t.Error("前导零与 OID. 前缀写法的 unicodePwd 应判为敏感")
	}
}

// 空格分隔的长选项（#31 进程命令行）：值被遮蔽，选项名保留；相似但不是敏感选项的词不受影响。
func TestSpaceSeparatedLongOptionValuesAreMasked(t *testing.T) {
	for in, want := range map[string]string{
		"svc.exe --password CANARY-31 --port 5985": "svc.exe --password *** --port 5985",
		`tool --password "CANARY 31" x`:            "tool --password *** x",
		"tool --passwd 'CANARY 31' x":              "tool --passwd *** x",
		"tool --api-key CANARY-31":                 "tool --api-key ***",
		"tool --db_password CANARY-31":             "tool --db_password ***",
		"tool -Password CANARY-31":                 "tool -Password ***",
		"tool --token CANARY-31 --x 1":             "tool --token *** --x 1",
		"tool --password=CANARY-31":                "tool --password=***",
		"tool --password CANARY-31 --token T-2":    "tool --password *** --token ***",
	} {
		if got := String(in); got != want {
			t.Errorf("String(%q) = %q，想要 %q", in, got, want)
		}
	}
	for _, in := range []string{
		"tool --bypass x --passenger y",
		"tool --password-file C:\\secrets\\p.txt",
		"tool --tokenizer on",
		"tool --pass-through",
	} {
		if got := String(in); got != in {
			t.Errorf("String(%q) = %q，不应改写", in, got)
		}
	}
}
