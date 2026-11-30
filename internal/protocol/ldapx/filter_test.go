package ldapx

import (
	"errors"
	"reflect"
	"testing"
)

func TestParseFilterValid(t *testing.T) {
	cases := []struct {
		in    string
		attrs []string
	}{
		{"(objectClass=*)", []string{"objectClass"}},
		{"(&(objectClass=user)(sAMAccountName=al*))", []string{"objectClass", "sAMAccountName"}},
		{"(|(cn=a)(cn=b)(!(mail=*)))", []string{"cn", "mail"}},
		{"(userAccountControl:1.2.840.113556.1.4.803:=2)", []string{"userAccountControl"}},
		{"(memberOf:1.2.840.113556.1.4.1941:=CN=Admins,DC=lab,DC=touchad,DC=test)", []string{"memberOf"}},
		{"(cn=a\\28b\\29)", []string{"cn"}},
		{"(whenCreated>=20240101000000.0Z)", []string{"whenCreated"}},
		{"(name;lang-en=x)", []string{"name;lang-en"}},
		{"(:dn:2.4.6:=x)", nil},
		{"(ms-Mcs-AdmPwd=*)", []string{"ms-Mcs-AdmPwd"}},
	}
	for _, c := range cases {
		n, err := ParseFilter(c.in)
		if err != nil {
			t.Errorf("%s: 意外错误 %v", c.in, err)
			continue
		}
		if got := n.Attributes(); !reflect.DeepEqual(got, c.attrs) {
			t.Errorf("%s: Attributes = %v，期望 %v", c.in, got, c.attrs)
		}
		if n.Describe() == "" {
			t.Errorf("%s: Describe 为空", c.in)
		}
	}
}

func TestParseFilterErrors(t *testing.T) {
	cases := []struct {
		in   string
		code string
		pos  int
	}{
		{"", "ldap.filter.empty", 0},
		{"cn=a", "ldap.filter.missing_open", 0},
		{"(cn=a", "ldap.filter.missing_close", 5},
		{"(cn=a))", "ldap.filter.trailing", 6},
		{"(&)", "ldap.filter.empty_set", 2},
		{"(cn)", "ldap.filter.bad_op", 3},
		{"(=a)", "ldap.filter.no_attr", 1},
		{"(c n=a)", "ldap.filter.bad_attr", 2},
		{"(cn>a)", "ldap.filter.bad_op", 4},
		{"(cn>=a*)", "ldap.filter.bad_wildcard", 6},
		{"(cn=a(b)", "ldap.filter.unescaped", 5},
		{"(cn=a\\zz)", "ldap.filter.bad_escape", 5},
		{"(cn=a\\2)", "ldap.filter.bad_escape", 5},
		{"(!(a=1)(b=2))", "ldap.filter.not_single", 7},
		{"(&(a=1)", "ldap.filter.unexpected_end", 7},
		{"(a:dn=x)", "ldap.filter.bad_extensible", 0},
	}
	for _, c := range cases {
		_, err := ParseFilter(c.in)
		var fe *FilterError
		if !errors.As(err, &fe) {
			t.Errorf("%q: 期望 FilterError，得到 %v", c.in, err)
			continue
		}
		if fe.Code != c.code {
			t.Errorf("%q: code = %s，期望 %s", c.in, fe.Code, c.code)
		}
		if c.pos >= 0 && fe.Pos != c.pos && c.code != "ldap.filter.bad_extensible" {
			t.Errorf("%q: pos = %d，期望 %d", c.in, fe.Pos, c.pos)
		}
	}
}

func TestParseFilterLimits(t *testing.T) {
	deep := ""
	for i := 0; i < 40; i++ {
		deep += "(!"
	}
	deep += "(a=1)"
	for i := 0; i < 40; i++ {
		deep += ")"
	}
	if _, err := ParseFilter(deep); err == nil {
		t.Fatal("过深的过滤器应被拒绝")
	}
	long := "(cn=" + string(make([]byte, filterMaxLen)) + ")"
	if _, err := ParseFilter(long); err == nil {
		t.Fatal("过长的过滤器应被拒绝")
	}
}

func TestUntypedExtensible(t *testing.T) {
	for f, want := range map[string]bool{
		"(:caseExactMatch:=x)": true, "(&(cn=a)(:1.2.840.113556.1.4.803:=2))": true, "(!(:caseExactMatch:=a))": true,
		"(cn:dn:=x)": false, "(userAccountControl:1.2.840.113556.1.4.803:=2)": false, "(cn=a)": false,
	} {
		n, err := ParseFilter(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if got := n.UntypedExtensible(); got != want {
			t.Errorf("%s: UntypedExtensible = %v，想要 %v", f, got, want)
		}
	}
}
