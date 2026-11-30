package ldapx

import "testing"

func TestDNHelpers(t *testing.T) {
	if !SameDN("cn=A,DC=x,dc=y", "CN=a, dc=X ,DC=Y") {
		t.Fatal("SameDN 应忽略大小写与空白")
	}
	if SameDN("cn=A,dc=x", "cn=B,dc=x") || SameDN("bad", "bad") {
		t.Fatal("SameDN 误判")
	}
	if !UnderDN("cn=a,ou=o,dc=x", "ou=o,dc=x") || UnderDN("ou=o,dc=x", "ou=o,dc=x") || UnderDN("cn=a,ou=p,dc=x", "ou=o,dc=x") {
		t.Fatal("UnderDN 误判")
	}
	p, err := ParentDN(`cn=a\,b,ou=o,dc=x`)
	if err != nil || p != "ou=o,dc=x" {
		t.Fatalf("ParentDN = %q %v", p, err)
	}
	if p, _ := ParentDN("dc=x"); p != "" {
		t.Fatalf("单 RDN 的父应为空: %q", p)
	}
	r, err := FirstRDN(`cn=a\,b,ou=o,dc=x`)
	if err != nil || r != `cn=a\,b` {
		t.Fatalf("FirstRDN = %q %v", r, err)
	}
	j, err := JoinDN("cn=new", "ou=o,dc=x")
	if err != nil || j != "cn=new,ou=o,dc=x" {
		t.Fatalf("JoinDN = %q %v", j, err)
	}
	if _, err := JoinDN("cn=a,ou=b", "dc=x"); err == nil {
		t.Fatal("多 RDN 不应被当作单个 RDN")
	}
}
