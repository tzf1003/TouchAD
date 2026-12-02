package access

import (
	"context"
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// KerberosRealm：域配置写了 realm 就用它；否则取凭据主体名（UPN）的域部分，与登录时 buildAuth 的推导一致。
func TestKerberosRealmConfiguredWinsElseUPNSuffix(t *testing.T) {
	cases := []struct{ configured, principal, want string }{
		{"LAB.TEST", "alice@corp.example", "LAB.TEST"},
		{"", "alice@corp.example", "corp.example"},
		{"", "alice", ""},
		{"", "@corp.example", ""},
	}
	for _, c := range cases {
		if got := KerberosRealm(c.configured, c.principal); got != c.want {
			t.Errorf("KerberosRealm(%q, %q) = %q，想要 %q", c.configured, c.principal, got, c.want)
		}
	}
}

// 域没写 realm 时，判定阶段的 SRV 发现用凭据 UPN 的域部分；写了 realm 则仍以配置为准。
func TestDialRealmFromCredentialPrincipalWhenUnset(t *testing.T) {
	cases := []struct{ name, realm, wantSRV string }{
		{"未配置 realm 时取 UPN 域部分", "", "kerberos.tcp.corp.example"},
		{"配置了 realm 时以配置为准", "LAB.TEST", "kerberos.tcp.lab.test"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := &fakeResolver{hosts: map[string][]string{"dc1.lab.test": {"192.0.2.10"}}}
			g, _, db := dialGuard(t, r, nil)
			ctx := context.Background()
			if err := db.Credentials().Create(ctx, store.Credential{ID: "cred-upn", ProjectID: store.DefaultProjectID, Name: "upn", Kind: "password",
				Username: "alice@corp.example", Ciphertext: []byte{0}, Nonce: []byte{0}, KeyVersion: 1, CreatedAt: store.Now(), UpdatedAt: store.Now()}); err != nil {
				t.Fatal(err)
			}
			draft := store.Domain{Servers: []store.Server{{Host: "dc1.lab.test"}}, Port: 389, Transport: "ldap",
				AuthType: "kerberos", Realm: c.realm, CredentialID: "cred-upn"}
			gr, err := g.Check(ctx, Request{Actor: Local("ops"), Action: ActDirectoryConnect, DialDraft: &draft})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := g.AuthorizeDomainDial(ctx, gr); err != nil {
				t.Fatal(err)
			}
			if len(r.srvs) != 1 || r.srvs[0] != c.wantSRV {
				t.Fatalf("SRV 查询 = %v，想要 [%s]", r.srvs, c.wantSRV)
			}
		})
	}
}
