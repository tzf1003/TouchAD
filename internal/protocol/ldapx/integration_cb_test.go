//go:build integration

package ldapx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/protocol/kerb"
	"github.com/tzf1003/touchad/internal/secret"
)

// 直接用 kerb.Initiator 对靶场做 GSSAPI 绑定，便于传入指定的通道绑定（正确 / 错误 / 无）。
func gssBindWithCB(t *testing.T, d labDC, cbFor func(*x509.Certificate) []byte) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sess, err := kerb.Login(ctx, kerb.Config{Realm: labRealm, Username: "alice", Password: secret.FromString(labPass),
		KDCs: []string{d.addr(d.kdc)}, Timeout: 15 * time.Second}, nil)
	if err != nil {
		t.Fatalf("取 TGT：%v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(labCA(t, d)))
	lc, err := goldap.DialURL("ldaps://"+d.addr(d.ldaps), goldap.DialWithTLSConfig(&tls.Config{ServerName: labHost, RootCAs: pool, MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatalf("连接 LDAPS：%v", err)
	}
	defer lc.Close()
	st, _ := lc.TLSConnectionState()
	return lc.GSSAPIBind(kerb.NewInitiator(sess.Client, cbFor(st.PeerCertificates[0])), "ldap/"+labHost, "")
}

func TestLabKerberosChannelBinding(t *testing.T) {
	d := strictDC
	requireLab(t, d)
	right := func(c *x509.Certificate) []byte { b, _ := kerb.TLSServerEndPoint(c); return b }
	t.Run("正确的 tls-server-end-point", func(t *testing.T) {
		if err := gssBindWithCB(t, d, right); err != nil {
			t.Fatalf("带正确通道绑定应成功：%v", err)
		}
	})
	t.Run("无通道绑定（对照）", func(t *testing.T) {
		err := gssBindWithCB(t, d, func(*x509.Certificate) []byte { return nil })
		t.Logf("靶场（Samba）对无通道绑定的行为：err=%v", err)
	})
	t.Run("错误的通道绑定（探测 Samba 是否校验）", func(t *testing.T) {
		err := gssBindWithCB(t, d, func(c *x509.Certificate) []byte { return append([]byte("tls-server-end-point:"), make([]byte, 32)...) })
		t.Logf("靶场（Samba）对错误通道绑定的行为：err=%v", err)
	})
}
