package certpin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func cert(t *testing.T, key *ecdsa.PrivateKey, serial int64) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "dc"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestDescribeSPKIStableAcrossReissue(t *testing.T) {
	k := key(t)
	a, b := Describe(cert(t, k, 1)), Describe(cert(t, k, 2))
	if a.SPKISHA256 != b.SPKISHA256 || a.CertSHA256 == b.CertSHA256 {
		t.Fatalf("同钥换发：SPKI 应相同、整证书指纹应不同: %+v %+v", a, b)
	}
	if len(a.SPKISHA256) != 64 || len(a.CertSHA1) != 40 {
		t.Fatalf("长度不对: %+v", a)
	}
	if c := Describe(cert(t, key(t), 3)); c.SPKISHA256 == a.SPKISHA256 {
		t.Fatal("不同密钥 SPKI 不应相同")
	}
}

func TestNormalizeAndFormat(t *testing.T) {
	h := strings.Repeat("ab", 32)
	for _, in := range []string{h, strings.ToUpper(h), FormatFingerprint(h), " " + h + "\n"} {
		if got, ok := NormalizeFingerprint(in); !ok || got != h {
			t.Errorf("%q → %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "zz", h[:62], h + "00", strings.Repeat("g", 64)} {
		if _, ok := NormalizeFingerprint(in); ok {
			t.Errorf("%q 应被拒绝", in)
		}
	}
	if f := FormatFingerprint(h); !strings.HasPrefix(f, "AB:AB:") || strings.Count(f, ":") != 31 {
		t.Fatalf("format = %s", f)
	}
}

func TestMatch(t *testing.T) {
	h := strings.Repeat("ab", 32)
	if !Match([]string{"x", h}, h) || Match([]string{"x"}, h) || Match(nil, h) {
		t.Fatal("Match 不对")
	}
}

func verify(t *testing.T, cfg *tls.Config, c *x509.Certificate) error {
	t.Helper()
	return cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}})
}

func TestApplyPinnedOnlyTrustsPin(t *testing.T) {
	k := key(t)
	pinned := Describe(cert(t, k, 1)).SPKISHA256
	cfg := &tls.Config{InsecureSkipVerify: false}
	obs := Apply(cfg, "dc.test", []string{pinned}, nil)
	if !cfg.InsecureSkipVerify {
		t.Fatal("固定模式由 VerifyConnection 判定，应关闭标准链校验")
	}
	if err := verify(t, cfg, cert(t, k, 2)); err != nil { // 同钥换发
		t.Fatalf("同钥应通过: %v", err)
	}
	if info, ok := obs.Peer(); !ok || info.SPKISHA256 != pinned || obs.Mismatched() {
		t.Fatalf("obs = %+v", info)
	}
	err := verify(t, cfg, cert(t, key(t), 3))
	var me *MismatchError
	if !errors.As(err, &me) || !obs.Mismatched() || me.Host != "dc.test" {
		t.Fatalf("换钥应 MismatchError: %v", err)
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{}); !errors.Is(err, ErrNoPeerCertificate) {
		t.Fatalf("无证书: %v", err)
	}
	// 即便调用方事先把 InsecureSkipVerify 打开，也不能放行不匹配的证书。
	cfg2 := &tls.Config{InsecureSkipVerify: true}
	Apply(cfg2, "dc.test", []string{pinned}, nil)
	if err := verify(t, cfg2, cert(t, key(t), 4)); err == nil {
		t.Fatal("skip_verify 不得放行不符的证书")
	}
}

func TestApplyWithoutPinsKeepsVerificationAndRecordsPeer(t *testing.T) {
	called := false
	cfg := &tls.Config{VerifyConnection: func(tls.ConnectionState) error { called = true; return nil }}
	obs := Apply(cfg, "h", nil, nil)
	if cfg.InsecureSkipVerify {
		t.Fatal("无 pin 不应改动校验行为")
	}
	c := cert(t, key(t), 1)
	if err := verify(t, cfg, c); err != nil || !called {
		t.Fatalf("应串联原校验: %v %v", err, called)
	}
	if info, ok := obs.Peer(); !ok || info.CertSHA256 != Describe(c).CertSHA256 {
		t.Fatal("应记录叶证书")
	}
	wantErr := errors.New("bad")
	cfg = &tls.Config{VerifyConnection: func(tls.ConnectionState) error { return wantErr }}
	Apply(cfg, "h", nil, nil)
	if err := verify(t, cfg, c); !errors.Is(err, wantErr) {
		t.Fatalf("原校验失败应原样返回: %v", err)
	}
}

func TestExpiryOf(t *testing.T) {
	now := time.Now()
	if ExpiryOf(now.Add(90*24*time.Hour), now) != ExpiryOK || ExpiryOf(now.Add(29*24*time.Hour), now) != ExpirySoon || ExpiryOf(now.Add(-time.Second), now) != ExpiryExpired {
		t.Fatal("到期判定不对")
	}
}
