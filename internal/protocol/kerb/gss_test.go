package kerb

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"hash"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// fakeKDC 提供一个无需真实 KDC 的服务票据：票据密文是占位字节（发起方不解它），会话密钥是随机 AES256。
type fakeKDC struct {
	key types.EncryptionKey
	spn string
}

func newFakeKDC(t *testing.T) *fakeKDC {
	t.Helper()
	kv := make([]byte, 32)
	if _, err := rand.Read(kv); err != nil {
		t.Fatal(err)
	}
	return &fakeKDC{key: types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: kv}}
}

func (k *fakeKDC) ticket(spn string) (messages.Ticket, types.EncryptionKey, error) {
	k.spn = spn
	return messages.Ticket{
		TktVNO: iana.PVNO, Realm: "LAB.TOUCHAD.TEST",
		SName:   types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"ldap", "dc1.lab.touchad.test"}},
		EncPart: types.EncryptedData{EType: etypeID.AES256_CTS_HMAC_SHA1_96, KVNO: 1, Cipher: []byte("opaque")},
	}, k.key, nil
}

func newTestInitiator(k *fakeKDC, cb []byte) *Initiator {
	return newInitiator(k.ticket, "LAB.TOUCHAD.TEST", types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"user1"}}, cb)
}

// parseAPReq 扮演服务器：解开 AP-REQ 与认证器。
func parseAPReq(t *testing.T, k *fakeKDC, tok []byte) (messages.APReq, types.Authenticator) {
	t.Helper()
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(tok, &raw); err != nil || raw.Class != asn1.ClassApplication || raw.Tag != 0 {
		t.Fatalf("不是 GSS 外壳：%v", err)
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(raw.Bytes, &oid)
	if err != nil || !oid.Equal(gssapi.OIDKRB5.OID()) {
		t.Fatalf("OID 不符：%v %v", oid, err)
	}
	if len(rest) < 2 || rest[0] != 0x01 || rest[1] != 0x00 {
		t.Fatalf("TOK_ID 应为 AP-REQ(0100)：% x", rest[:2])
	}
	var req messages.APReq
	if err := req.Unmarshal(rest[2:]); err != nil {
		t.Fatal(err)
	}
	if err := req.DecryptAuthenticator(k.key); err != nil {
		t.Fatal(err)
	}
	return req, req.Authenticator
}

// apRepToken 构造服务器的 AP-REP 令牌；ctime/cusec 由调用方决定，以便造出各种坏的应答。
func apRepToken(t *testing.T, key types.EncryptionKey, ctime time.Time, cusec int, subkey *types.EncryptionKey) []byte {
	t.Helper()
	part := messages.EncAPRepPart{CTime: ctime.UTC(), Cusec: cusec}
	if subkey != nil {
		part.Subkey = *subkey
	}
	pb, err := asn1.Marshal(part)
	if err != nil {
		t.Fatal(err)
	}
	pb = asn1tools.AddASNAppTag(pb, 27)
	ed, err := crypto.GetEncryptedData(pb, key, keyusage.AP_REP_ENCPART, 1)
	if err != nil {
		t.Fatal(err)
	}
	rep := struct {
		PVNO    int                 `asn1:"explicit,tag:0"`
		MsgType int                 `asn1:"explicit,tag:1"`
		EncPart types.EncryptedData `asn1:"explicit,tag:2"`
	}{iana.PVNO, msgtype.KRB_AP_REP, ed}
	rb, err := asn1.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	rb = asn1tools.AddASNAppTag(rb, 15)
	oid, _ := asn1.Marshal(gssapi.OIDKRB5.OID())
	return asn1tools.AddASNAppTag(append(append(oid, 0x02, 0x00), rb...), 0)
}

func TestAPReqCarriesMutualAndChannelBinding(t *testing.T) {
	k := newFakeKDC(t)
	cb := append([]byte("tls-server-end-point:"), sha256.New().Sum(nil)...)
	c := newTestInitiator(k, cb)
	tok, more, err := c.InitSecContextWithOptions("ldap/dc1.lab.touchad.test", nil, nil)
	if err != nil || !more {
		t.Fatalf("首个令牌应是 AP-REQ 且需要继续：more=%v err=%v", more, err)
	}
	if k.spn != "ldap/dc1.lab.touchad.test" {
		t.Errorf("SPN = %q", k.spn)
	}
	req, auth := parseAPReq(t, k, tok)
	if !types.IsFlagSet(&req.APOptions, flags.APOptionMutualRequired) {
		t.Error("AP-REQ 必须带 mutual-required（Windows Server 2022 要求）")
	}
	if auth.Cksum.CksumType != chksumtype.GSSAPI || len(auth.Cksum.Checksum) != 24 {
		t.Fatalf("校验和类型/长度不符：%+v", auth.Cksum)
	}
	ck := auth.Cksum.Checksum
	if binary.LittleEndian.Uint32(ck[:4]) != 16 {
		t.Error("Lgth 应为 16")
	}
	want := Bnd(cb)
	if string(ck[4:20]) != string(want[:]) {
		t.Errorf("Bnd 不符：% x，期望 % x", ck[4:20], want)
	}
	if got := binary.LittleEndian.Uint32(ck[20:]); got != uint32(gssapi.ContextFlagInteg|gssapi.ContextFlagConf|gssapi.ContextFlagMutual) {
		t.Errorf("GSS flags = %#x", got)
	}
	if !c.WithChannelBinding() {
		t.Error("应报告带通道绑定")
	}
}

func TestAPReqWithoutChannelBindingHasZeroBnd(t *testing.T) {
	k := newFakeKDC(t)
	c := newTestInitiator(k, nil)
	tok, _, err := c.InitSecContext("ldap/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, auth := parseAPReq(t, k, tok)
	if string(auth.Cksum.Checksum[4:20]) != string(make([]byte, 16)) {
		t.Errorf("无通道绑定时 Bnd 应全零：% x", auth.Cksum.Checksum[4:20])
	}
	if c.WithChannelBinding() {
		t.Error("不应报告带通道绑定")
	}
}

func TestAPRepAccepted(t *testing.T) {
	k := newFakeKDC(t)
	c := newTestInitiator(k, nil)
	tok, _, _ := c.InitSecContext("ldap/x", nil)
	_, auth := parseAPReq(t, k, tok)
	out, more, err := c.InitSecContext("ldap/x", apRepToken(t, k.key, auth.CTime, auth.Cusec, nil))
	if err != nil || more || out == nil {
		t.Fatalf("合法 AP-REP 应使上下文完成：out=%v more=%v err=%v", out, more, err)
	}
}

func TestAPRepRejected(t *testing.T) {
	k := newFakeKDC(t)
	other := newFakeKDC(t) // 另一把密钥：冒充服务器的人没有服务密钥
	cases := []struct {
		name string
		mk   func(auth types.Authenticator) []byte
	}{
		{"cusec 不符", func(a types.Authenticator) []byte { return apRepToken(t, k.key, a.CTime, a.Cusec+1, nil) }},
		{"ctime 不符", func(a types.Authenticator) []byte {
			return apRepToken(t, k.key, a.CTime.Add(time.Second), a.Cusec, nil)
		}},
		{"密钥不符", func(a types.Authenticator) []byte { return apRepToken(t, other.key, a.CTime, a.Cusec, nil) }},
		{"不是 AP-REP", func(types.Authenticator) []byte { return []byte{0x01, 0x02, 0x03} }},
		{"空令牌", func(types.Authenticator) []byte { return []byte{} }},
		{"服务器没回令牌（nil）", func(types.Authenticator) []byte { return nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestInitiator(k, nil)
			tok, _, _ := c.InitSecContext("ldap/x", nil)
			_, auth := parseAPReq(t, k, tok)
			_, _, err := c.InitSecContext("ldap/x", tc.mk(auth))
			var ae *APRepError
			if !errors.As(err, &ae) {
				t.Fatalf("应返回 *APRepError，得到 %v", err)
			}
			if d := ClassifyAPRep(err); d == nil || d.Code != CodeAPRepInvalid {
				t.Errorf("诊断码不符：%+v", d)
			}
			// 校验失败后不得进入 SASL 协商。
			if _, nerr := c.NegotiateSaslAuth([]byte("x"), ""); nerr == nil {
				t.Error("AP-REP 未通过时 NegotiateSaslAuth 必须失败")
			}
		})
	}
}

func TestAPRepBeforeAPReq(t *testing.T) {
	k := newFakeKDC(t)
	c := newTestInitiator(k, nil)
	_, _, err := c.InitSecContext("ldap/x", apRepToken(t, k.key, time.Now(), 1, nil))
	var ae *APRepError
	if !errors.As(err, &ae) {
		t.Fatalf("未发 AP-REQ 就收到 AP-REP 应失败：%v", err)
	}
}

// 服务器的 SASL 最后一步：发 wrap 令牌（4 字节安全层能力），发起方回「无安全层」且校验和可被服务器验证。
func TestNegotiateSaslAuthSelectsNoSecurityLayer(t *testing.T) {
	k := newFakeKDC(t)
	c := newTestInitiator(k, nil)
	tok, _, _ := c.InitSecContext("ldap/x", nil)
	_, auth := parseAPReq(t, k, tok)
	if _, _, err := c.InitSecContext("ldap/x", apRepToken(t, k.key, auth.CTime, auth.Cusec, nil)); err != nil {
		t.Fatal(err)
	}
	// 服务器声明支持「无安全层 + 完整性 + 保密」，最大缓冲 65536。
	srv := &gssapi.WrapToken{Flags: 0b1, SndSeqNum: 0, Payload: []byte{0x07, 0x00, 0x01, 0x00}}
	et, _ := crypto.GetEtype(k.key.KeyType)
	srv.EC = uint16(et.GetHMACBitLength() / 8)
	if err := srv.SetCheckSum(k.key, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		t.Fatal(err)
	}
	// 真实服务器（Windows/Samba）发的是 RRC=EC 的旋转布局：头 | 校验和 | 载荷，go-ldap 的解析器按这个布局读。
	sb := make([]byte, 16, 16+len(srv.CheckSum)+len(srv.Payload))
	copy(sb, []byte{0x05, 0x04, srv.Flags, 0xFF})
	binary.BigEndian.PutUint16(sb[4:], srv.EC)
	binary.BigEndian.PutUint16(sb[6:], srv.EC)
	sb = append(append(sb, srv.CheckSum...), srv.Payload...)
	out, err := c.NegotiateSaslAuth(sb, "")
	if err != nil {
		t.Fatal(err)
	}
	var back gssapi.WrapToken
	if err := back.Unmarshal(out, false); err != nil {
		t.Fatal(err)
	}
	if ok, verr := back.Verify(k.key, keyusage.GSSAPI_INITIATOR_SEAL); !ok || verr != nil {
		t.Fatalf("发起方令牌校验和不符：%v", verr)
	}
	if string(back.Payload) != string([]byte{0, 0, 0, 0}) {
		t.Errorf("必须选「无安全层」：% x", back.Payload)
	}
	// 篡改服务器令牌 → 失败。
	sb[len(sb)-1] ^= 0xff
	c2 := newTestInitiator(k, nil)
	tok2, _, _ := c2.InitSecContext("ldap/x", nil)
	_, a2 := parseAPReq(t, k, tok2)
	_, _, _ = c2.InitSecContext("ldap/x", apRepToken(t, k.key, a2.CTime, a2.Cusec, nil))
	_, err = c2.NegotiateSaslAuth(sb, "")
	var ae *APRepError
	if !errors.As(err, &ae) {
		t.Errorf("被篡改的服务器令牌必须被拒绝，且归为双向认证/完整性失败（*APRepError）：%v", err)
	}
	if d := ClassifyAPRep(err); d == nil || d.Code != CodeAPRepInvalid {
		t.Errorf("诊断码不符：%+v", d)
	}
}

// 外部已知向量：testdata 里是靶场 LDAPS 的叶证书（公开的测试证书，不含私钥，签名算法 sha256WithRSA）。
// 期望值由独立实现（Python hashlib/struct，按 RFC 5929 §4.1 与 RFC 4121 §4.1.1.2 / MIT krb5 的公式）算出，
// 并经评审人在同一张证书上独立复算一致，不是把被测代码的公式再抄一遍：
//
//	sha256(DER) = b75e9748…230a16
//	Bnd         = md5(LE32{0,0,0,0,len(app)} ‖ app) = bb44fe1e11459184ea2e4900036cbc50
func TestChannelBindingExternalVector(t *testing.T) {
	pemBytes, err := os.ReadFile("testdata/lab-leaf-sha256rsa.crt")
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(pemBytes)
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	app, err := TLSServerEndPoint(cert)
	if err != nil {
		t.Fatal(err)
	}
	const wantHash = "b75e974864af1087d863006d0c77eba65fb3ca90b22c25426074045527230a16"
	if got := hex.EncodeToString(app[len("tls-server-end-point:"):]); got != wantHash {
		t.Errorf("证书哈希 = %s，期望 %s", got, wantHash)
	}
	const wantBnd = "bb44fe1e11459184ea2e4900036cbc50"
	b := Bnd(app)
	if got := hex.EncodeToString(b[:]); got != wantBnd {
		t.Errorf("Bnd = %s，期望 %s", got, wantBnd)
	}
}

func selfSigned(t *testing.T, alg x509.SignatureAlgorithm) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dc1"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), SignatureAlgorithm: alg}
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

// TLSServerEndPoint 只看 Raw 与 SignatureAlgorithm（Go 无法签出 MD5/SHA-1 证书，所以直接构造）。
// 期望的哈希算法按 RFC 5929 §4.1：MD5/SHA-1 提升为 SHA-256，其余沿用签名所用的哈希。
func TestTLSServerEndPointHashSelection(t *testing.T) {
	raw := []byte("fake-der-bytes")
	h := func(f func() hash.Hash) []byte { x := f(); x.Write(raw); return x.Sum(nil) }
	cases := []struct {
		alg  x509.SignatureAlgorithm
		want []byte
	}{
		{x509.MD5WithRSA, h(sha256.New)},
		{x509.SHA1WithRSA, h(sha256.New)},
		{x509.ECDSAWithSHA1, h(sha256.New)},
		{x509.DSAWithSHA1, h(sha256.New)},
		{x509.SHA256WithRSA, h(sha256.New)},
		{x509.SHA256WithRSAPSS, h(sha256.New)},
		{x509.ECDSAWithSHA256, h(sha256.New)},
		{x509.SHA384WithRSA, h(sha512.New384)},
		{x509.SHA384WithRSAPSS, h(sha512.New384)},
		{x509.ECDSAWithSHA384, h(sha512.New384)},
		{x509.SHA512WithRSA, h(sha512.New)},
		{x509.SHA512WithRSAPSS, h(sha512.New)},
		{x509.ECDSAWithSHA512, h(sha512.New)},
	}
	for _, tc := range cases {
		t.Run(tc.alg.String(), func(t *testing.T) {
			got, err := TLSServerEndPoint(&x509.Certificate{Raw: raw, SignatureAlgorithm: tc.alg})
			if err != nil {
				t.Fatal(err)
			}
			if want := append([]byte("tls-server-end-point:"), tc.want...); !bytes.Equal(got, want) {
				t.Errorf("%s：得到 %x，期望 %x", tc.alg, got, want)
			}
		})
	}
	for _, alg := range []x509.SignatureAlgorithm{x509.UnknownSignatureAlgorithm, x509.PureEd25519, x509.MD2WithRSA} {
		if _, err := TLSServerEndPoint(&x509.Certificate{Raw: raw, SignatureAlgorithm: alg}); !errors.Is(err, ErrNoChannelBinding) {
			t.Errorf("%s 没有可用哈希，应失败：%v", alg, err)
		}
	}
}

// 真证书（ECDSA P-384 / SHA-384）端到端：哈希覆盖整张 DER。
func TestTLSServerEndPointRealCert(t *testing.T) {
	c := selfSigned(t, x509.ECDSAWithSHA384)
	got, err := TLSServerEndPoint(c)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum384(c.Raw)
	if want := append([]byte("tls-server-end-point:"), sum[:]...); !bytes.Equal(got, want) {
		t.Errorf("得到 %x，期望 %x", got, want)
	}
}

func TestTLSServerEndPointNoHash(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ed"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	if _, err := TLSServerEndPoint(c); !errors.Is(err, ErrNoChannelBinding) {
		t.Fatalf("Ed25519 证书没有哈希，应失败而不是悄悄不带通道绑定：%v", err)
	}
	if _, err := TLSServerEndPoint(nil); !errors.Is(err, ErrNoChannelBinding) {
		t.Fatalf("无证书应失败：%v", err)
	}
}
