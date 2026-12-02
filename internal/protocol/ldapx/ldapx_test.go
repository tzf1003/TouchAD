package ldapx

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
	"github.com/jcmturner/gokrb5/v8/client"
	krbconfig "github.com/jcmturner/gokrb5/v8/config"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
	"github.com/tzf1003/touchad/internal/secret"
)

func hostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return h, n
}

func code(err error) string {
	if e, ok := diag.As(err); ok {
		return e.Code
	}
	return "<" + errString(err.Error()).Error() + ">"
}

func collect() (diag.Reporter, *[]diag.StageResult) {
	var out []diag.StageResult
	return func(s diag.StageResult) { out = append(out, s) }, &out
}

// 明文 + 口令：客户端自己拒绝，且服务器连一个连接/一个字节都收不到。
func TestPlaintextBindRefusedBeforeAnyNetworkIO(t *testing.T) {
	rec := newRecorder(t, nil)
	host, port := hostPort(t, rec.Addr())
	for _, auth := range []Auth{
		{Kind: AuthSimple, Username: "u", Password: secret.FromString("p")},
		{Kind: AuthKerberos, Username: "u", Password: secret.FromString("p"), Realm: "EXAMPLE.COM", KDCs: kdcsOf(host + ":1")},
		{Kind: AuthKerberosSSPI},
	} {
		report, got := collect()
		_, err := NetDialer{}.Dial(context.Background(), withAddr(Endpoint{Host: "dc.example.test", Port: port, Transport: TransportLDAP}, host), auth, report)
		if code(err) != "ldap.bind.plaintext_refused" {
			t.Fatalf("%s: err = %v", auth.Kind, err)
		}
		if len(*got) != 1 || (*got)[0].Stage != diag.StageBind || (*got)[0].Status != diag.StatusFailed {
			t.Fatalf("应只上报 bind 阶段失败: %+v", *got)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if rec.conns.Load() != 0 || rec.bytes.Load() != 0 {
		t.Fatalf("服务器不应收到任何连接/字节: conns=%d bytes=%d", rec.conns.Load(), rec.bytes.Load())
	}
}

func TestEmptyPasswordSimpleBindRejected(t *testing.T) {
	_, err := NetDialer{}.Dial(context.Background(), Endpoint{Host: "h", Transport: TransportLDAPS}, Auth{Kind: AuthSimple, Username: "u"}, nil)
	if code(err) != "ldap.config.no_credential" {
		t.Fatalf("空口令应被拒绝（否则等于匿名绑定）: %v", err)
	}
}

func TestKerberosRequiresFQDN(t *testing.T) {
	_, err := NetDialer{}.Dial(context.Background(), Endpoint{Host: "10.0.0.5", Transport: TransportLDAPS},
		Auth{Kind: AuthKerberos, Username: "u", Password: secret.FromString("p"), Realm: "X.TEST"}, nil)
	if code(err) != "ldap.kerberos.host_must_be_fqdn" {
		t.Fatalf("err = %v", err)
	}
}

func TestDNSAndTCPErrors(t *testing.T) {
	// 没有放行地址时不做 DNS：直接失败，不发任何包。
	report, got := collect()
	_, err := NetDialer{}.Dial(context.Background(), Endpoint{Host: "no-such-host.invalid", Transport: TransportLDAPS, Timeout: 3 * time.Second}, Auth{Kind: AuthAnonymous}, report)
	if code(err) != "net.addr.unauthorized" {
		t.Fatalf("err = %v", err)
	}
	if (*got)[len(*got)-1].Stage != diag.StageDNS || !strings.Contains((*got)[len(*got)-1].Error.Message, "没有已授权的地址") {
		t.Fatalf("stages = %+v", *got)
	}

	// 拒绝连接：先占一个端口再关掉。
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	h, p := hostPort(t, addr)
	_, err = NetDialer{}.Dial(context.Background(), withAddr(Endpoint{Host: "127.0.0.1", Port: p, Transport: TransportLDAP}, h), Auth{Kind: AuthAnonymous}, nil)
	if code(err) != "net.tcp.refused" {
		t.Fatalf("err = %v", err)
	}
}

func tlsServer(t *testing.T, host string) (addr, caPEM string) {
	t.Helper()
	cert, pemStr := selfSignedCert(t, host)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), pemStr
}

func TestTLSVerificationDiagnostics(t *testing.T) {
	addr, caPEM := tlsServer(t, "dc.example.test")
	h, p := hostPort(t, addr)
	dial := func(host string, tlsOpt TLSOptions) (error, []diag.StageResult) {
		report, got := collect()
		_, err := NetDialer{}.Dial(context.Background(), withAddr(Endpoint{Host: host, Port: p, Transport: TransportLDAPS, TLS: tlsOpt, Timeout: 2 * time.Second}, h), Auth{Kind: AuthAnonymous}, report)
		return err, *got
	}

	err, _ := dial("dc.example.test", TLSOptions{})
	if code(err) != "ldap.tls.unknown_authority" {
		t.Fatalf("自签名证书应是 unknown_authority: %v", err)
	}
	err, _ = dial("other.example.test", TLSOptions{CAPEM: caPEM})
	if code(err) != "ldap.tls.hostname_mismatch" {
		t.Fatalf("主机名不符应是 hostname_mismatch: %v", err)
	}
	// 导入 CA 且主机名相符：TLS 阶段通过（服务器不说 LDAP，之后在 rootdse 阶段失败，而不是 tls 阶段）。
	err, stages := dial("dc.example.test", TLSOptions{CAPEM: caPEM})
	if code(err) != "ldap.rootdse.failed" {
		t.Fatalf("err = %v", err)
	}
	var tlsOK bool
	for _, s := range stages {
		if s.Stage == diag.StageTLS && s.Status == diag.StatusOK {
			tlsOK = true
		}
	}
	if !tlsOK {
		t.Fatalf("TLS 阶段应成功: %+v", stages)
	}
	// 跳过校验：同样通过 TLS 阶段，且详情里标注了「已跳过证书校验」。
	err, stages = dial("whatever.test", TLSOptions{SkipVerify: true})
	if code(err) != "ldap.rootdse.failed" {
		t.Fatalf("err = %v", err)
	}
	for _, s := range stages {
		if s.Stage == diag.StageTLS && !strings.Contains(s.Detail, "跳过证书校验") {
			t.Fatalf("应标注已跳过校验: %+v", s)
		}
	}
	// 坏的 CA PEM。
	err, _ = dial("dc.example.test", TLSOptions{CAPEM: "not a pem"})
	if code(err) != "ldap.tls.bad_ca" {
		t.Fatalf("err = %v", err)
	}
}

// Host 是 IP、证书有该 IP 的 SAN：开启校验的 LDAPS 应通过 TLS 阶段；不能把 ServerName 置空（评审 #56）。
func TestTLSVerificationWithIPHost(t *testing.T) {
	addr, caPEM := tlsServer(t, "127.0.0.1")
	h, p := hostPort(t, addr)
	if cfg, _, e := tlsConfig(Endpoint{Host: "127.0.0.1"}); e != nil || cfg.ServerName != "127.0.0.1" {
		t.Fatalf("ServerName = %q, %v", cfg.ServerName, e)
	}
	report, got := collect()
	_, err := NetDialer{}.Dial(context.Background(), withAddr(Endpoint{Host: h, Port: p, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: caPEM}, Timeout: 2 * time.Second}, h), Auth{Kind: AuthAnonymous}, report)
	if code(err) != "ldap.rootdse.failed" { // 过了 TLS，之后服务器不说 LDAP
		t.Fatalf("IP 主机名校验应通过 TLS 阶段: %v", err)
	}
	var tlsOK bool
	for _, s := range *got {
		tlsOK = tlsOK || (s.Stage == diag.StageTLS && s.Status == diag.StatusOK)
	}
	if !tlsOK {
		t.Fatalf("TLS 阶段应成功: %+v", *got)
	}
}

// 假 LDAP 服务器：对 StartTLS 扩展请求回 protocolError(2)，之后记录是否又收到任何数据（绑定）。
func fakeStartTLSRefuser(t *testing.T) (addr string, afterBytes func() int64, bindSeen func() bool) {
	t.Helper()
	var after int64
	var bind bool
	rec := newRecorder(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		pkt, err := ber.ReadPacket(br)
		if err != nil {
			return
		}
		id := pkt.Children[0].Value.(int64)
		resp := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "msg")
		resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
		ext := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 24, nil, "ExtendedResponse")
		ext.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(2), "resultCode"))
		ext.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
		ext.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "StartTLS not supported", "diagnostic"))
		resp.AppendChild(ext)
		c.Write(resp.Bytes())
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		for {
			next, err := ber.ReadPacket(br)
			if err != nil {
				break
			}
			after++
			if len(next.Children) >= 2 && next.Children[1].Tag == 0 {
				bind = true
			}
		}
	})
	return rec.Addr(), func() int64 { return after }, func() bool { return bind }
}

func TestStartTLSFailureNeverFallsBackToPlaintext(t *testing.T) {
	addr, after, bindSeen := fakeStartTLSRefuser(t)
	h, p := hostPort(t, addr)
	report, got := collect()
	_, err := NetDialer{}.Dial(context.Background(), withAddr(Endpoint{Host: "dc.example.test", Port: p, Transport: TransportStartTLS, Timeout: 2 * time.Second}, h),
		Auth{Kind: AuthSimple, Username: "u", Password: secret.FromString("hunter2")}, report)
	if code(err) != "ldap.tls.starttls_failed" {
		t.Fatalf("err = %v", err)
	}
	last := (*got)[len(*got)-1]
	if last.Stage != diag.StageTLS || last.Status != diag.StatusFailed {
		t.Fatalf("最后一个阶段应是 tls 失败: %+v", last)
	}
	time.Sleep(700 * time.Millisecond)
	if bindSeen() || after() != 0 {
		t.Fatalf("StartTLS 失败后不应再发送任何 LDAP 报文（含绑定）：after=%d bind=%v", after(), bindSeen())
	}
}

func TestContextCancelStopsDial(t *testing.T) {
	// 服务器接受连接但永不回应：LDAPS 握手会一直挂起，取消应让 Dial 立即返回。
	rec := newRecorder(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	h, p := hostPort(t, rec.Addr())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := NetDialer{}.Dial(ctx, withAddr(Endpoint{Host: "dc.example.test", Port: p, Transport: TransportLDAPS, TLS: TLSOptions{SkipVerify: true}, Timeout: 30 * time.Second}, h), Auth{Kind: AuthAnonymous}, nil)
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("应返回错误")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("取消后 Dial 未返回")
	}
}

func TestClassifyBind(t *testing.T) {
	cases := map[string]string{
		"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563": "ldap.bind.invalid_credentials",
		"... AcceptSecurityContext error, data 775, v4563":                                        "ldap.bind.account_locked",
		"... AcceptSecurityContext error, data 532, v4563":                                        "ldap.bind.password_expired",
		"... AcceptSecurityContext error, data 701, v4563":                                        "ldap.bind.password_expired",
		"... AcceptSecurityContext error, data 533, v4563":                                        "ldap.bind.account_disabled",
		"... AcceptSecurityContext error, data 525, v4563":                                        "ldap.bind.user_not_found",
		"... AcceptSecurityContext error, data 773, v4563":                                        "ldap.bind.must_change_password",
	}
	for text, want := range cases {
		err := newLDAPErrForTest(49, text)
		if got := classifyBind(err); got.Code != want {
			t.Errorf("%q → %s, 期望 %s", text, got.Code, want)
		}
	}
	got := classifyBind(newLDAPErrForTest(8, "00002028: LdapErr: DSID-0C090259, comment: The server requires binds to turn on integrity checking"))
	if got.Code != "ldap.bind.strong_auth_required" || !strings.Contains(got.Hint, "LDAPS") {
		t.Fatalf("rc=8: %+v", got)
	}
	if classifyBind(errors.New("boom")).Code != "ldap.bind.failed" {
		t.Fatal("非 LDAP 错误应落到 ldap.bind.failed")
	}
	if g := classifyBind(newLDAPErrForTest(49, "80090346: LdapErr: DSID-0C09058E, comment: AcceptSecurityContext error, data 80090346, v4563")); g.Code != "ldap.bind.channel_binding" {
		// 真实 Windows 域控（winlab 实测）以 rc=49 + 80090346 拒绝，必须识别为 channel binding 而不是口令错误
		t.Fatalf("rc=49 + 80090346 应识别为 channel_binding，得到 %s", g.Code)
	}
}

// GSSAPI 绑定失败：go-ldap 的 *Error 属于 bind 阶段；其余（gokrb5 取服务票据等客户端侧步骤）属于 kerberos 阶段。
func TestClassifyGSSAPI(t *testing.T) {
	cases := []struct {
		err   error
		code  string
		stage diag.Stage
	}{
		{errors.New("TGS Exchange Error: KDC_ERR_S_PRINCIPAL_UNKNOWN"), "ldap.kerberos.service_principal_unknown", diag.StageKerberos},
		{errors.New("KRB_AP_ERR_SKEW: clock skew too great"), "ldap.kerberos.clock_skew", diag.StageKerberos},
		{errors.New("communicating with KDC: i/o timeout"), "ldap.kerberos.kdc_unreachable", diag.StageKerberos},
		{errors.New("something unexpected"), "ldap.kerberos.failed", diag.StageKerberos},
		{&kerb.APRepError{Reason: "ctime/cusec mismatch"}, "ldap.kerberos.ap_rep_invalid", diag.StageBind},
		{newLDAPErrForTest(8, "00002028: LdapErr: DSID-0C090259, comment: The server requires binds to turn on integrity checking"), "ldap.bind.strong_auth_required", diag.StageBind},
		{newLDAPErrForTest(49, "... AcceptSecurityContext error, data 52e, v4563"), "ldap.bind.invalid_credentials", diag.StageBind},
	}
	for _, c := range cases {
		got := classifyGSSAPI(c.err, "LAB.TOUCHAD.TEST")
		if got.Code != c.code || got.Stage != c.stage {
			t.Errorf("%v → %s/%s，期望 %s/%s", c.err, got.Stage, got.Code, c.stage, c.code)
		}
	}
}

func TestRejectPlainUnicodePwd(t *testing.T) {
	if RejectPlainUnicodePwd(false, []string{"cn", "UnicodePwd"}) == nil {
		t.Fatal("明文连接上改 unicodePwd 应被拒绝")
	}
	if RejectPlainUnicodePwd(true, []string{"unicodePwd"}) != nil || RejectPlainUnicodePwd(false, []string{"cn"}) != nil {
		t.Fatal("加密连接或其他属性应放行")
	}
}

func TestDNSFromDN(t *testing.T) {
	if got := DNSFromDN("DC=lab,DC=touchad,DC=test"); got != "lab.touchad.test" {
		t.Fatal(got)
	}
	if DNSFromDN("") != "" {
		t.Fatal("空 DN")
	}
}

// 真实 Windows 域控的 80090346 文本（winlab 实测）必须落到 channel_binding，而不是 invalid_credentials（同为 rc49）。
func TestClassifyGSSAPIChannelBindingRealText(t *testing.T) {
	err := newLDAPErrForTest(49, "80090346: LdapErr: DSID-0C09058E, comment: AcceptSecurityContext error, data 80090346, v4563")
	got := classifyGSSAPI(err, "WIN.TOUCHAD.TEST")
	if got.Code != "ldap.bind.channel_binding" || got.Stage != diag.StageBind {
		t.Fatalf("得到 %s/%s", got.Stage, got.Code)
	}
}

// SSPI 在非 Windows 平台必须明确失败（不静默改走别的认证方式）；Windows 上由 winlab 实机验证。
func TestKerberosSSPIUnsupportedOffWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 上走真实 SSPI，见 winlab 测试")
	}
	_, e := newSSPIInitiator(tls.ConnectionState{}, false, true)
	if e == nil || e.Code != kerb.CodeSSPIUnsupported {
		t.Fatalf("期望 %s，得到 %+v", kerb.CodeSSPIUnsupported, e)
	}
}

func TestKerberosSSPIRequiresFQDN(t *testing.T) {
	_, err := NetDialer{}.Dial(context.Background(), Endpoint{Host: "10.0.0.5", Transport: TransportLDAPS}, Auth{Kind: AuthKerberosSSPI}, nil)
	if code(err) != "ldap.kerberos.host_must_be_fqdn" {
		t.Fatalf("err = %v", err)
	}
}

// 通道绑定预检：TLS 连接上取不到就失败（fail-closed），明文不带；两条路径（gokrb5/SSPI）共用这一处。
func TestTLSChannelBindingFailClosed(t *testing.T) {
	ed := func() *x509.Certificate {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ed"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, priv.Public(), priv)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ok"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	good, _ := x509.ParseCertificate(der)

	for _, tc := range []struct {
		name    string
		st      tls.ConnectionState
		hasTLS  bool
		wantErr bool
	}{
		{"TLS 状态不可用", tls.ConnectionState{}, false, true},
		{"没有对端证书", tls.ConnectionState{}, true, true},
		{"Ed25519 叶证书（无哈希）", tls.ConnectionState{PeerCertificates: []*x509.Certificate{ed}}, true, true},
		{"ECDSA/SHA-256 叶证书", tls.ConnectionState{PeerCertificates: []*x509.Certificate{good}}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cb, e := tlsChannelBinding(tc.st, tc.hasTLS, true)
			if tc.wantErr {
				if e == nil || e.Code != kerb.CodeChannelBindingUnavailable || e.Stage != diag.StageKerberos || cb != nil {
					t.Fatalf("应 fail-closed 为 %s：cb=%x e=%+v", kerb.CodeChannelBindingUnavailable, cb, e)
				}
				if _, e2 := newKerberosInitiator(nil, tc.st, tc.hasTLS, true); e2 == nil || e2.Code != kerb.CodeChannelBindingUnavailable {
					t.Fatalf("newKerberosInitiator 也应拒绝：%+v", e2)
				}
				return
			}
			if e != nil || !strings.HasPrefix(string(cb), "tls-server-end-point:") {
				t.Fatalf("cb=%q e=%+v", cb, e)
			}
		})
	}
	// 明文（仅显式允许明文绑定时才会走到）：没有证书，不带通道绑定，也不是错误。
	if cb, e := tlsChannelBinding(tls.ConnectionState{}, false, false); cb != nil || e != nil {
		t.Fatalf("明文不应带通道绑定：%x %+v", cb, e)
	}
}

// TLS 上的 Kerberos 发起方必须是带通道绑定的 kerb.Initiator；明文（显式允许）则不带。
// gokrb5 client 离线构造即可（取 TGT/服务票据才联网），不依赖靶场。
func TestKerberosInitiatorCarriesChannelBindingOnTLS(t *testing.T) {
	cl := client.NewWithPassword("alice", "LAB.TOUCHAD.TEST", "x", krbconfig.New())
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "dc"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	leaf, _ := x509.ParseCertificate(der)

	g, e := newKerberosInitiator(cl, tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}, true, true)
	if e != nil {
		t.Fatal(e)
	}
	if ini, ok := g.(*kerb.Initiator); !ok || !ini.WithChannelBinding() {
		t.Fatalf("TLS 上应是带通道绑定的 kerb.Initiator：%T", g)
	}
	g, e = newKerberosInitiator(cl, tls.ConnectionState{}, false, false)
	if e != nil {
		t.Fatal(e)
	}
	if ini, ok := g.(*kerb.Initiator); !ok || ini.WithChannelBinding() {
		t.Fatalf("明文不应带通道绑定：%T", g)
	}
}

type fakeGSS struct {
	goldap.GSSAPIClient
	deleted int
}

func (f *fakeGSS) DeleteSecContext() error { f.deleted++; return nil }

type countCloser struct{ n int }

func (c *countCloser) Close() error { c.n++; return nil }

// go-ldap 的 GSSAPIBind 只会 defer DeleteSecContext：包装必须在这时释放底层资源（SSPI 凭据句柄），且只释放一次。
func TestCloseOnDeleteReleasesResource(t *testing.T) {
	cc := &countCloser{}
	g := closeOnDelete{GSSAPIClient: &fakeGSS{}, Closer: cc}
	if err := g.DeleteSecContext(); err != nil || cc.n != 1 {
		t.Fatalf("Close 调用次数 = %d，err = %v", cc.n, err)
	}
}
