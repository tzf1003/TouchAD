package ldapx

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
	gokrbflags "github.com/jcmturner/gokrb5/v8/iana/flags"

	"github.com/tzf1003/touchad/internal/protocol/diag"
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
		{Kind: AuthKerberos, Username: "u", Password: secret.FromString("p"), Realm: "EXAMPLE.COM", KDCs: []string{host + ":1"}},
	} {
		report, got := collect()
		_, err := NetDialer{}.Dial(context.Background(), Endpoint{Host: "dc.example.test", Addr: host, Port: port, Transport: TransportLDAP}, auth, report)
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
	report, got := collect()
	_, err := NetDialer{}.Dial(context.Background(), Endpoint{Host: "no-such-host.invalid", Transport: TransportLDAPS, Timeout: 3 * time.Second}, Auth{Kind: AuthAnonymous}, report)
	if !strings.HasPrefix(code(err), "net.dns.") {
		t.Fatalf("err = %v", err)
	}
	if (*got)[len(*got)-1].Stage != diag.StageDNS {
		t.Fatalf("stages = %+v", *got)
	}

	// 拒绝连接：先占一个端口再关掉。
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	h, p := hostPort(t, addr)
	_, err = NetDialer{}.Dial(context.Background(), Endpoint{Host: "127.0.0.1", Addr: h, Port: p, Transport: TransportLDAP}, Auth{Kind: AuthAnonymous}, nil)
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
		_, err := NetDialer{}.Dial(context.Background(), Endpoint{Host: host, Addr: h, Port: p, Transport: TransportLDAPS, TLS: tlsOpt, Timeout: 2 * time.Second}, Auth{Kind: AuthAnonymous}, report)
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
	_, err := NetDialer{}.Dial(context.Background(), Endpoint{Host: h, Addr: h, Port: p, Transport: TransportLDAPS, TLS: TLSOptions{CAPEM: caPEM}, Timeout: 2 * time.Second}, Auth{Kind: AuthAnonymous}, report)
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
	_, err := NetDialer{}.Dial(context.Background(), Endpoint{Host: "dc.example.test", Addr: h, Port: p, Transport: TransportStartTLS, Timeout: 2 * time.Second},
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
		_, err := NetDialer{}.Dial(ctx, Endpoint{Host: "dc.example.test", Addr: h, Port: p, Transport: TransportLDAPS, TLS: TLSOptions{SkipVerify: true}, Timeout: 30 * time.Second}, Auth{Kind: AuthAnonymous}, nil)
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

type recordingGSS struct {
	opts    [][]int
	negoted bool
	deleted bool
	initErr error
}

func (r *recordingGSS) InitSecContextWithOptions(_ string, _ []byte, o []int) ([]byte, bool, error) {
	r.opts = append(r.opts, append([]int(nil), o...))
	return []byte("tok"), true, r.initErr
}
func (r *recordingGSS) NegotiateSaslAuth(in []byte, _ string) ([]byte, error) {
	r.negoted = true
	return in, nil
}
func (r *recordingGSS) DeleteSecContext() error { r.deleted = true; return nil }

// Windows 要求 AP-REQ 的 mutual-required 位与 GSS 标志一致；两个入口都必须带上它，调用方自带的选项要保留。
// fakeBinder 记录 gssapiBind 交给 go-ldap 的 GSSAPIClient 是什么类型。
type fakeBinder struct {
	got        goldap.GSSAPIClient
	spn, authz string
}

func (f *fakeBinder) GSSAPIBind(c goldap.GSSAPIClient, spn, authz string) error {
	f.got, f.spn, f.authz = c, spn, authz
	return nil
}

// Dial 的 Kerberos 路径经 gssapiBind 绑定：交给 go-ldap 的必须是 mutualGSSClient，而不是裸的 gssapi.Client。
func TestGSSAPIBindUsesMutualWrapper(t *testing.T) {
	fb := &fakeBinder{}
	if err := gssapiBind(fb, nil, "ldap/dc.win.touchad.test"); err != nil {
		t.Fatal(err)
	}
	if _, ok := fb.got.(*mutualGSSClient); !ok {
		t.Fatalf("GSSAPIBind 收到 %T，应为 *mutualGSSClient", fb.got)
	}
	if fb.spn != "ldap/dc.win.touchad.test" || fb.authz != "" {
		t.Errorf("spn/authzid 不对：%q %q", fb.spn, fb.authz)
	}
}

func TestMutualGSSClientForcesMutualRequired(t *testing.T) {
	inner := &recordingGSS{}
	c := newMutualGSSClient(inner)

	if _, _, err := c.InitSecContext("ldap/dc.win.touchad.test", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.InitSecContextWithOptions("ldap/dc.win.touchad.test", nil, []int{99}); err != nil {
		t.Fatal(err)
	}
	if len(inner.opts) != 2 {
		t.Fatalf("应各调用一次内层 InitSecContextWithOptions：%v", inner.opts)
	}
	for i, o := range inner.opts {
		found := false
		for _, v := range o {
			if v == gokrbflags.APOptionMutualRequired {
				found = true
			}
		}
		if !found {
			t.Errorf("第 %d 次调用缺少 APOptionMutualRequired：%v", i, o)
		}
	}
	if got := inner.opts[1]; len(got) != 2 || got[1] != 99 {
		t.Errorf("调用方的选项必须保留：%v", got)
	}
	if _, err := c.NegotiateSaslAuth([]byte("x"), ""); err != nil || !inner.negoted {
		t.Error("NegotiateSaslAuth 应透传")
	}
	if err := c.DeleteSecContext(); err != nil || !inner.deleted {
		t.Error("DeleteSecContext 应透传")
	}
	var _ goldap.GSSAPIClient = c // 编译期保证仍满足 go-ldap 接口
}
