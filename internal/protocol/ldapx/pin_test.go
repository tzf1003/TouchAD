package ldapx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/secret"
)

// pinServer 是只做 TLS 握手的服务器：统计握手之后收到的应用层字节（证明 pin 不符时客户端没有发送任何凭据）。
type pinServer struct {
	addr  string
	spki  string
	bytes atomic.Int64
	certs atomic.Int64
}

func newPinServer(t *testing.T, host string) *pinServer {
	t.Helper()
	cert, _ := selfSignedCert(t, host)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	s := &pinServer{addr: ln.Addr().String(), spki: certpin.Describe(leaf).SPKISHA256}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if c.(*tls.Conn).Handshake() != nil {
					return
				}
				s.certs.Add(1)
				n, _ := io.Copy(io.Discard, c)
				s.bytes.Add(n)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *pinServer) endpoint(t *testing.T, tlsOpt TLSOptions) Endpoint {
	h, p := hostPort(t, s.addr)
	return withAddr(Endpoint{Host: "dc.example.test", Port: p, Transport: TransportLDAPS, TLS: tlsOpt, Timeout: 2 * time.Second}, h)
}

// otherPin 返回与 spki 必然不同、格式相同（64 位小写十六进制）的指纹，只改首位。
// 不能用固定前缀替换（如 "aa"+spki[2:]）：真实指纹恰好以该前缀开头（约 1/256）时，「错误的 pin」就是真 pin，
// 会通过 TLS 阶段并发送 bind；本测试服务器不说 LDAP，客户端只能等满 2s 超时，断言随之失败。
func otherPin(spki string) string {
	if spki[0] == '0' {
		return "1" + spki[1:]
	}
	return "0" + spki[1:]
}

var simpleCred = Auth{Kind: AuthSimple, Username: "u", Password: secret.FromString("hunter2")}

// 命中 pin：即使证书不被任何 CA 信任、主机名也对不上，也通过 TLS 阶段（之后服务器不说 LDAP，落在 rootdse）。
func TestPinMatchPassesWithoutChainOrHostnameCheck(t *testing.T) {
	s := newPinServer(t, "other.example.test")
	obs := &certpin.Observer{}
	_, err := NetDialer{}.Dial(context.Background(), s.endpoint(t, TLSOptions{Pins: []string{s.spki}, Observer: obs}), Auth{Kind: AuthAnonymous}, nil)
	if code(err) != "ldap.rootdse.failed" {
		t.Fatalf("命中 pin 应通过 TLS 阶段: %v", err)
	}
	if p, ok := obs.Peer(); !ok || p.SPKISHA256 != s.spki || obs.Mismatched() {
		t.Fatalf("观察器应记录命中的叶证书: %+v ok=%v", p, ok)
	}
}

// 备用 pin：集合里任何一个命中即可（轮换时先把新公钥作为备用固定）。
func TestPinSpareKeyAccepted(t *testing.T) {
	s := newPinServer(t, "dc.example.test")
	spare := otherPin(s.spki)
	_, err := NetDialer{}.Dial(context.Background(), s.endpoint(t, TLSOptions{Pins: []string{spare, s.spki}}), Auth{Kind: AuthAnonymous}, nil)
	if code(err) != "ldap.rootdse.failed" {
		t.Fatalf("备用 pin 命中应通过: %v", err)
	}
}

// pin 不符：即使开启 SkipVerify、证书链与主机名都没问题，也必须失败；失败后服务器收不到任何应用层字节（凭据）。
func TestPinMismatchRefusesEvenWithSkipVerifyAndSendsNoCredentials(t *testing.T) {
	s := newPinServer(t, "dc.example.test")
	_, caPEM := selfSignedCert(t, "irrelevant")
	for name, opt := range map[string]TLSOptions{
		"仅 pin":                 {},
		"pin + SkipVerify":      {SkipVerify: true},
		"pin + 其他 CA":           {CAPEM: caPEM},
		"pin + SkipVerify + CA": {SkipVerify: true, CAPEM: caPEM},
	} {
		t.Run(name, func(t *testing.T) {
			obs := &certpin.Observer{}
			opt.Pins, opt.Observer = []string{otherPin(s.spki)}, obs
			report, got := collect()
			_, err := NetDialer{}.Dial(context.Background(), s.endpoint(t, opt), simpleCred, report)
			if code(err) != CodePinMismatch {
				t.Fatalf("err = %v", err)
			}
			if !obs.Mismatched() {
				t.Fatal("观察器应记录 pin 不符")
			}
			if p, _ := obs.Peer(); p.SPKISHA256 != s.spki {
				t.Fatalf("应记录对端实际公钥指纹: %+v", p)
			}
			// 阶段列表：最后一个是 tls 失败，没有 bind 阶段的任何记录。
			for _, st := range *got {
				if st.Stage == "bind" || st.Stage == "rootdse" {
					t.Fatalf("pin 不符后不应进入 %s 阶段: %+v", st.Stage, *got)
				}
			}
			de, _ := err.(interface{ ErrorHint() string })
			if de == nil {
				t.Fatal("应是带提示的诊断错误")
			}
			for _, bad := range []string{"跳过", "关闭证书校验", "skip"} {
				if strings.Contains(de.ErrorHint(), bad) {
					t.Fatalf("pin 不符的提示不得建议跳过校验: %s", de.ErrorHint())
				}
			}
		})
	}
	time.Sleep(100 * time.Millisecond)
	if s.bytes.Load() != 0 {
		t.Fatalf("pin 不符时服务器不应收到任何应用层字节，收到 %d", s.bytes.Load())
	}
}

// 没有 pin 时行为不变：SkipVerify 仍然可以放行（回归）。
func TestNoPinKeepsExistingVerification(t *testing.T) {
	s := newPinServer(t, "dc.example.test")
	_, err := NetDialer{}.Dial(context.Background(), s.endpoint(t, TLSOptions{}), Auth{Kind: AuthAnonymous}, nil)
	if code(err) != "ldap.tls.unknown_authority" {
		t.Fatalf("无 pin 且未信任：应是 unknown_authority，得到 %v", err)
	}
	_, err = NetDialer{}.Dial(context.Background(), s.endpoint(t, TLSOptions{SkipVerify: true}), Auth{Kind: AuthAnonymous}, nil)
	if code(err) != "ldap.rootdse.failed" {
		t.Fatalf("SkipVerify 应放行: %v", err)
	}
}

func TestFetchCertReturnsLeafWithoutSendingAnything(t *testing.T) {
	s := newPinServer(t, "dc.example.test")
	info, err := NetDialer{}.FetchCert(context.Background(), s.endpoint(t, TLSOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	if info.SPKISHA256 != s.spki || len(info.CertSHA256) != 64 || len(info.CertSHA1) != 40 || info.Subject == "" {
		t.Fatalf("info = %+v", info)
	}
	time.Sleep(100 * time.Millisecond)
	if s.bytes.Load() != 0 {
		t.Fatalf("取证书不应发送应用层数据，服务器收到 %d 字节", s.bytes.Load())
	}
	// 明文没有证书可固定。
	_, err = NetDialer{}.FetchCert(context.Background(), Endpoint{Host: "x", Transport: TransportLDAP})
	if code(err) != "ldap.tls.pin_needs_tls" {
		t.Fatalf("明文应拒绝: %v", err)
	}
}

// 同一对密钥重新签发的证书（序列号/有效期不同）：SPKI 不变，pin 仍然命中。
func TestSameKeyReissueStillMatches(t *testing.T) {
	cert1, _ := selfSignedCert(t, "dc.example.test")
	leaf1, _ := x509.ParseCertificate(cert1.Certificate[0])
	i1 := certpin.Describe(leaf1)
	// 用同一私钥重签（手工构造）。
	cert2 := reissue(t, cert1)
	leaf2, _ := x509.ParseCertificate(cert2.Certificate[0])
	i2 := certpin.Describe(leaf2)
	if i1.SPKISHA256 != i2.SPKISHA256 || i1.CertSHA256 == i2.CertSHA256 {
		t.Fatalf("同钥换发：SPKI 应相同、整证书指纹应不同: %+v %+v", i1, i2)
	}
	if !certpin.Match([]string{i1.SPKISHA256}, i2.SPKISHA256) {
		t.Fatal("pin 应命中")
	}
}

// TestOtherPinAlwaysDiffers：otherPin 对任何首位都必须给出不同的指纹；旧的固定前缀替换在前缀恰好相同时会与真实指纹碰撞。
func TestOtherPinAlwaysDiffers(t *testing.T) {
	for _, c := range "0123456789abcdef" {
		spki := string(c) + strings.Repeat("5", 63)
		if got := otherPin(spki); got == spki || len(got) != len(spki) {
			t.Fatalf("otherPin(%s) = %s", spki, got)
		}
	}
}

var _ net.Conn = (*tls.Conn)(nil)
