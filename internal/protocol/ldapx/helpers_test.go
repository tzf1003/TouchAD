package ldapx

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// countingProxy 是测试里的 TCP 转发：解析客户端→服务器方向的 LDAPMessage，统计 BindRequest（应用类标签 0）、
// ExtendedRequest（标签 23，StartTLS）等；用来证明「客户端自己就没发出绑定」，而不是靠服务器日志推断。
// 只在 _test.go 里使用。StartTLS 升级后流量是密文，不再解析（与真实抓包一致）。
type countingProxy struct {
	ln       net.Listener
	target   string
	conns    atomic.Int64
	binds    atomic.Int64
	exts     atomic.Int64
	mu       sync.Mutex
	rawBytes int
}

func newCountingProxy(t *testing.T, target string) *countingProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &countingProxy{ln: ln, target: target}
	go p.serve()
	t.Cleanup(func() { ln.Close() })
	return p
}

func (p *countingProxy) Addr() string { return p.ln.Addr().String() }

func (p *countingProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.conns.Add(1)
		go p.handle(c)
	}
}

func (p *countingProxy) handle(c net.Conn) {
	defer c.Close()
	up, err := net.DialTimeout("tcp", p.target, 5*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	go io.Copy(c, up)
	br := bufio.NewReader(c)
	for {
		var buf bytes.Buffer
		pkt, err := ber.ReadPacket(io.TeeReader(br, &buf))
		if err != nil {
			// 无法解析（例如 TLS 升级后的密文）：原样转发剩余数据。
			io.Copy(up, io.MultiReader(&buf, br))
			return
		}
		if len(pkt.Children) >= 2 {
			switch pkt.Children[1].Tag {
			case 0:
				p.binds.Add(1)
			case 23:
				p.exts.Add(1)
			}
		}
		p.mu.Lock()
		p.rawBytes += buf.Len()
		p.mu.Unlock()
		if _, err := up.Write(buf.Bytes()); err != nil {
			return
		}
		if len(pkt.Children) >= 2 && pkt.Children[1].Tag == 23 {
			io.Copy(up, br) // StartTLS 之后是密文
			return
		}
	}
}

// selfSignedCert 生成一张给 host 的自签名证书，返回 tls.Certificate 与 PEM。
func selfSignedCert(t *testing.T, host string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true, DNSNames: []string{host},
	}
	if ip := net.ParseIP(host); ip != nil { // Host 为 IP 时证书用 IP SAN
		tpl.DNSNames, tpl.IPAddresses = nil, []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pemBytes)
}

// connRecorder 是一个只记录「有多少连接、收到多少字节」的 TCP 监听器。
type connRecorder struct {
	ln    net.Listener
	conns atomic.Int64
	bytes atomic.Int64
}

func newRecorder(t *testing.T, handle func(net.Conn)) *connRecorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &connRecorder{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.conns.Add(1)
			go func() {
				defer c.Close()
				if handle != nil {
					handle(&countConn{Conn: c, n: &r.bytes})
					return
				}
				io.Copy(io.Discard, &countConn{Conn: c, n: &r.bytes})
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return r
}

func (r *connRecorder) Addr() string { return r.ln.Addr().String() }

type countConn struct {
	net.Conn
	n *atomic.Int64
}

func (c *countConn) Read(p []byte) (int, error) {
	k, err := c.Conn.Read(p)
	c.n.Add(int64(k))
	return k, err
}

func newLDAPErrForTest(code uint16, text string) error { return goldap.NewError(code, errString(text)) }

// reissue 用同一对密钥重新签发一张证书（序列号不同、有效期更长），模拟「同钥续期」。
func reissue(t *testing.T, old tls.Certificate) tls.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(old.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	tpl := *leaf
	tpl.SerialNumber = big.NewInt(2)
	tpl.NotAfter = leaf.NotAfter.Add(24 * time.Hour)
	tpl.Raw, tpl.RawTBSCertificate, tpl.RawSubjectPublicKeyInfo, tpl.Signature = nil, nil, nil, nil
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, leaf.PublicKey, old.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: old.PrivateKey}
}
