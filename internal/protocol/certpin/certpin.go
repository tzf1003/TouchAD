// Package certpin 实现服务器证书公钥固定（SPKI SHA-256，ARCHITECTURE.md §6.1）：
// 与具体协议无关，ldapx 与（将来的）winrm 共用同一份校验。
//
// 为什么固定公钥（SPKI）而不是整张证书：证书到期换发时只要沿用同一对密钥，pin 仍然有效，
// 不需要操作员每次轮换都重新固定；换了密钥才视为「身份变化」，需要人工核对后替换。
package certpin

import (
	"crypto/sha1" //nolint:gosec // SHA-1 仅用于展示（Windows 证书管理器里的「指纹」是 SHA-1），不参与任何校验
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// MaxPinsPerHost 是每台服务器最多同时固定的公钥数：当前一个 + 备用（轮换）一个。
const MaxPinsPerHost = 2

// Info 描述服务器出示的叶证书。指纹均为小写十六进制，不含分隔符。
type Info struct {
	SPKISHA256 string    `json:"spkiSha256"`
	CertSHA256 string    `json:"certSha256"`
	CertSHA1   string    `json:"certSha1"` // 仅展示：与 Windows 证书管理器、certutil 的默认「指纹」对照
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	NotBefore  time.Time `json:"notBefore"`
	NotAfter   time.Time `json:"notAfter"`
}

// Describe 计算叶证书的指纹与基本信息。
func Describe(c *x509.Certificate) Info {
	spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	cert := sha256.Sum256(c.Raw)
	c1 := sha1.Sum(c.Raw) //nolint:gosec // 仅展示
	return Info{
		SPKISHA256: hex.EncodeToString(spki[:]),
		CertSHA256: hex.EncodeToString(cert[:]),
		CertSHA1:   hex.EncodeToString(c1[:]),
		Subject:    c.Subject.String(),
		Issuer:     c.Issuer.String(),
		NotBefore:  c.NotBefore.UTC(),
		NotAfter:   c.NotAfter.UTC(),
	}
}

// NormalizeFingerprint 把用户可能输入的指纹形式（大小写、冒号/空格分隔）规整为小写 64 位十六进制。
func NormalizeFingerprint(s string) (string, bool) {
	r := strings.NewReplacer(":", "", " ", "", "-", "")
	s = strings.ToLower(r.Replace(strings.TrimSpace(s)))
	if len(s) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", false
	}
	return s, true
}

// FormatFingerprint 把十六进制指纹格式化为大写、冒号分隔（便于与 certutil / 证书管理器的显示逐字节对照）。
func FormatFingerprint(h string) string {
	h = strings.ToUpper(h)
	var b strings.Builder
	for i := 0; i+1 < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// Match 报告 spki 是否等于 pins 中的任何一个（常量时间比较）。
func Match(pins []string, spki string) bool {
	ok := 0
	for _, p := range pins {
		if len(p) == len(spki) {
			ok |= subtle.ConstantTimeCompare([]byte(p), []byte(spki))
		}
	}
	return ok == 1
}

// MismatchError 表示服务器出示的公钥不在 pin 集合里。握手因此被中止，后续不得发送任何凭据。
type MismatchError struct {
	Host string
	Peer Info
	Pins []string
}

func (e *MismatchError) Error() string {
	return fmt.Sprintf("certpin: 服务器 %s 出示的证书公钥指纹 %s 不在固定集合内", e.Host, e.Peer.SPKISHA256)
}

// ErrNoPeerCertificate 表示握手没有拿到服务器证书。
var ErrNoPeerCertificate = errors.New("certpin: 服务器没有出示证书")

// Observer 记录最近一次握手里服务器出示的叶证书，供调用方在握手失败（含 StartTLS 把错误字符串化）
// 之后取回证书信息与是否命中 pin。并发安全。
type Observer struct {
	mu       sync.Mutex
	peer     *Info
	mismatch bool
}

// Peer 返回最近观察到的叶证书；ok=false 表示尚未完成到取证书那一步。
func (o *Observer) Peer() (info Info, ok bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.peer == nil {
		return Info{}, false
	}
	return *o.peer, true
}

// Mismatched 报告是否发生过 pin 不符。
func (o *Observer) Mismatched() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.mismatch
}

func (o *Observer) set(i Info, mismatch bool) {
	o.mu.Lock()
	o.peer, o.mismatch = &i, mismatch
	o.mu.Unlock()
}

// Apply 把 pin 校验装到 cfg 上，并返回观察器（obs 可为 nil，由本函数新建）。
//
// pins 非空时（固定模式）：证书是否可信**只**取决于叶证书的 SPKI SHA-256 是否命中 pin——
// 不再检查证书链、主机名、有效期（身份由公钥保证），也不受 InsecureSkipVerify 影响；
// 不符即中止握手并返回 *MismatchError，绝不回退到 CA 链或跳过校验。
//
// pins 为空时：不改动 cfg 的校验行为，只在校验通过（或被显式跳过）后记录叶证书，供展示。
func Apply(cfg *tls.Config, host string, pins []string, obs *Observer) *Observer {
	if obs == nil {
		obs = &Observer{}
	}
	obs.mu.Lock()
	obs.peer, obs.mismatch = nil, false
	obs.mu.Unlock()
	if len(pins) == 0 {
		prev := cfg.VerifyConnection
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if prev != nil {
				if err := prev(cs); err != nil {
					return err
				}
			}
			if len(cs.PeerCertificates) > 0 {
				obs.set(Describe(cs.PeerCertificates[0]), false)
			}
			return nil
		}
		return obs
	}
	pinned := append([]string(nil), pins...)
	// 固定模式下由我们自己判定：关闭标准库的链校验，所有放行都必须经过下面的 SPKI 比较。
	cfg.InsecureSkipVerify = true //nolint:gosec // 由 VerifyConnection 做公钥固定校验，见上
	cfg.VerifyPeerCertificate = nil
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return ErrNoPeerCertificate
		}
		info := Describe(cs.PeerCertificates[0])
		if !Match(pinned, info.SPKISHA256) {
			obs.set(info, true)
			return &MismatchError{Host: host, Peer: info, Pins: pinned}
		}
		obs.set(info, false)
		return nil
	}
	return obs
}

// Expiry 把证书的有效期换算成提示级别。
type Expiry int

// 到期状态。
const (
	ExpiryOK Expiry = iota
	ExpirySoon
	ExpiryExpired
)

// ExpirySoonWindow 是「即将到期」的提前量。
const ExpirySoonWindow = 30 * 24 * time.Hour

// ExpiryOf 判断证书相对 now 的状态。
func ExpiryOf(notAfter, now time.Time) Expiry {
	switch {
	case !now.Before(notAfter):
		return ExpiryExpired
	case notAfter.Sub(now) < ExpirySoonWindow:
		return ExpirySoon
	}
	return ExpiryOK
}
