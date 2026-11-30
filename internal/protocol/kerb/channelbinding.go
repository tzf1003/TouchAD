package kerb

import (
	"crypto"
	"crypto/md5" //nolint:gosec // RFC 4121 §4.1.1.2 规定 Bnd 是通道绑定结构的 MD5，不是安全用途之外的选择
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
)

// BndLen 是 GSS-API 认证器校验和里 Bnd 字段的长度（RFC 4121 §4.1.1.2：通道绑定结构的 MD5，16 字节）。
const BndLen = 16

// ErrNoChannelBinding 表示拿不到 tls-server-end-point 通道绑定（服务器叶证书的签名算法没有可用的哈希，例如 Ed25519）。
// 调用方应当作为失败处理，不得悄悄退回成「不带通道绑定」。
var ErrNoChannelBinding = errors.New("cannot derive tls-server-end-point channel binding from the server certificate")

// TLSServerEndPoint 按 RFC 5929 §4.1 计算 tls-server-end-point 通道绑定的应用数据：
// "tls-server-end-point:" + hash(服务器叶证书 DER)。哈希算法取证书签名算法所用的那个，MD5/SHA-1 一律提升为 SHA-256。
func TLSServerEndPoint(cert *x509.Certificate) ([]byte, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return nil, fmt.Errorf("%w: no peer certificate", ErrNoChannelBinding)
	}
	var h crypto.Hash
	switch cert.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256, x509.DSAWithSHA256,
		x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		h = crypto.SHA256
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		h = crypto.SHA384
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		h = crypto.SHA512
	default:
		return nil, fmt.Errorf("%w: signature algorithm %v has no hash", ErrNoChannelBinding, cert.SignatureAlgorithm)
	}
	hasher := h.New()
	hasher.Write(cert.Raw)
	return append([]byte("tls-server-end-point:"), hasher.Sum(nil)...), nil
}

// Bnd 把通道绑定应用数据折成 GSS-API 认证器校验和里的 16 字节 Bnd（RFC 4121 §4.1.1.2）：
// MD5( initiator_addrtype(4,LE) | initiator_addr_len(4,LE) | acceptor_addrtype(4,LE) | acceptor_addr_len(4,LE) | app_data_len(4,LE) | app_data )，
// 其中地址类型与长度对 TLS 通道绑定恒为 0。与 Windows SSPI 的 SEC_CHANNEL_BINDINGS 摘要一致。
func Bnd(appData []byte) [BndLen]byte {
	buf := make([]byte, 20, 20+len(appData))
	binary.LittleEndian.PutUint32(buf[16:], uint32(len(appData)))
	buf = append(buf, appData...)
	return md5.Sum(buf) //nolint:gosec // 见上
}
