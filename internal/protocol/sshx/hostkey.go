package sshx

import (
	"context"
	"errors"
	"fmt"
	"net"

	"golang.org/x/crypto/ssh"
)

// HostKey 是服务器出示的主机公钥。Fingerprint 是 OpenSSH 同款的 "SHA256:<base64 无填充>"。
type HostKey struct {
	Host        string
	Port        int
	Type        string // 如 ssh-ed25519
	Fingerprint string
	Blob        []byte // 线格式公钥（ssh.PublicKey.Marshal）
	Key         ssh.PublicKey
}

// HostKeyVerifier 在认证之前校验主机密钥：返回 nil 表示接受，返回错误则中止握手，此时不会发送任何凭据。
// 实现应返回 *diag.Error（ErrHostKeyChanged / ErrHostKeyRejected）。
type HostKeyVerifier func(ctx context.Context, hk HostKey) error

// Fingerprint 返回与 OpenSSH 一致的 SHA256 指纹。
func Fingerprint(k ssh.PublicKey) string { return ssh.FingerprintSHA256(k) }

// ParseHostKey 由线格式公钥还原 ssh.PublicKey，并计算指纹。
func ParseHostKey(blob []byte) (ssh.PublicKey, error) { return ssh.ParsePublicKey(blob) }

// AlgorithmsFor 返回协商某类型主机密钥时应允许的算法：已固定了某把密钥后只接受同类型，
// 避免服务器同时有多把主机密钥时因协商出另一类型而被误判为「已变更」。
func AlgorithmsFor(keyType string) []string {
	switch keyType {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	case "":
		return nil
	}
	return []string{keyType}
}

// defaultHostKeyAlgorithms 是尚无固定密钥时的协商顺序（与 OpenSSH 的偏好一致：ed25519 优先，不用 SHA-1 的 ssh-rsa）。
// 服务器同时有多把主机密钥时，首次连接固定的类型因此可预期；之后改用 AlgorithmsFor 锁定已固定的类型。
var defaultHostKeyAlgorithms = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
	// 主机证书不支持，但仍放在末尾协商：对端只有证书密钥时能走到校验回调，给出「不支持主机证书」而不是笼统的握手失败。
	ssh.CertAlgoED25519v01, ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01, ssh.CertAlgoECDSA521v01,
	ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01,
}

func (e Endpoint) hostKeyAlgorithms() []string {
	if len(e.HostKeyAlgorithms) > 0 {
		return e.HostKeyAlgorithms
	}
	return defaultHostKeyAlgorithms
}

var errAbortAfterHostKey = errors.New("sshx: 已取得主机密钥，中止握手")

func supportedHostKey(k ssh.PublicKey) bool {
	if _, ok := k.(*ssh.Certificate); ok {
		return false
	}
	return true
}

func hostKeyOf(ep Endpoint, k ssh.PublicKey) HostKey {
	return HostKey{Host: ep.Host, Port: ep.port(), Type: k.Type(), Fingerprint: Fingerprint(k), Blob: k.Marshal(), Key: k}
}

// FetchHostKey 只做 TCP 连接与密钥交换以取得服务器的主机密钥，在认证之前中止，不发送任何凭据。
// 用于「显式替换已固定主机密钥」时由 Go 侧取得指纹（指纹不取自页面）。
func FetchHostKey(ctx context.Context, ep Endpoint) (HostKey, error) {
	var got HostKey
	cfg := &ssh.ClientConfig{
		User: "touchad-probe",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = hostKeyOf(ep, key)
			return errAbortAfterHostKey
		},
		HostKeyAlgorithms: ep.hostKeyAlgorithms(),
		ClientVersion:     clientVersion,
		Timeout:           ep.timeout(),
	}
	client, err := dialSSH(ctx, ep, cfg, nil)
	if client != nil {
		_ = client.Close()
	}
	if got.Key != nil {
		if !supportedHostKey(got.Key) {
			return HostKey{}, errHostKeyUnsupported(got.Type)
		}
		return got, nil
	}
	if err == nil {
		return HostKey{}, errHandshake(fmt.Errorf("未取得主机密钥"))
	}
	return HostKey{}, err
}
