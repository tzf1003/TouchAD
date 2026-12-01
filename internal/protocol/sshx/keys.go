package sshx

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/ssh"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/secret"
)

// 私钥信封：凭据库里 ssh_key 类凭据的明文格式（落库前整体经 vault 加密）。
//
//	magic(8) | uvarint(len(pem)) | pem | uvarint(len(passphrase)) | passphrase
//
// 把私钥与口令装进同一个 secret.Bytes，让它们沿凭据库的加密、Resolve 与 Zero 路径走，不额外增加存储列。
var keyEnvelopeMagic = []byte("TADSSHK1")

const maxKeyPEM = 64 << 10

// EncodePrivateKey 校验并打包私钥（PEM/OpenSSH 格式）与可选口令。校验失败返回 *diag.Error，错误信息不含密钥内容。
func EncodePrivateKey(pem, passphrase []byte) (secret.Bytes, error) {
	if len(pem) == 0 || len(pem) > maxKeyPEM {
		return secret.Bytes{}, diag.New(StageAuth, CodeKeyInvalid, "私钥为空或过大", "粘贴 PEM 或 OpenSSH 格式的私钥全文", false, nil)
	}
	buf := make([]byte, 0, len(keyEnvelopeMagic)+len(pem)+len(passphrase)+2*binary.MaxVarintLen64)
	buf = append(buf, keyEnvelopeMagic...)
	buf = binary.AppendUvarint(buf, uint64(len(pem)))
	buf = append(buf, pem...)
	buf = binary.AppendUvarint(buf, uint64(len(passphrase)))
	buf = append(buf, passphrase...)
	packed := secret.New(buf)
	wipe(buf)
	if _, err := signerFrom(packed); err != nil {
		packed.Zero()
		return secret.Bytes{}, err
	}
	return packed, nil
}

// ValidatePrivateKey 检查信封可解析、可得到签名器（口令正确）。
func ValidatePrivateKey(packed secret.Bytes) error {
	_, err := signerFrom(packed)
	return err
}

func decodeEnvelope(packed secret.Bytes) (pem, pass []byte, err error) {
	b := packed.Reveal()
	if !bytes.HasPrefix(b, keyEnvelopeMagic) {
		return nil, nil, errors.New("not an ssh key envelope")
	}
	b = b[len(keyEnvelopeMagic):]
	n, w := binary.Uvarint(b)
	if w <= 0 || n > uint64(len(b)-w) {
		return nil, nil, errors.New("bad envelope")
	}
	pem, b = b[w:w+int(n)], b[w+int(n):]
	n, w = binary.Uvarint(b)
	if w <= 0 || n != uint64(len(b)-w) {
		return nil, nil, errors.New("bad envelope")
	}
	return pem, b[w:], nil
}

func signerFrom(packed secret.Bytes) (ssh.Signer, error) {
	pem, pass, err := decodeEnvelope(packed)
	if err != nil {
		return nil, diag.New(StageAuth, CodeKeyInvalid, "私钥凭据格式损坏", "重新保存这条私钥凭据", false, nil)
	}
	var signer ssh.Signer
	if len(pass) > 0 {
		signer, err = ssh.ParsePrivateKeyWithPassphrase(pem, pass)
	} else {
		signer, err = ssh.ParsePrivateKey(pem)
	}
	if err != nil {
		var missing *ssh.PassphraseMissingError
		switch {
		case errors.As(err, &missing):
			return nil, diag.New(StageAuth, CodeKeyPassphrase, "私钥已加密，需要提供口令", "保存凭据时填写私钥口令", false, nil)
		case len(pass) > 0 && errors.Is(err, x509.IncorrectPasswordError):
			return nil, diag.New(StageAuth, CodeKeyInvalid, "私钥口令不正确", "", false, nil)
		}
		// 不把解析器的原始错误放进消息：它可能带上密钥内容的片段。
		return nil, diag.New(StageAuth, CodeKeyInvalid, "无法解析私钥", "确认是未损坏的 PEM / OpenSSH 私钥（RSA、ECDSA、Ed25519）", false, errKeyParse)
	}
	return signer, nil
}

var errKeyParse = errors.New("private key parse failed")

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// PublicKeyFingerprint 返回私钥对应的公钥指纹，供界面展示「这是哪把钥匙」；不含任何私钥材料。
func PublicKeyFingerprint(packed secret.Bytes) (string, error) {
	s, err := signerFrom(packed)
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(s.PublicKey()), nil
}
