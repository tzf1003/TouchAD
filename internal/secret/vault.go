package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"sync"
)

// MasterKeySize 是主密钥长度（AES-256）。
const MasterKeySize = 32

// 错误。
var (
	// ErrKeyUnavailable 表示钥匙串不可用或用户拒绝授权：此时拒绝保存凭据，不回退明文或硬编码密钥。
	ErrKeyUnavailable = errors.New("secret: 系统钥匙串不可用，无法加解密凭据")
	// ErrKeyNotFound 是 KeyStore 中尚无主密钥（首次使用）。
	ErrKeyNotFound = errors.New("secret: 主密钥不存在")
	// ErrDecrypt 表示解密失败：密文被篡改、aad 不匹配（被挪用到其他记录）或密钥不对。不泄露具体原因。
	ErrDecrypt = errors.New("secret: 解密失败（数据被改动或密钥不匹配）")
)

// KeyStore 保存主密钥（实现：系统钥匙串；测试用内存实现仅放在 _test.go）。
// 实现必须在钥匙串不可用时返回包装了 ErrKeyUnavailable 的错误，在无记录时返回 ErrKeyNotFound。
type KeyStore interface {
	// Get 读取指定版本的主密钥。
	Get(version int) ([]byte, error)
	// Put 保存指定版本的主密钥。
	Put(version int, key []byte) error
}

// CurrentKeyVersion 是当前写入使用的主密钥版本；轮换（#41）时递增。
const CurrentKeyVersion = 1

// Sealed 是信封加密的产物，对应 credentials 表的 ciphertext/nonce/key_version。
type Sealed struct {
	Ciphertext []byte
	Nonce      []byte
	KeyVersion int
}

// Vault 用 KeyStore 里的主密钥对凭据做 AES-256-GCM 加解密。
type Vault struct {
	ks KeyStore
	// mu 把「读取 → 不存在 → 生成 → 保存」串行化：否则首次并发 Seal 会各写一把主密钥，
	// 先加密的凭据随后再也解不开。
	mu sync.Mutex
}

// NewVault 构造 Vault。
func NewVault(ks KeyStore) *Vault { return &Vault{ks: ks} }

// aad 绑定 credential_id 与 key_version，防止密文被挪用到其他记录或其他密钥版本。
func aad(credentialID string, keyVersion int) []byte {
	b := make([]byte, 0, len(credentialID)+8)
	b = append(b, credentialID...)
	b = binary.BigEndian.AppendUint32(b, uint32(keyVersion))
	return b
}

// masterKey 取得主密钥；create=true 且尚无主密钥时生成并保存。
func (v *Vault) masterKey(version int, create bool) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	k, err := v.ks.Get(version)
	if err == nil {
		if len(k) != MasterKeySize {
			return nil, fmt.Errorf("secret: 主密钥长度异常（%d 字节）", len(k))
		}
		return k, nil
	}
	if !errors.Is(err, ErrKeyNotFound) || !create {
		return nil, err
	}
	k = make([]byte, MasterKeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, fmt.Errorf("secret: 生成主密钥: %w", err)
	}
	if err := v.ks.Put(version, k); err != nil {
		return nil, err
	}
	zero(k)
	// 以钥匙串里实际存的那把为准：多个进程同时首次启动时，后写入者覆盖先写入者，
	// 读回才能与之后所有读取者一致。
	k, err = v.ks.Get(version)
	if err != nil {
		return nil, err
	}
	if len(k) != MasterKeySize {
		return nil, fmt.Errorf("secret: 主密钥长度异常（%d 字节）", len(k))
	}
	return k, nil
}

// Available 探测钥匙串是否可用（读取一次，不创建）；用于在保存凭据前给出明确提示。
func (v *Vault) Available() error {
	_, err := v.ks.Get(CurrentKeyVersion)
	if err == nil || errors.Is(err, ErrKeyNotFound) {
		return nil
	}
	return err
}

// Seal 加密明文。首次使用时生成并保存主密钥；钥匙串不可用时返回 ErrKeyUnavailable，绝不回退。
func (v *Vault) Seal(credentialID string, plaintext Bytes) (Sealed, error) {
	key, err := v.masterKey(CurrentKeyVersion, true)
	if err != nil {
		return Sealed{}, err
	}
	defer zero(key)
	gcm, err := newGCM(key)
	if err != nil {
		return Sealed{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Sealed{}, fmt.Errorf("secret: 生成 nonce: %w", err)
	}
	ct := gcm.Seal(nil, nonce, plaintext.Reveal(), aad(credentialID, CurrentKeyVersion))
	return Sealed{Ciphertext: ct, Nonce: nonce, KeyVersion: CurrentKeyVersion}, nil
}

// Open 解密；调用方用完明文后必须 Zero()。
func (v *Vault) Open(credentialID string, s Sealed) (Bytes, error) {
	key, err := v.masterKey(s.KeyVersion, false)
	if err != nil {
		if errors.Is(err, ErrKeyNotFound) {
			return Bytes{}, fmt.Errorf("%w: 主密钥版本 %s 不存在", ErrDecrypt, strconv.Itoa(s.KeyVersion))
		}
		return Bytes{}, err
	}
	defer zero(key)
	gcm, err := newGCM(key)
	if err != nil {
		return Bytes{}, err
	}
	if len(s.Nonce) != gcm.NonceSize() {
		return Bytes{}, ErrDecrypt
	}
	pt, err := gcm.Open(nil, s.Nonce, s.Ciphertext, aad(credentialID, s.KeyVersion))
	if err != nil {
		return Bytes{}, ErrDecrypt
	}
	b := Bytes{b: pt}
	return b, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
