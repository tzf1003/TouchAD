package secret

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

// memKeyStore 仅用于测试。
type memKeyStore struct {
	mu   sync.Mutex
	keys map[int][]byte
	err  error // 非 nil 时模拟钥匙串不可用
}

func newMem() *memKeyStore { return &memKeyStore{keys: map[int][]byte{}} }

func (m *memKeyStore) Get(v int) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	k, ok := m.keys[v]
	if !ok {
		return nil, ErrKeyNotFound
	}
	return append([]byte(nil), k...), nil
}
func (m *memKeyStore) Put(v int, k []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.keys[v] = append([]byte(nil), k...)
	return nil
}

func TestBytesNeverLeaks(t *testing.T) {
	s := FromString("hunter2-super-secret")
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("x", "pw", s, slog.Any("pw2", s))
	j, _ := json.Marshal(map[string]any{"pw": s, "list": []Bytes{s}})
	outs := []string{
		s.String(), fmt.Sprint(s), fmt.Sprintf("%v %+v %#v %s %q %x", s, s, s, s, s, s),
		string(j), buf.String(),
	}
	for _, o := range outs {
		if strings.Contains(o, "hunter2") {
			t.Fatalf("泄露了明文: %q", o)
		}
		if !strings.Contains(o, "***") {
			t.Fatalf("应输出占位符: %q", o)
		}
	}
	if string(s.Reveal()) != "hunter2-super-secret" {
		t.Fatal("Reveal 应返回明文")
	}
}

func TestBytesZero(t *testing.T) {
	s := New([]byte("abc"))
	raw := s.Reveal()
	s.Zero()
	if !bytes.Equal(raw, []byte{0, 0, 0}) || s.Len() != 0 {
		t.Fatalf("Zero 未清零: %v", raw)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	v := NewVault(newMem())
	pt := FromString("P@ssw0rd!")
	sealed, err := v.Seal("cred-1", pt)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed.Ciphertext, []byte("P@ssw0rd!")) {
		t.Fatal("密文里不应含明文")
	}
	if len(sealed.Nonce) != 12 || sealed.KeyVersion != CurrentKeyVersion {
		t.Fatalf("nonce/version 不对: %+v", sealed)
	}
	got, err := v.Open("cred-1", sealed)
	if err != nil || string(got.Reveal()) != "P@ssw0rd!" {
		t.Fatalf("往返失败: %v", err)
	}
	// 同一明文两次加密 nonce 与密文都不同。
	s2, _ := v.Seal("cred-1", pt)
	if bytes.Equal(s2.Nonce, sealed.Nonce) || bytes.Equal(s2.Ciphertext, sealed.Ciphertext) {
		t.Fatal("nonce 必须随机")
	}
}

func TestTamperAndWrongAADFail(t *testing.T) {
	v := NewVault(newMem())
	sealed, _ := v.Seal("cred-1", FromString("secret"))

	tampered := sealed
	tampered.Ciphertext = append([]byte(nil), sealed.Ciphertext...)
	tampered.Ciphertext[0] ^= 1
	if _, err := v.Open("cred-1", tampered); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("篡改密文必须失败: %v", err)
	}
	badNonce := sealed
	badNonce.Nonce = append([]byte(nil), sealed.Nonce...)
	badNonce.Nonce[0] ^= 1
	if _, err := v.Open("cred-1", badNonce); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("改 nonce 必须失败: %v", err)
	}
	if _, err := v.Open("cred-2", sealed); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("aad（credential_id）不匹配必须失败: %v", err)
	}
	if _, err := v.Open("cred-1", Sealed{Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, KeyVersion: 2}); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("key_version 不匹配必须失败: %v", err)
	}
	if _, err := v.Open("cred-1", Sealed{Ciphertext: sealed.Ciphertext, Nonce: []byte{1}, KeyVersion: 1}); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("nonce 长度错误必须失败: %v", err)
	}
	// 另一把主密钥解不开。
	other := NewVault(newMem())
	if _, err := other.Open("cred-1", sealed); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("不同主密钥必须失败: %v", err)
	}
}

func TestKeyStoreUnavailableRefuses(t *testing.T) {
	m := newMem()
	m.err = fmt.Errorf("%w: 用户拒绝授权", ErrKeyUnavailable)
	v := NewVault(m)
	if err := v.Available(); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("Available 应报告不可用: %v", err)
	}
	if _, err := v.Seal("c", FromString("x")); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("钥匙串不可用时必须拒绝加密（不回退）: %v", err)
	}
	if len(m.keys) != 0 {
		t.Fatal("不应在不可用时写入任何密钥")
	}
	if _, err := v.Open("c", Sealed{Ciphertext: []byte{1}, Nonce: make([]byte, 12), KeyVersion: 1}); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("钥匙串不可用时解密应报不可用而不是解密失败: %v", err)
	}
}

func TestMasterKeyCreatedOnce(t *testing.T) {
	m := newMem()
	v := NewVault(m)
	if err := v.Available(); err != nil {
		t.Fatalf("尚无主密钥不算不可用: %v", err)
	}
	if len(m.keys) != 0 {
		t.Fatal("Available 不应创建主密钥")
	}
	_, _ = v.Seal("a", FromString("1"))
	k1 := m.keys[CurrentKeyVersion]
	_, _ = v.Seal("b", FromString("2"))
	if !bytes.Equal(k1, m.keys[CurrentKeyVersion]) || len(k1) != MasterKeySize {
		t.Fatal("主密钥应只生成一次且为 32 字节")
	}
}
