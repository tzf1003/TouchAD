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
	"time"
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

// slowKeyStore 让 Get/Put 之间留出窗口，复现「首次并发 Seal 各写一把主密钥」。
type slowKeyStore struct{ *memKeyStore }

func (s slowKeyStore) Get(v int) ([]byte, error) {
	k, err := s.memKeyStore.Get(v)
	time.Sleep(5 * time.Millisecond)
	return k, err
}

func (s slowKeyStore) Put(v int, k []byte) error {
	time.Sleep(5 * time.Millisecond)
	return s.memKeyStore.Put(v, k)
}

// 同一 Vault 上首次并发 Seal：必须只生成一把主密钥，所有密文都能解开。
func TestConcurrentFirstSeal(t *testing.T) {
	v := NewVault(slowKeyStore{newMem()})
	const n = 16
	sealed := make([]Sealed, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := v.Seal(fmt.Sprintf("c%d", i), FromString(fmt.Sprintf("pw-%d", i)))
			if err != nil {
				t.Errorf("seal %d: %v", i, err)
				return
			}
			sealed[i] = s
		}()
	}
	wg.Wait()
	for i := range n {
		pt, err := v.Open(fmt.Sprintf("c%d", i), sealed[i])
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		if got := string(pt.Reveal()); got != fmt.Sprintf("pw-%d", i) {
			t.Fatalf("open %d = %q", i, got)
		}
		pt.Zero()
	}
}

// 两个 Vault 共用一个钥匙串（模拟多个进程同时首次启动）：Put 后读回，所有人最终用同一把密钥。
func TestFirstSealTwoVaultsShareKey(t *testing.T) {
	ks := slowKeyStore{newMem()}
	a, b := NewVault(ks), NewVault(ks)
	var sa, sb Sealed
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); sa, _ = a.Seal("ca", FromString("pa")) }()
	go func() { defer wg.Done(); sb, _ = b.Seal("cb", FromString("pb")) }()
	wg.Wait()
	// 读回以钥匙串里最终保存的那把为准：至少最后写入者的密文可解；且之后再 Seal 的都可解。
	final := NewVault(ks)
	s3, err := final.Seal("cc", FromString("pc"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := final.Open("cc", s3); err != nil {
		t.Fatalf("后续密文无法解开: %v", err)
	}
	okA := func() bool { _, err := final.Open("ca", sa); return err == nil }()
	okB := func() bool { _, err := final.Open("cb", sb); return err == nil }()
	if !okA && !okB {
		t.Fatal("两个并发首次 Seal 的密文都无法解开")
	}
}
