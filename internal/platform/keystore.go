package platform

import (
	"errors"
	"fmt"

	"github.com/egoist/mygo"
	"github.com/tzf1003/touchad/internal/secret"
)

// KeyStore 用系统钥匙串（macOS Keychain / Windows Credential Manager，经 mygo.Secrets）保存主密钥。
// 钥匙串里只存 32 字节主密钥，远小于单条 2560 字节的上限；服务名为应用 identifier，
// 开发版（identifier 带 .dev）与正式版自然隔离。
//
// 只能在 App.WhenReady 之后调用（访问钥匙串是有副作用的）。
type KeyStore struct{}

var _ secret.KeyStore = KeyStore{}

func keyName(version int) string { return fmt.Sprintf("master-key-v%d", version) }

// Get 读取主密钥。
func (KeyStore) Get(version int) ([]byte, error) {
	v, err := mygo.Secrets.Get(keyName(version))
	switch {
	case err == nil:
		return v, nil
	case errors.Is(err, mygo.ErrSecretNotFound):
		return nil, secret.ErrKeyNotFound
	default:
		// errors.ErrUnsupported（无可用钥匙串）、用户拒绝授权、钥匙串锁定等一律视为不可用。
		return nil, fmt.Errorf("%w: %v", secret.ErrKeyUnavailable, err)
	}
}

// Put 保存主密钥。
func (KeyStore) Put(version int, key []byte) error {
	if err := mygo.Secrets.Set(keyName(version), key); err != nil {
		return fmt.Errorf("%w: %v", secret.ErrKeyUnavailable, err)
	}
	return nil
}
