// Package credential 管理加密保存的凭据。明文只存在于调用栈上，落库的只有 AES-256-GCM 密文。
package credential

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/sshx"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// Kind 是凭据类型。keytab 等随 Kerberos 后续需求扩展。
const (
	KindPassword = "password"
	// KindSSHKey 是 SSH 私钥（Phase 3，#28）。创建时 Secret 填私钥全文（PEM / OpenSSH 格式）、Passphrase 填可选口令；
	// 落库前由 sshx 打包成「私钥+口令」信封再整体加密，Resolve 返回的就是这个信封（交给 sshx 用）。
	KindSSHKey = "ssh_key"
)

// Info 是凭据的可展示信息：不含任何密文或明文。
type Info struct {
	ID        string
	Name      string
	Kind      string
	Username  string
	Realm     string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// CreateInput 创建凭据。
type CreateInput struct {
	Name     string
	Kind     string // 空取 password
	Username string
	Realm    string
	Secret   secret.Bytes
	// Passphrase 仅 ssh_key 使用：私钥口令（私钥未加密时为空）。
	Passphrase secret.Bytes
}

// UpdateInput 更新凭据：nil 字段不变；Secret 非 nil 时轮换口令。
type UpdateInput struct {
	Name     *string
	Username *string
	Realm    *string
	Secret   *secret.Bytes
	// Passphrase 仅对 ssh_key 生效，随 Secret 一起轮换。
	Passphrase *secret.Bytes
}

// Resolved 是供协议层使用的解密结果。调用方用完必须 Secret.Zero()。
type Resolved struct {
	Info   Info
	Secret secret.Bytes
}

// Service 是凭据服务。
type Service struct {
	st    store.Store
	guard *access.Guard
	vault *secret.Vault
}

// New 构造。
func New(st store.Store, guard *access.Guard, vault *secret.Vault) *Service {
	return &Service{st: st, guard: guard, vault: vault}
}

func toInfo(c store.Credential) Info {
	return Info{ID: c.ID, Name: c.Name, Kind: c.Kind, Username: c.Username, Realm: c.Realm, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt}
}

func validate(name, username string) error {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return errs.New(errs.CodeInvalidArgument, "凭据名称不能为空且不超过 100 个字符")
	}
	if strings.TrimSpace(username) == "" {
		return errs.New(errs.CodeInvalidArgument, "用户名不能为空")
	}
	return nil
}

func (s *Service) keystoreErr(err error) error {
	if errors.Is(err, secret.ErrKeyUnavailable) {
		return errs.Wrap(errs.CodeKeystoreUnavailable, "系统钥匙串不可用，无法安全保存凭据", err).
			WithHint("请检查系统钥匙串是否解锁、是否授予了访问权限；不会回退为明文保存")
	}
	return err
}

// List 列出凭据（不含密文）。
func (s *Service) List(ctx context.Context, actor access.Actor) ([]Info, error) {
	if _, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActCredentialRead, TargetType: "credential"}); err != nil {
		return nil, err
	}
	cs, err := s.st.Credentials().List(ctx, store.DefaultProjectID)
	if err != nil {
		return nil, err
	}
	out := make([]Info, len(cs))
	for i, c := range cs {
		out[i] = toInfo(c)
	}
	return out, nil
}

// Create 创建凭据。钥匙串不可用时拒绝保存。
func (s *Service) Create(ctx context.Context, actor access.Actor, in CreateInput) (Info, error) {
	if in.Kind == "" {
		in.Kind = KindPassword
	}
	if in.Kind != KindPassword && in.Kind != KindSSHKey {
		return Info{}, errs.New(errs.CodeInvalidArgument, "暂不支持的凭据类型："+in.Kind)
	}
	if err := validate(in.Name, in.Username); err != nil {
		return Info{}, err
	}
	if in.Secret.IsEmpty() {
		return Info{}, errs.New(errs.CodeInvalidArgument, secretLabel(in.Kind)+"不能为空")
	}
	if in.Kind == KindSSHKey {
		packed, err := sshx.EncodePrivateKey(in.Secret.Reveal(), in.Passphrase.Reveal())
		if err != nil {
			return Info{}, err
		}
		defer packed.Zero()
		in.Secret = packed // 之后落库的是信封；调用方自己的明文缓冲由调用方清零
	}
	id := store.NewID()
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActCredentialCreate, TargetType: "credential", TargetID: id,
		Summary: "新建凭据 " + in.Name, SummaryEN: "Create credential " + in.Name, Detail: map[string]any{"name": in.Name, "kind": in.Kind, "username": in.Username, "realm": in.Realm}})
	if err != nil {
		return Info{}, err
	}
	info, err := s.create(ctx, id, in)
	return info, gr.Finish(ctx, err, map[string]any{"id": id})
}

func secretLabel(kind string) string {
	if kind == KindSSHKey {
		return "私钥"
	}
	return "口令"
}

func (s *Service) create(ctx context.Context, id string, in CreateInput) (Info, error) {
	sealed, err := s.vault.Seal(id, in.Secret)
	if err != nil {
		return Info{}, s.keystoreErr(err)
	}
	now := store.Now()
	c := store.Credential{ID: id, ProjectID: store.DefaultProjectID, Name: strings.TrimSpace(in.Name), Kind: in.Kind, Username: strings.TrimSpace(in.Username),
		Realm: strings.TrimSpace(in.Realm), Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, KeyVersion: sealed.KeyVersion, CreatedAt: now, UpdatedAt: now}
	if err := s.st.Credentials().Create(ctx, c); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return Info{}, errs.New(errs.CodeConflict, "已存在同名凭据："+c.Name)
		}
		return Info{}, err
	}
	return toInfo(c), nil
}

// Update 更新凭据。
func (s *Service) Update(ctx context.Context, actor access.Actor, id string, in UpdateInput) (Info, error) {
	cur, err := s.st.Credentials().Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return Info{}, errs.New(errs.CodeNotFound, "凭据不存在")
	}
	if err != nil {
		return Info{}, err
	}
	changed := []string{}
	if in.Name != nil {
		cur.Name = strings.TrimSpace(*in.Name)
		changed = append(changed, "name")
	}
	if in.Username != nil {
		cur.Username = strings.TrimSpace(*in.Username)
		changed = append(changed, "username")
	}
	if in.Realm != nil {
		cur.Realm = strings.TrimSpace(*in.Realm)
		changed = append(changed, "realm")
	}
	if in.Secret != nil {
		changed = append(changed, "secret") // 只记「改了口令」，不记内容
	}
	if err := validate(cur.Name, cur.Username); err != nil {
		return Info{}, err
	}
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActCredentialUpdate, TargetType: "credential", TargetID: id,
		Summary: "修改凭据 " + cur.Name, SummaryEN: "Update credential " + cur.Name, Detail: map[string]any{"changed": changed}})
	if err != nil {
		return Info{}, err
	}
	info, err := s.update(ctx, cur, in)
	return info, gr.Finish(ctx, err, nil)
}

func (s *Service) update(ctx context.Context, cur store.Credential, in UpdateInput) (Info, error) {
	if in.Secret != nil {
		if in.Secret.IsEmpty() {
			return Info{}, errs.New(errs.CodeInvalidArgument, secretLabel(cur.Kind)+"不能为空")
		}
		plain := *in.Secret
		if cur.Kind == KindSSHKey {
			var pass []byte
			if in.Passphrase != nil {
				pass = in.Passphrase.Reveal()
			}
			packed, err := sshx.EncodePrivateKey(plain.Reveal(), pass)
			if err != nil {
				return Info{}, err
			}
			defer packed.Zero()
			plain = packed
		}
		sealed, err := s.vault.Seal(cur.ID, plain)
		if err != nil {
			return Info{}, s.keystoreErr(err)
		}
		cur.Ciphertext, cur.Nonce, cur.KeyVersion = sealed.Ciphertext, sealed.Nonce, sealed.KeyVersion
	}
	cur.UpdatedAt = store.Now()
	if err := s.st.Credentials().Update(ctx, cur); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return Info{}, errs.New(errs.CodeConflict, "已存在同名凭据："+cur.Name)
		}
		return Info{}, err
	}
	return toInfo(cur), nil
}

// Delete 删除凭据；仍被域或设备连接配置引用时拒绝。
func (s *Service) Delete(ctx context.Context, actor access.Actor, id string) error {
	cur, err := s.st.Credentials().Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return errs.New(errs.CodeNotFound, "凭据不存在")
	}
	if err != nil {
		return err
	}
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActCredentialDelete, TargetType: "credential", TargetID: id,
		Summary: "删除凭据 " + cur.Name, SummaryEN: "Delete credential " + cur.Name, Detail: map[string]any{"name": cur.Name}})
	if err != nil {
		return err
	}
	err = s.st.Credentials().Delete(ctx, id)
	if errors.Is(err, store.ErrConflict) {
		err = errs.New(errs.CodeCredentialInUse, "该凭据仍被域或设备连接配置引用，请先修改或删除相关域或设备连接配置")
	}
	return gr.Finish(ctx, err, nil)
}

// Info 返回凭据的可展示信息（不解密）。供需要配置指纹（UpdatedAt）而不该接触明文的调用方使用。
func (s *Service) Info(ctx context.Context, id string) (Info, error) {
	c, err := s.st.Credentials().Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return Info{}, errs.New(errs.CodeNotFound, "凭据不存在")
	}
	if err != nil {
		return Info{}, err
	}
	return toInfo(c), nil
}

// Resolve 解密凭据供协议层使用。这是读取明文的唯一出口，调用方负责 Zero()；
// 是否允许使用由调用方在自己的 Guard 判定（如 domain.test）里覆盖。
func (s *Service) Resolve(ctx context.Context, id string) (Resolved, error) {
	c, err := s.st.Credentials().Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return Resolved{}, errs.New(errs.CodeNotFound, "凭据不存在")
	}
	if err != nil {
		return Resolved{}, err
	}
	pt, err := s.vault.Open(id, secret.Sealed{Ciphertext: c.Ciphertext, Nonce: c.Nonce, KeyVersion: c.KeyVersion})
	if err != nil {
		if errors.Is(err, secret.ErrKeyUnavailable) {
			return Resolved{}, s.keystoreErr(err)
		}
		return Resolved{}, errs.Wrap("credential.decrypt_failed", "凭据无法解密，可能已损坏或钥匙串中的主密钥已变化", err)
	}
	return Resolved{Info: toInfo(c), Secret: pt}, nil
}
