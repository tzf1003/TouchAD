package ipc

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
)

// CredentialDTO 是凭据的展示信息。永远不含口令，也不含任何口令派生值（哈希、指纹、长度）。
type CredentialDTO struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Username  string `json:"username"`
	Realm     string `json:"realm"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
}

// CredentialCreateDTO 是新建凭据的表单。Password 只在这一次调用里经过页面，随后只留在系统钥匙串加密的库里。
type CredentialCreateDTO struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"` // 空取 password；ssh_key 时 password 字段填私钥全文
	Username string `json:"username"`
	Realm    string `json:"realm"`
	Password string `json:"password"`
	// Passphrase 仅 ssh_key：私钥口令（私钥未加密时留空），与 Password 一样只经过这一次调用。
	Passphrase string `json:"passphrase"`
}

// CredentialUpdateDTO 是更新表单：空指针表示不改；Password 非空表示轮换口令。
type CredentialUpdateDTO struct {
	Name     *string `json:"name"`
	Username *string `json:"username"`
	Realm    *string `json:"realm"`
	Password *string `json:"password"`
	// Passphrase 仅 ssh_key：随 Password（私钥）一起轮换。
	Passphrase *string `json:"passphrase"`
}

// CredentialService 管理域账号凭据。
type CredentialService struct {
	m     *Mapper
	actor func() access.Actor
	svc   atomic.Pointer[credential.Service]
}

// NewCredentialService 创建尚未装配的外壳。
func NewCredentialService(m *Mapper) *CredentialService { return &CredentialService{m: m} }

// AttachCredential 装配实现。
func AttachCredential(s *CredentialService, svc *credential.Service, actor func() access.Actor) {
	s.actor = actor
	s.svc.Store(svc)
}

func (s *CredentialService) ready() (*credential.Service, access.Actor, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	return svc, s.actor(), nil
}

// List 返回全部凭据（不含口令）。
func (s *CredentialService) List(ctx context.Context) ([]CredentialDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return nil, err
	}
	l, err := svc.List(ctx, a)
	if err != nil {
		return nil, s.m.Err(err)
	}
	out := make([]CredentialDTO, 0, len(l))
	for _, i := range l {
		out = append(out, toCredentialDTO(i))
	}
	return out, nil
}

// Create 新建凭据。系统钥匙串不可用时拒绝保存（不会退化成明文落盘）。
func (s *CredentialService) Create(ctx context.Context, in CredentialCreateDTO) (CredentialDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return CredentialDTO{}, err
	}
	i, err := svc.Create(ctx, a, credential.CreateInput{Name: in.Name, Kind: in.Kind, Username: in.Username, Realm: in.Realm,
		Secret: secret.FromString(in.Password), Passphrase: secret.FromString(in.Passphrase)})
	if err != nil {
		return CredentialDTO{}, s.m.Err(err)
	}
	return toCredentialDTO(i), nil
}

// Update 更新凭据。
func (s *CredentialService) Update(ctx context.Context, id string, in CredentialUpdateDTO) (CredentialDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return CredentialDTO{}, err
	}
	u := credential.UpdateInput{Name: in.Name, Username: in.Username, Realm: in.Realm}
	if in.Password != nil {
		b := secret.FromString(*in.Password)
		u.Secret = &b
		if in.Passphrase != nil {
			p := secret.FromString(*in.Passphrase)
			u.Passphrase = &p
		}
	}
	i, err := svc.Update(ctx, a, id, u)
	if err != nil {
		return CredentialDTO{}, s.m.Err(err)
	}
	return toCredentialDTO(i), nil
}

// Delete 删除凭据；仍被域引用时拒绝。
func (s *CredentialService) Delete(ctx context.Context, id string) error {
	svc, a, err := s.ready()
	if err != nil {
		return err
	}
	return s.m.Err(svc.Delete(ctx, a, id))
}

func toCredentialDTO(i credential.Info) CredentialDTO {
	return CredentialDTO{ID: i.ID, Name: i.Name, Kind: i.Kind, Username: i.Username, Realm: i.Realm,
		CreatedAt: i.CreatedAt.UTC().Format(time.RFC3339), UpdatedAt: i.UpdatedAt.UTC().Format(time.RFC3339)}
}
