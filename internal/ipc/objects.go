package ipc

import (
	"context"
	"sync/atomic"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/directory"
)

// 类型化对象管理（用户 / 计算机 / 组 / OU）的 IPC 入口。全部写操作委托目录写服务，
// 因此沿用同一套 Guard、写模式限时、高风险原生确认与两段式审计；页面不提交、也不回传任何确认凭证。

// 与服务层同形的只读/无口令载荷直接复用（别名），只有带口令的请求单独定义。
type (
	ObjectListDTO     = directory.ListRequest
	ObjectDTO         = directory.DirObject
	ObjectPageDTO     = directory.ObjectPage
	ObjectDetailDTO   = directory.ObjectDetail
	ObjectUpdateDTO   = directory.UpdateObjectRequest
	MembersDTO        = directory.MembersRequest
	GroupCreateDTO    = directory.CreateGroupRequest
	OUCreateDTO       = directory.CreateOURequest
	ComputerCreateDTO = directory.CreateComputerRequest
)

// UserCreateDTO 新建用户。password 只经此一次传到 Go 侧，随即转为内存缓冲并在使用后清零，不写日志与审计。
type UserCreateDTO struct {
	DomainID    string `json:"domainId"`
	ParentDN    string `json:"parentDn"`
	Name        string `json:"name"`
	SAM         string `json:"samAccountName"`
	UPN         string `json:"userPrincipalName"`
	GivenName   string `json:"givenName"`
	Surname     string `json:"surname"`
	DisplayName string `json:"displayName"`
	Description string `json:"description"`
	Mail        string `json:"mail"`
	Password    string `json:"password"`
	MustChange  bool   `json:"mustChange"`
	Enabled     bool   `json:"enabled"`
}

// PasswordResetDTO 管理员重置口令。
type PasswordResetDTO struct {
	DomainID   string    `json:"domainId"`
	DN         string    `json:"dn"`
	Password   string    `json:"password"`
	MustChange bool      `json:"mustChange"`
	Unlock     bool      `json:"unlock"`
	Expect     ExpectDTO `json:"expect"`
}

// PasswordChangeDTO 用户用旧口令改自己的口令。
type PasswordChangeDTO struct {
	DomainID    string    `json:"domainId"`
	DN          string    `json:"dn"`
	OldPassword string    `json:"oldPassword"`
	NewPassword string    `json:"newPassword"`
	Expect      ExpectDTO `json:"expect"`
}

// ObjectMoveDTO 移动对象。
type ObjectMoveDTO struct {
	DomainID    string    `json:"domainId"`
	DN          string    `json:"dn"`
	Kind        string    `json:"kind"`
	NewParentDN string    `json:"newParentDn"`
	Expect      ExpectDTO `json:"expect"`
}

// ObjectRenameDTO 改名（只给名字，不含 CN=/OU= 前缀）。
type ObjectRenameDTO struct {
	DomainID string    `json:"domainId"`
	DN       string    `json:"dn"`
	Kind     string    `json:"kind"`
	NewName  string    `json:"newName"`
	Expect   ExpectDTO `json:"expect"`
}

// ObjectDeleteDTO 删除对象；recursive 仅 OU 有意义。
type ObjectDeleteDTO struct {
	DomainID  string    `json:"domainId"`
	DN        string    `json:"dn"`
	Kind      string    `json:"kind"`
	Recursive bool      `json:"recursive"`
	Expect    ExpectDTO `json:"expect"`
}

// EnabledDTO 启用/禁用账户。
type EnabledDTO struct {
	DomainID string    `json:"domainId"`
	DN       string    `json:"dn"`
	Enabled  bool      `json:"enabled"`
	Expect   ExpectDTO `json:"expect"`
}

// ObjectService 提供用户 / 计算机 / 组 / OU 的类型化列表、详情与常用操作。
type ObjectService struct {
	m     *Mapper
	svc   atomic.Pointer[directory.Service]
	actor func() access.Actor
}

// NewObjectService 创建尚未装配的外壳。
func NewObjectService(m *Mapper) *ObjectService { return &ObjectService{m: m} }

// AttachObjects 装配实现。
func AttachObjects(s *ObjectService, svc *directory.Service, actor func() access.Actor) {
	s.actor = actor
	s.svc.Store(svc)
}

func (s *ObjectService) ready() (*directory.Service, access.Actor, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	return svc, s.actor(), nil
}

func (s *ObjectService) done(r directory.WriteResult, err error) (WriteResultDTO, error) {
	if err != nil {
		return WriteResultDTO{}, s.m.Err(err)
	}
	return toWriteResult(r), nil
}

// List 分页列出某类对象（带筛选）。首次给条件，之后只传 cursor；总量上限与目录浏览器一致。
func (s *ObjectService) List(ctx context.Context, in ObjectListDTO) (ObjectPageDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ObjectPageDTO{}, err
	}
	if in.Max <= 0 || in.Max > directory.DefaultMaxResults {
		in.Max = directory.DefaultMaxResults
	}
	p, err := svc.ListObjects(ctx, a, in)
	if err != nil {
		return ObjectPageDTO{}, s.m.Err(err)
	}
	return p, nil
}

// Get 读取对象详情（含 memberOf / 组成员）。kind 非空时校验类型。
func (s *ObjectService) Get(ctx context.Context, domainID, dn, kind string) (ObjectDetailDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ObjectDetailDTO{}, err
	}
	d, err := svc.GetObject(ctx, a, domainID, dn, directory.Kind(kind))
	if err != nil {
		return ObjectDetailDTO{}, s.m.Err(err)
	}
	return d, nil
}

// Update 修改常用属性（按类型白名单；其余属性走目录浏览器）。
func (s *ObjectService) Update(ctx context.Context, in ObjectUpdateDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.UpdateObject(ctx, a, in))
}

// SetEnabled 启用或禁用用户/计算机账户（改 userAccountControl：高风险，原生确认）。
func (s *ObjectService) SetEnabled(ctx context.Context, in EnabledDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.SetEnabled(ctx, a, in.DomainID, in.DN, in.Enabled, toExpect(in.Expect)))
}

// Unlock 解除账户锁定。
func (s *ObjectService) Unlock(ctx context.Context, domainID, dn string, expect ExpectDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.UnlockAccount(ctx, a, domainID, dn, toExpect(expect)))
}

// ResetPassword 重置口令。只经 LDAPS/StartTLS 连接发送；明文连接直接拒绝。高风险，且凡写口令类属性一律两级原生确认（#94）。
func (s *ObjectService) ResetPassword(ctx context.Context, in PasswordResetDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.ResetPassword(ctx, a, directory.PasswordRequest{DomainID: in.DomainID, DN: in.DN, Password: secret.FromString(in.Password),
		MustChange: in.MustChange, Unlock: in.Unlock, Expect: toExpect(in.Expect)}))
}

// ChangePassword 用户用旧口令改自己的口令。
func (s *ObjectService) ChangePassword(ctx context.Context, in PasswordChangeDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.ChangePassword(ctx, a, directory.ChangePasswordRequest{DomainID: in.DomainID, DN: in.DN,
		OldPassword: secret.FromString(in.OldPassword), NewPassword: secret.FromString(in.NewPassword), Expect: toExpect(in.Expect)}))
}

// AddMembers 把成员加入组。
func (s *ObjectService) AddMembers(ctx context.Context, in MembersDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.AddMembers(ctx, a, in))
}

// RemoveMembers 把成员移出组。
func (s *ObjectService) RemoveMembers(ctx context.Context, in MembersDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.RemoveMembers(ctx, a, in))
}

// Move 移动对象到另一个 OU/容器（高风险：原生确认）。
func (s *ObjectService) Move(ctx context.Context, in ObjectMoveDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.MoveObject(ctx, a, in.DomainID, in.DN, in.NewParentDN, directory.Kind(in.Kind), toExpect(in.Expect)))
}

// Rename 改名。
func (s *ObjectService) Rename(ctx context.Context, in ObjectRenameDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.RenameObject(ctx, a, in.DomainID, in.DN, in.NewName, directory.Kind(in.Kind), toExpect(in.Expect)))
}

// Delete 删除对象（高风险：原生确认）。
func (s *ObjectService) Delete(ctx context.Context, in ObjectDeleteDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.DeleteObject(ctx, a, in.DomainID, in.DN, directory.Kind(in.Kind), in.Recursive, toExpect(in.Expect)))
}

// CreateUser 新建用户（可同时设置口令并启用）：带口令时新建、unicodePwd 与最终 UAC 在同一次 Add 里写入，
// 经两级原生确认（#94），任一级取消都不会建出账号。
func (s *ObjectService) CreateUser(ctx context.Context, in UserCreateDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.CreateUser(ctx, a, directory.CreateUserRequest{DomainID: in.DomainID, ParentDN: in.ParentDN, Name: in.Name, SAM: in.SAM, UPN: in.UPN,
		GivenName: in.GivenName, Surname: in.Surname, DisplayName: in.DisplayName, Description: in.Description, Mail: in.Mail,
		Password: secret.FromString(in.Password), MustChange: in.MustChange, Enabled: in.Enabled}))
}

// CreateGroup 新建组。
func (s *ObjectService) CreateGroup(ctx context.Context, in GroupCreateDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.CreateGroup(ctx, a, in))
}

// CreateOU 新建 OU。
func (s *ObjectService) CreateOU(ctx context.Context, in OUCreateDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.CreateOU(ctx, a, in))
}

// CreateComputer 新建计算机账户（目录里的账户记录，不是让某台机器加域）。
func (s *ObjectService) CreateComputer(ctx context.Context, in ComputerCreateDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	return s.done(svc.CreateComputer(ctx, a, in))
}
