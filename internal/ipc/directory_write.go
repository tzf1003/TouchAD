package ipc

import (
	"context"

	"github.com/tzf1003/touchad/internal/service/directory"
)

// 目录写操作的 IPC 入口。页面只提交「要改什么」；写模式、风险判定与高风险确认（系统原生确认框）
// 全部在 Go 侧完成，不存在由页面申请或回传的确认凭证（ARCHITECTURE.md §3.1）。

// ExpectDTO 是乐观并发的期望值：打开条目时读到的 whenChanged / uSNChanged。
type ExpectDTO struct {
	WhenChanged string `json:"whenChanged,omitempty"`
	USNChanged  string `json:"usnChanged,omitempty"`
}

// AttrChangeDTO 是对一个属性的一项修改。op：add | replace | delete；base64 为 true 时 values 是 base64 编码的二进制值。
type AttrChangeDTO struct {
	Op     string   `json:"op"`
	Attr   string   `json:"attr"`
	Values []string `json:"values"`
	Base64 bool     `json:"base64,omitempty"`
}

// DirModifyDTO 修改条目属性。
type DirModifyDTO struct {
	DomainID string          `json:"domainId"`
	DN       string          `json:"dn"`
	Changes  []AttrChangeDTO `json:"changes"`
	Expect   ExpectDTO       `json:"expect"`
}

// DirAddDTO 新建条目。
type DirAddDTO struct {
	DomainID      string          `json:"domainId"`
	ParentDN      string          `json:"parentDn"`
	RDN           string          `json:"rdn"`
	ObjectClasses []string        `json:"objectClasses"`
	Attributes    []AttrChangeDTO `json:"attributes"`
}

// DirDeleteDTO 删除条目；recursive 为 true 时连同子树一起删除。
type DirDeleteDTO struct {
	DomainID  string    `json:"domainId"`
	DN        string    `json:"dn"`
	Recursive bool      `json:"recursive"`
	Expect    ExpectDTO `json:"expect"`
}

// DirMoveDTO 把条目移到另一个父容器。
type DirMoveDTO struct {
	DomainID    string    `json:"domainId"`
	DN          string    `json:"dn"`
	NewParentDN string    `json:"newParentDn"`
	Expect      ExpectDTO `json:"expect"`
}

// DirRenameDTO 改名（RDN）。
type DirRenameDTO struct {
	DomainID string    `json:"domainId"`
	DN       string    `json:"dn"`
	NewRDN   string    `json:"newRdn"`
	Expect   ExpectDTO `json:"expect"`
}

// WriteResultDTO 是写入结果；whenChanged/usnChanged 是写后读回的新基线。
type WriteResultDTO struct {
	DN          string   `json:"dn"`
	Risk        string   `json:"risk"`
	Changed     []string `json:"changed,omitempty"`
	Deleted     int      `json:"deleted,omitempty"`
	WhenChanged string   `json:"whenChanged,omitempty"`
	USNChanged  string   `json:"usnChanged,omitempty"`
	AuditFailed bool     `json:"auditFailed,omitempty"` // 写入已执行但结果审计写入失败
}

func toExpect(e ExpectDTO) directory.Expect {
	return directory.Expect{WhenChanged: e.WhenChanged, USNChanged: e.USNChanged}
}

func toChanges(in []AttrChangeDTO) []directory.AttrChange {
	out := make([]directory.AttrChange, len(in))
	for i, c := range in {
		out[i] = directory.AttrChange{Op: directory.ModOp(c.Op), Attr: c.Attr, Values: c.Values, Base64: c.Base64}
	}
	return out
}

func toWriteResult(r directory.WriteResult) WriteResultDTO {
	return WriteResultDTO{DN: r.DN, Risk: r.Risk, Changed: r.Changed, Deleted: r.Deleted, WhenChanged: r.WhenChanged, USNChanged: r.USNChanged, AuditFailed: r.AuditFailed}
}

// ModifyEntry 修改条目属性（写操作：Guard、审计、写模式；高风险修改会弹系统原生确认框）。
func (s *DirectoryService) ModifyEntry(ctx context.Context, in DirModifyDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	r, err := svc.ModifyEntry(ctx, a, directory.ModifyRequest{DomainID: in.DomainID, DN: in.DN, Changes: toChanges(in.Changes), Expect: toExpect(in.Expect)})
	if err != nil {
		return WriteResultDTO{}, s.m.Err(err)
	}
	return toWriteResult(r), nil
}

// AddEntry 新建条目。
func (s *DirectoryService) AddEntry(ctx context.Context, in DirAddDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	r, err := svc.AddEntry(ctx, a, directory.AddRequest{DomainID: in.DomainID, ParentDN: in.ParentDN, RDN: in.RDN, ObjectClasses: in.ObjectClasses, Attributes: toChanges(in.Attributes)})
	if err != nil {
		return WriteResultDTO{}, s.m.Err(err)
	}
	return toWriteResult(r), nil
}

// DeleteEntry 删除条目（总是高风险：系统原生确认框）。
func (s *DirectoryService) DeleteEntry(ctx context.Context, in DirDeleteDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	r, err := svc.DeleteEntry(ctx, a, directory.DeleteRequest{DomainID: in.DomainID, DN: in.DN, Recursive: in.Recursive, Expect: toExpect(in.Expect)})
	if err != nil {
		return WriteResultDTO{}, s.m.Err(err)
	}
	return toWriteResult(r), nil
}

// MoveEntry 移动条目到另一个父容器。
func (s *DirectoryService) MoveEntry(ctx context.Context, in DirMoveDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	r, err := svc.MoveEntry(ctx, a, directory.MoveRequest{DomainID: in.DomainID, DN: in.DN, NewParentDN: in.NewParentDN, Expect: toExpect(in.Expect)})
	if err != nil {
		return WriteResultDTO{}, s.m.Err(err)
	}
	return toWriteResult(r), nil
}

// RenameEntry 改名（RDN）。
func (s *DirectoryService) RenameEntry(ctx context.Context, in DirRenameDTO) (WriteResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return WriteResultDTO{}, err
	}
	r, err := svc.RenameEntry(ctx, a, directory.RenameRequest{DomainID: in.DomainID, DN: in.DN, NewRDN: in.NewRDN, Expect: toExpect(in.Expect)})
	if err != nil {
		return WriteResultDTO{}, s.m.Err(err)
	}
	return toWriteResult(r), nil
}
