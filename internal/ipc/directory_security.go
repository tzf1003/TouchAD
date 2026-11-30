package ipc

import (
	"context"

	"github.com/tzf1003/touchad/internal/service/directory"
)

// 信任关系、ACL 与 GPO 的只读视图（#20）。结构由服务层定义并带 JSON 标签，这里用别名直接作为 IPC 的 DTO，避免两份定义漂移。
type (
	// ACLDTO 是一个对象的访问控制列表（所有者、主组、DACL；不含 SACL）。
	ACLDTO = directory.ACLResult
	// TrustsDTO 是域的信任关系列表。
	TrustsDTO = directory.TrustResult
	// GPOsDTO 是组策略（GPO 与其链接）的只读视图。
	GPOsDTO = directory.GPOResult
)

// ACL 读取一个对象的安全描述符（所有者、主组、DACL）并解析 SID 与权限 GUID 的名称。只读；属于敏感读取：
// 经 Guard（动作 directory.read_acl）并写审计（只记 DN 与 ACE 数，不记描述符内容）。目录不返回描述符时报 directory.acl_denied。
func (s *DirectoryService) ACL(ctx context.Context, domainID, dn string) (ACLDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ACLDTO{}, err
	}
	r, err := svc.ACL(ctx, a, domainID, dn)
	if err != nil {
		return ACLDTO{}, s.m.Err(err)
	}
	return r, nil
}

// Trusts 读取域的信任关系（CN=System 下的 trustedDomain 对象）：方向、类型、属性位、传递性与 SID 筛选。只读；不读取信任口令。
func (s *DirectoryService) Trusts(ctx context.Context, domainID string) (TrustsDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return TrustsDTO{}, err
	}
	r, err := svc.Trusts(ctx, a, domainID)
	if err != nil {
		return TrustsDTO{}, s.m.Err(err)
	}
	return r, nil
}

// GPOs 读取组策略的只读视图：全部 GPO（版本、启用状态、WMI 过滤器、链接到哪里）与带链接的容器（含继承阻止、链接顺序）。不读 SYSVOL。
func (s *DirectoryService) GPOs(ctx context.Context, domainID string) (GPOsDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return GPOsDTO{}, err
	}
	r, err := svc.GPOs(ctx, a, domainID)
	if err != nil {
		return GPOsDTO{}, s.m.Err(err)
	}
	return r, nil
}
