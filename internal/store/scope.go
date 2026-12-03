package store

import (
	"context"
	"time"
)

// 设备授权范围（#26，docs/plans/P3-4-device-scope.md §2）。判定函数在 internal/access（纯函数，无 IO）；
// 这里只存规则与域门，不做判定。

// 规则的 kind 与 effect（与 0006_scopes.sql 的 CHECK 一致）。
const (
	ScopeKindAsset    = "asset"    // 单台资产的显式授权
	ScopeKindOU       = "ou"       // OU/DN 子树（目录设备，必须绑定域）
	ScopeKindHostname = "hostname" // 主机名模式（目录设备与手工设备的 FQDN/短名）
	ScopeKindCIDR     = "cidr"     // IP 网段

	ScopeAllow = "allow" // 放行
	ScopeDeny  = "deny"  // 排除；优先于 allow（§2.2）
)

// DomainScope 是域门：项目里有这一行，该域的目录设备才可能被授权（§2.2 第 1 步）。
type DomainScope struct {
	ProjectID string
	DomainID  string
	Note      string
	CreatedBy string
	CreatedAt time.Time
}

// HostScope 是一条范围规则。Kind=asset 时 AssetID 必填、Pattern 为空；其余 kind 时 Pattern 必填、AssetID 为空。
// DomainID：ou 必填；hostname/cidr 为空表示所有已开门的域；asset 为空（资产所属域由资产记录决定）。
// 规则不可编辑：改动 = 删除再新建。
type HostScope struct {
	ID        string
	ProjectID string
	Kind      string
	Effect    string
	DomainID  string
	AssetID   string
	Pattern   string
	Note      string
	CreatedBy string
	CreatedAt time.Time
}

// ScopeRepo 管理域门与范围规则。所有方法按项目隔离。
type ScopeRepo interface {
	ListDomainScopes(ctx context.Context, projectID string) ([]DomainScope, error)
	// PutDomainScope 打开域门；已存在返回 ErrConflict。
	PutDomainScope(ctx context.Context, s DomainScope) error
	// DeleteDomainScope 关闭域门；不存在返回 ErrNotFound。域门以外的域绑定规则由调用方（服务层）处理。
	DeleteDomainScope(ctx context.Context, projectID, domainID string) error

	ListHostScopes(ctx context.Context, projectID string) ([]HostScope, error)
	// CreateHostScope 新建规则；同一类规则重复或同一资产已有授权行返回 ErrConflict。
	CreateHostScope(ctx context.Context, s HostScope) error
	// DeleteHostScope 删除规则；不存在返回 ErrNotFound。
	DeleteHostScope(ctx context.Context, projectID, id string) error
}
