package asset

import (
	"context"
	"log/slog"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// CodeStillOutOfScope 表示显式授权后设备仍不在范围内（域闸门未开，或被排除规则拦住）。整笔回滚（§4.1）。
const CodeStillOutOfScope = "asset.still_out_of_scope"

// CodeScopeStale 表示确认期间授权范围变了：写入回滚、什么都不写，要求重新提交（§4.2 第 5 步）。
const CodeScopeStale = "asset.scope_stale"

// scopeTimeout 是同步结束后重算授权的上限。重算与调用方的取消解耦，超时只会留下可重算的旧列。
const scopeTimeout = 30 * time.Second

// Revoker 在设备失去授权（或地址变化）后断开它的远程会话（plan §3.5）。组合根注入；未注入时不断开。
// RevokeAssets 返回实际断开的会话数，写入审计；CountByAssets 只读，给预览用（§4.2「将断开 N 个会话」）。
type Revoker interface {
	RevokeAssets(ctx context.Context, projectID string, assetIDs []string) int
	CountByAssets(projectID string, assetIDs []string) int
}

// SetRevoker 注入会话撤销器。须在服务开始接收请求之前调用。
func (s *Service) SetRevoker(r Revoker) { s.revoker = r }

// scopeOpts 描述一次写入对授权的影响。用指针传给 scopeTx：fn 执行时可以补充 revoke。
type scopeOpts struct {
	// targets 是本次写入改动的资产。其中被重算为新授权的，必须都在 grantOK 里（T7）。
	// 只看 targets：同步等无关路径产生的新授权（T6 静默）不会让用户的写入失败。
	targets []string
	// grantOK 是 Guard 已按 asset.authorize 判定过的新授权资产（两级确认已通过）。
	grantOK []string
	// mustAuthorize 非空：显式授权后该设备必须在范围内，否则整笔回滚（§4.1）。
	mustAuthorize string
	// revoke 是提交后额外断开会话的资产。删除的资产不在重算结果里，要靠这里通知。
	revoke []string
	// closed 是提交后实际断开的会话数，由 scopeTx 写入，调用方在 scopeTx 返回后读取（写审计用）。
	closed int
}

// grantViolations 返回被重算为新授权、却没有经过 asset.authorize 的写入目标。
func grantViolations(granted []string, opts *scopeOpts) []string {
	targets, ok := idSet(opts.targets), idSet(opts.grantOK)
	var bad []string
	for _, g := range granted {
		if targets[g] && !ok[g] {
			bad = append(bad, g)
		}
	}
	return bad
}

// scopeTx 在一个事务里执行写入并重算授权列（§2.4）：写入与重算一起提交或一起回滚。
// Guard 从不读这一列（它每次现算），列只是台账展示与一致性的物化结果。
// 撤销通知在提交之后发出；回滚时不发。断开的会话数写入 opts.closed。
func (s *Service) scopeTx(ctx context.Context, opts *scopeOpts, fn func(tx store.Store) error) error {
	var ch access.Change
	err := s.st.InTx(ctx, func(tx store.Store) error {
		if err := fn(tx); err != nil {
			return err
		}
		c, err := access.Recompute(ctx, tx, store.DefaultProjectID)
		if err != nil {
			return err
		}
		if len(grantViolations(c.Granted, opts)) > 0 {
			return errs.New(CodeScopeStale, scopeStaleMsg)
		}
		if opts.mustAuthorize != "" {
			f, err := tx.Assets().ScopeFactOf(ctx, store.DefaultProjectID, opts.mustAuthorize)
			if err != nil {
				return notFound(err)
			}
			if f.Authorization != store.AuthAuthorized {
				return errs.New(CodeStillOutOfScope, "授权后该设备仍不在范围内，未做任何修改").
					WithHint("检查设备所在域是否已开放范围，以及是否有排除它的规则")
			}
		}
		ch = c
		return nil
	})
	if err != nil {
		return err
	}
	opts.closed = s.notifyRevoked(ctx, append(ch.Revoked, opts.revoke...))
	return nil
}

// notifyRevoked 把需要断开会话的资产交给撤销器，返回断开的会话数。
func (s *Service) notifyRevoked(ctx context.Context, ids []string) int {
	if len(ids) == 0 || s.revoker == nil {
		return 0
	}
	return s.revoker.RevokeAssets(ctx, store.DefaultProjectID, ids)
}

// recomputeAfterSync 在同步结束后（成功、失败或取消都执行）重算授权列（§7.1）。
// 同步按行写入目录字段与域归属，逐行重算会退化成 O(N²)，所以同步只做一次全量重算。
// 目录设备的授权在同步中静默生效（T6：规则对同步来的设备自动生效）；返回本次新获授权的台数，供同步结果与审计报告。
func (s *Service) recomputeAfterSync(ctx context.Context) int {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), scopeTimeout)
	defer cancel()
	var ch access.Change
	err := s.st.InTx(cctx, func(tx store.Store) error {
		c, err := access.Recompute(cctx, tx, store.DefaultProjectID)
		if err != nil {
			return err
		}
		ch = c
		return nil
	})
	if err != nil {
		slog.Error("asset: 同步后重算授权失败，授权列可能滞后（Guard 实时判定，不受影响）", "err", err)
		return 0
	}
	s.notifyRevoked(cctx, ch.Revoked)
	return len(ch.Granted)
}

// deleteAssetRows 删除资产的显式行（kind=asset，每台至多一条）。allowOnly 为真时只删允许行。
func deleteAssetRows(ctx context.Context, tx store.Store, assetID string, allowOnly bool) error {
	rules, err := tx.Scopes().ListHostScopes(ctx, store.DefaultProjectID)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.Kind != store.ScopeKindAsset || r.AssetID != assetID {
			continue
		}
		if allowOnly && r.Effect != store.ScopeAllow {
			continue
		}
		if err := tx.Scopes().DeleteHostScope(ctx, store.DefaultProjectID, r.ID); err != nil {
			return err
		}
	}
	return nil
}

// claimOrphanTx 认领孤儿（改挂新域）。显式规则不跟着过去：认领后它是新域里的目录对象（§7.2）。
func claimOrphanTx(ctx context.Context, tx store.Store, id, domainID string, at time.Time) error {
	if err := tx.Assets().ClaimOrphan(ctx, store.DefaultProjectID, id, domainID, at); err != nil {
		return err
	}
	return deleteAssetRows(ctx, tx, id, false)
}

// scopeFactOf 取出判定需要的字段。
func scopeFactOf(a store.Asset) store.ScopeFact {
	return store.ScopeFact{
		ID: a.ID, ProjectID: a.ProjectID, Source: a.Source, DomainID: a.DomainID, DomainName: a.DomainName,
		DirState: a.DirState, DirEnabled: a.DirEnabled, DirIsDC: a.DirIsDC, DN: a.DN,
		Hostname: a.Hostname, FQDN: a.FQDN, IP: a.IP, Authorization: a.Authorization,
	}
}

// identityChanged 报告写入是否改了设备的标识或地址（主机名、FQDN、IP）。
func identityChanged(before, after store.Asset) bool {
	return before.Hostname != after.Hostname || before.FQDN != after.FQDN || before.IP != after.IP
}

// loadSnapshot 读取判定快照（只读，不开事务）。
func (s *Service) loadSnapshot(ctx context.Context) (access.ScopeSnapshot, error) {
	return access.LoadScopeSnapshot(ctx, s.st, store.DefaultProjectID)
}

// grantsOnWrite 预判一次写入会不会使设备由未授权变为已授权（T7）。会的话，这次写入必须按 asset.authorize
// 过 Guard（写模式 + 两级原生确认）。before 为空表示新建。纯计算：快照由调用方一次读入，批量导入不逐行查库。
// 注意：这里只决定 Guard 用哪个动作；事务里的重算仍会核对，若确认之后状态变了就回滚（scopeTx）。
func grantsOnWrite(snap access.ScopeSnapshot, before *store.Asset, after store.Asset) bool {
	if before == nil {
		return snap.Decide(scopeFactOf(after)).Authorized
	}
	if snap.Decide(scopeFactOf(*before)).Authorized {
		return false
	}
	if before.Source == store.AssetSourceManual && identityChanged(*before, after) {
		snap = snap.WithoutAssetAllow(after.ID)
	}
	return snap.Decide(scopeFactOf(after)).Authorized
}

// idSet 把资产 ID 列表转成集合，便于在大批量写入里按 O(1) 判断。
func idSet(ids []string) map[string]bool {
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set
}
