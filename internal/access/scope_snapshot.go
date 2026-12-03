package access

import (
	"context"

	"github.com/tzf1003/touchad/internal/store"
)

// ScopeSnapshot 是一次判定用的域门与规则快照，只读。资产服务用它在写库之前预判一次写入的结果
// （T7：会使设备由未授权变为已授权的手工写入，要按 asset.authorize 过 Guard）。
// 快照与 Guard 的实时判定用同一个 Decide，不另写一套规则。
type ScopeSnapshot struct {
	gate  map[string]bool
	rules []store.HostScope
}

// LoadScopeSnapshot 读取项目的域门与规则。
func LoadScopeSnapshot(ctx context.Context, st store.Store, projectID string) (ScopeSnapshot, error) {
	gate, rules, err := loadScopeState(ctx, st, projectID)
	if err != nil {
		return ScopeSnapshot{}, err
	}
	return ScopeSnapshot{gate: gate, rules: rules}, nil
}

// Decide 按快照判定一台资产。
func (s ScopeSnapshot) Decide(f store.ScopeFact) Verdict {
	return Decide(f, s.gate, s.rules)
}

// WithoutAssetAllow 返回去掉某台资产显式允许行（kind=asset, effect=allow）后的快照。
// 手工设备的主机名、FQDN 或 IP 变化后，之前的显式授权作废（§7.3），预判时要先去掉它；显式排除行保留。
func (s ScopeSnapshot) WithoutAssetAllow(assetID string) ScopeSnapshot {
	out := make([]store.HostScope, 0, len(s.rules))
	for _, r := range s.rules {
		if r.Kind == store.ScopeKindAsset && r.Effect == store.ScopeAllow && r.AssetID == assetID {
			continue
		}
		out = append(out, r)
	}
	return ScopeSnapshot{gate: s.gate, rules: out}
}

// Gate 返回域门集合的副本（域 ID → 已打开）。资产服务据此在内存里模拟一次范围变更的结果（§4.2 预览），
// 模拟后的判定仍走 Decide，与实时判定共用同一份逻辑。
func (s ScopeSnapshot) Gate() map[string]bool {
	g := make(map[string]bool, len(s.gate))
	for k, v := range s.gate {
		g[k] = v
	}
	return g
}

// Rules 返回主机规则的副本。
func (s ScopeSnapshot) Rules() []store.HostScope {
	r := make([]store.HostScope, len(s.rules))
	copy(r, s.rules)
	return r
}
