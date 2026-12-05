package asset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// 范围变更的操作（plan §4.1）。放宽（授予、开域、加放行、删排除）走 asset.authorize（两级原生确认）；
// 收紧（撤销、关域、加排除、删放行）走 asset.deauthorize（不弹原生框，只读允许，写审计）。
const (
	OpDomainOpen    = "domain_open"
	OpDomainClose   = "domain_close"
	OpRuleAdd       = "rule_add"
	OpRuleDelete    = "rule_delete"
	OpAssetSet      = "asset_set"
	OpAssetBatchSet = "asset_batch_set"
)

// scopeStaleMsg 与 CodeScopeStale 配套：确认期间范围变了，预览的摘要不再成立。
const scopeStaleMsg = "授权范围在确认期间发生了变化，本次写入未执行，请重新提交"

// ScopeChange 是一次范围变更的请求（预览与提交共用）。只读取 Op 用到的字段。
type ScopeChange struct {
	Op         string   `json:"op"`
	DomainID   string   `json:"domainId,omitempty"`
	Kind       string   `json:"kind,omitempty"`
	Effect     string   `json:"effect,omitempty"`
	Pattern    string   `json:"pattern,omitempty"`
	RuleID     string   `json:"ruleId,omitempty"`
	AssetID    string   `json:"assetId,omitempty"`
	AssetIDs   []string `json:"assetIds,omitempty"`
	Authorized bool     `json:"authorized,omitempty"`
	Note       string   `json:"note,omitempty"`
}

// ScopeDevice 是预览里一台受影响设备的展示字段（§4.2）。
type ScopeDevice struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Domain   string `json:"domain"`
	OU       string `json:"ou"`
	IP       string `json:"ip"`
	IsDC     bool   `json:"isDc"`
	Enabled  bool   `json:"enabled"`
	Source   string `json:"source"`
	// Via 是变更后放行它的规则来源：asset | project_rule | domain_rule（只在新增授权的设备上有）。
	Via string `json:"via,omitempty"`
	// Reason 是变更后不再放行的原因（只在失去授权的设备上有）。
	Reason string `json:"reason,omitempty"`
}

// ScopePlan 是一次变更的预览：受影响设备、摘要、风险说明与阻断原因。Digest 只保证「预览之后范围没变」，
// 不是确认凭证；确认仍由 Guard 的两级原生框完成（§4.2）。
type ScopePlan struct {
	Change     ScopeChange   `json:"change"`
	DomainName string        `json:"domainName,omitempty"`
	Relax      bool          `json:"relax"`
	Gained     []ScopeDevice `json:"gained"`
	Lost       []ScopeDevice `json:"lost"`
	Blocked    string        `json:"blocked,omitempty"`
	Digest     string        `json:"digest"`
	Risks      []string      `json:"risks"`
	RisksEN    []string      `json:"risksEn"`
	// Sessions 是变更后将被断开的远程会话数（只在 PreviewScope 里填，不进摘要）。
	Sessions int `json:"sessions"`
	// WillDeny 表示取消授权后设备仍被范围规则放行，将补一条显式排除行使其移出范围。
	WillDeny bool `json:"willDeny,omitempty"`
}

// ScopeResult 是提交的结果：实际写入的计划与断开的会话数。
type ScopeResult struct {
	Plan   ScopePlan `json:"plan"`
	Closed int       `json:"closedSessions"`
}

// ScopeDomainStat 是「项目与范围」界面里每个域的概览（已同步台数、当前在范围内台数、域闸门是否打开）。
type ScopeDomainStat struct {
	DomainID        string `json:"domainId"`
	DomainName      string `json:"domainName"`
	Open            bool   `json:"open"`
	SyncedCount     int    `json:"syncedCount"`
	AuthorizedCount int    `json:"authorizedCount"`
}

// ScopeAssetRule 是按单台设备显式授予或排除的规则（含设备展示字段与当前生效状态）。
type ScopeAssetRule struct {
	RuleID     string    `json:"ruleId"`
	AssetID    string    `json:"assetId"`
	Hostname   string    `json:"hostname"`
	DomainName string    `json:"domainName,omitempty"`
	IP         string    `json:"ip,omitempty"`
	Effect     string    `json:"effect"` // allow | deny
	Source     string    `json:"source"` // ldap | manual
	Authorized bool      `json:"authorized"`
	CreatedBy  string    `json:"createdBy"`
	CreatedAt  time.Time `json:"createdAt"`
}

// ScopeRule 是一条范围规则（资产的显式行单独列在 ExplicitAssets 中，经授权操作管理）。
type ScopeRule struct {
	ID           string    `json:"id"`
	Kind         string    `json:"kind"`
	Effect       string    `json:"effect"`
	DomainID     string    `json:"domainId,omitempty"`
	DomainName   string    `json:"domainName,omitempty"`
	Pattern      string    `json:"pattern"`
	Note         string    `json:"note,omitempty"`
	MatchedCount int       `json:"matchedCount"`
	CreatedBy    string    `json:"createdBy"`
	CreatedAt    time.Time `json:"createdAt"`
}

// ScopeState 是范围总览：已打开的域、域统计、全部范围规则与按资产显式规则。
type ScopeState struct {
	OpenDomainIDs  []string          `json:"openDomainIds"`
	Domains        []ScopeDomainStat `json:"domains"`
	Rules          []ScopeRule       `json:"rules"`
	ExplicitAssets []ScopeAssetRule  `json:"explicitAssets"`
}

// ScopeVerdict 是单台设备的判定结果（设备详情里展示「为什么在/不在范围内」）。
type ScopeVerdict struct {
	Authorized  bool   `json:"authorized"`
	Reason      string `json:"reason,omitempty"`
	Excluded    bool   `json:"excluded"`
	RuleID      string `json:"ruleId,omitempty"`
	RuleKind    string `json:"ruleKind,omitempty"`
	RuleEffect  string `json:"ruleEffect,omitempty"`
	RulePattern string `json:"rulePattern,omitempty"`
}

// PreviewScope 预览一次范围变更：受影响设备、摘要、风险与将断开的会话数，不写库（§4.2）。
func (s *Service) PreviewScope(ctx context.Context, actor access.Actor, in ScopeChange) (ScopePlan, error) {
	if err := s.readCheck(ctx, actor, "预览授权范围变更", "Preview scope change"); err != nil {
		return ScopePlan{}, err
	}
	p, err := planScope(ctx, s.st, in)
	if err != nil {
		return ScopePlan{}, err
	}
	if s.revoker != nil {
		p.Sessions = s.revoker.CountByAssets(store.DefaultProjectID, lostIDs(p))
	}
	return p, nil
}

// ApplyScope 提交一次范围变更（§4.1–§4.2）。expectDigest 必须是刚刚预览得到的摘要：它只用来发现
// 「预览之后范围变了」，写入前后各核对一次；它不是确认，确认由 Guard 的两级原生框完成。
func (s *Service) ApplyScope(ctx context.Context, actor access.Actor, in ScopeChange, expectDigest string) (ScopeResult, error) {
	if expectDigest == "" {
		return ScopeResult{}, errs.New(errs.CodeInvalidArgument, "缺少预览摘要，请先预览授权变更再提交")
	}
	p, err := planScope(ctx, s.st, in)
	if err != nil {
		return ScopeResult{}, err
	}
	if p.Digest != expectDigest {
		return ScopeResult{}, errs.New(CodeScopeStale, scopeStaleMsg)
	}
	if p.Blocked != "" {
		return ScopeResult{}, errs.New(CodeStillOutOfScope, "授权后该设备仍不在范围内，未做任何修改").WithHint(p.Blocked)
	}

	zh, en := summarize(p)
	action := access.ActAssetDeauthorize
	if p.Relax {
		action = access.ActAssetAuthorize
	}
	targets := make([]string, 0, len(p.Gained))
	for _, d := range p.Gained {
		targets = append(targets, d.Hostname)
	}
	req := access.Request{
		Actor: actor, Action: action, ProjectID: store.DefaultProjectID,
		TargetType: "domain", TargetID: in.DomainID,
		Summary: zh, SummaryEN: en, Risks: p.Risks, RisksEN: p.RisksEN,
		Targets: targets, TargetsTotal: len(p.Gained), Digest: p.Digest,
		Detail: map[string]any{"op": p.Change.Op, "digest": p.Digest, "affected": len(p.Gained) + len(p.Lost)},
	}
	switch p.Change.Op {
	case OpAssetSet:
		req.TargetType, req.TargetID = access.TargetAsset, p.Change.AssetID
	case OpAssetBatchSet:
		req.TargetType = access.TargetAsset
		if len(p.Change.AssetIDs) == 1 {
			req.TargetID = p.Change.AssetIDs[0]
		} else {
			req.TargetID = fmt.Sprintf("batch:%d", len(p.Change.AssetIDs))
		}
	case OpRuleAdd, OpRuleDelete:
		req.TargetType, req.TargetID, req.DomainID = "scope_rule", p.Change.RuleID, p.Change.DomainID
	default:
		req.DomainID = p.Change.DomainID
	}
	if p.Relax {
		req.Reconfirm = &access.Reconfirm{Summary: zh, SummaryEN: en, Risks: p.Risks, RisksEN: p.RisksEN,
			Targets: targets, TargetsTotal: len(p.Gained)}
	}
	gr, err := s.guard.Check(ctx, req)
	if err != nil {
		return ScopeResult{}, err
	}

	// 放行的设备都是 Guard 已确认过的 Gained；Lost 只会被收回，不需要 grant。
	opts := &scopeOpts{targets: changedIDs(p), grantOK: gainedIDs(p)}
	if p.Change.Op == OpAssetSet && p.Change.Authorized {
		opts.mustAuthorize = []string{p.Change.AssetID}
	} else if p.Change.Op == OpAssetBatchSet && p.Change.Authorized {
		opts.mustAuthorize = p.Change.AssetIDs
	}
	err = s.scopeTx(ctx, opts, func(tx store.Store) error {
		again, err := planScope(ctx, tx, in)
		if err != nil {
			return err
		}
		if again.Digest != expectDigest {
			return errs.New(CodeScopeStale, scopeStaleMsg)
		}
		return mutateScope(ctx, tx, again, actor, s.now())
	})
	detail := map[string]any{
		"op": p.Change.Op, "change": p.Change, "digest": p.Digest, "affected": len(p.Gained) + len(p.Lost),
		"gained": gainedIDs(p), "lost": lostIDs(p), "closedSessions": opts.closed,
	}
	if err != nil {
		return ScopeResult{}, gr.Finish(ctx, err, detail)
	}
	if err := gr.Finish(ctx, nil, detail); err != nil {
		return ScopeResult{}, err
	}
	return ScopeResult{Plan: p, Closed: opts.closed}, nil
}

// SetAuthorized 显式授权或取消授权一台设备（§4.1）：ApplyScope 的资产版本。expectDigest 取自 PreviewScope。
func (s *Service) SetAuthorized(ctx context.Context, actor access.Actor, id string, authorized bool, expectDigest string) (Asset, error) {
	if _, err := s.ApplyScope(ctx, actor, ScopeChange{Op: OpAssetSet, AssetID: id, Authorized: authorized}, expectDigest); err != nil {
		return Asset{}, err
	}
	return s.Get(ctx, access.System, id)
}

// SetAuthorizedBatch 批量显式授权或取消授权多台设备（§4.1 / §5.4）：一次预览、一次两级原生确认、一个事务提交。
func (s *Service) SetAuthorizedBatch(ctx context.Context, actor access.Actor, ids []string, authorized bool, expectDigest string) (ScopeResult, error) {
	return s.ApplyScope(ctx, actor, ScopeChange{Op: OpAssetBatchSet, AssetIDs: ids, Authorized: authorized}, expectDigest)
}

// ListScopes 列出已打开的域、域统计、全部范围规则（含命中设备数）与按资产显式规则（只读）。
func (s *Service) ListScopes(ctx context.Context, actor access.Actor) (ScopeState, error) {
	if err := s.readCheck(ctx, actor, "查看授权范围规则", "View scope rules"); err != nil {
		return ScopeState{}, err
	}
	doms, err := s.st.Domains().List(ctx, store.DefaultProjectID)
	if err != nil {
		return ScopeState{}, err
	}
	names := make(map[string]string, len(doms))
	for _, d := range doms {
		names[d.ID] = d.Name
	}
	open, err := s.st.Scopes().ListDomainScopes(ctx, store.DefaultProjectID)
	if err != nil {
		return ScopeState{}, err
	}
	rules, err := s.st.Scopes().ListHostScopes(ctx, store.DefaultProjectID)
	if err != nil {
		return ScopeState{}, err
	}
	facts, err := s.st.Assets().ScopeFacts(ctx, store.DefaultProjectID)
	if err != nil {
		return ScopeState{}, err
	}
	gate := make(map[string]bool, len(open))
	out := ScopeState{
		OpenDomainIDs:  make([]string, 0, len(open)),
		Domains:        make([]ScopeDomainStat, 0, len(doms)),
		Rules:          []ScopeRule{},
		ExplicitAssets: []ScopeAssetRule{},
	}
	for _, o := range open {
		gate[o.DomainID] = true
		out.OpenDomainIDs = append(out.OpenDomainIDs, o.DomainID)
	}
	synced := make(map[string]int, len(doms))
	authed := make(map[string]int, len(doms))
	factsByID := make(map[string]store.ScopeFact, len(facts))
	activeFacts := make([]store.ScopeFact, 0, len(facts))
	for _, f := range facts {
		factsByID[f.ID] = f
		if f.DirState == store.DirStateDeleted {
			continue
		}
		activeFacts = append(activeFacts, f)
		if f.Source == store.AssetSourceLDAP && f.DomainID != "" {
			synced[f.DomainID]++
			if access.Decide(f, gate, rules).Authorized {
				authed[f.DomainID]++
			}
		}
	}
	for _, d := range doms {
		out.Domains = append(out.Domains, ScopeDomainStat{
			DomainID:        d.ID,
			DomainName:      d.Name,
			Open:            gate[d.ID],
			SyncedCount:     synced[d.ID],
			AuthorizedCount: authed[d.ID],
		})
	}
	for _, r := range rules {
		if r.Kind == store.ScopeKindAsset {
			f, ok := factsByID[r.AssetID]
			host := r.AssetID
			domName, ip, src := "", "", ""
			isAuth := false
			if ok {
				host, domName, ip, src = assetDisplayHost(f), f.DomainName, f.IP, f.Source
				if domName == "" && f.DomainID != "" {
					domName = names[f.DomainID]
				}
				isAuth = access.Decide(f, gate, rules).Authorized
			}
			out.ExplicitAssets = append(out.ExplicitAssets, ScopeAssetRule{
				RuleID: r.ID, AssetID: r.AssetID, Hostname: host, DomainName: domName, IP: ip,
				Effect: r.Effect, Source: src, Authorized: isAuth, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt,
			})
			continue
		}
		hits := 0
		for _, f := range activeFacts {
			if access.RuleMatches(f, r) {
				hits++
			}
		}
		out.Rules = append(out.Rules, ScopeRule{
			ID: r.ID, Kind: r.Kind, Effect: r.Effect, DomainID: r.DomainID,
			DomainName: names[r.DomainID], Pattern: r.Pattern, Note: r.Note,
			MatchedCount: hits, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt,
		})
	}
	sort.SliceStable(out.ExplicitAssets, func(i, j int) bool {
		a, b := out.ExplicitAssets[i], out.ExplicitAssets[j]
		if a.Effect != b.Effect {
			return a.Effect == store.ScopeAllow
		}
		if a.Hostname != b.Hostname {
			return a.Hostname < b.Hostname
		}
		return a.AssetID < b.AssetID
	})
	return out, nil
}

func assetDisplayHost(f store.ScopeFact) string {
	if f.Hostname != "" {
		return f.Hostname
	}
	if f.FQDN != "" {
		return f.FQDN
	}
	if f.IP != "" {
		return f.IP
	}
	return f.ID
}

// ScopeOf 返回一台设备的范围判定：为什么在范围内或不在（只读，实时判定，§2.4）。
func (s *Service) ScopeOf(ctx context.Context, actor access.Actor, id string) (ScopeVerdict, error) {
	if err := s.readCheck(ctx, actor, "查看设备授权判定", "View device authorization"); err != nil {
		return ScopeVerdict{}, err
	}
	f, err := s.st.Assets().ScopeFactOf(ctx, store.DefaultProjectID, id)
	if err != nil {
		return ScopeVerdict{}, notFound(err)
	}
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return ScopeVerdict{}, err
	}
	v := snap.Decide(f)
	out := ScopeVerdict{Authorized: v.Authorized, Reason: v.Reason, Excluded: v.Excluded}
	if v.Rule != nil {
		out.RuleID, out.RuleKind, out.RuleEffect, out.RulePattern = v.Rule.ID, v.Rule.Kind, v.Rule.Effect, v.Rule.Pattern
	}
	return out, nil
}

// planScope 校验变更、在内存里模拟它对全部设备的影响，并算出摘要（§4.2）。只读：预览、提交前检查与事务内复核
// 都走这里，所以同一变更在同一状态下得到同一摘要。
func planScope(ctx context.Context, st store.Store, in ScopeChange) (ScopePlan, error) {
	snap, err := access.LoadScopeSnapshot(ctx, st, store.DefaultProjectID)
	if err != nil {
		return ScopePlan{}, err
	}
	gate, rules := snap.Gate(), snap.Rules()
	c, dom, err := normalizeChange(ctx, st, in, gate, rules)
	if err != nil {
		return ScopePlan{}, err
	}
	p := ScopePlan{Change: c}
	if dom != nil {
		p.DomainName = dom.Name
	}

	// 在副本上施加变更，得到变更后的域门与规则；原快照不动。
	g2, r2 := copyGate(gate), append([]store.HostScope(nil), rules...)
	var targets []store.ScopeFact
	switch c.Op {
	case OpDomainOpen:
		g2[c.DomainID] = true
	case OpDomainClose:
		delete(g2, c.DomainID)
	case OpRuleAdd:
		r2 = append(r2, store.HostScope{Kind: c.Kind, Effect: c.Effect, DomainID: c.DomainID, Pattern: c.Pattern})
	case OpRuleDelete:
		r2 = dropRule(r2, c.RuleID)
	case OpAssetSet:
		f, err := st.Assets().ScopeFactOf(ctx, store.DefaultProjectID, c.AssetID)
		if err != nil {
			return ScopePlan{}, notFound(err)
		}
		targets = []store.ScopeFact{f}
		r2 = dropAssetRows(r2, c.AssetID, !c.Authorized)
		if c.Authorized {
			r2 = append(r2, store.HostScope{Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, AssetID: c.AssetID})
		} else if access.Decide(f, g2, r2).Authorized {
			// 显式允许删掉后设备仍被范围规则放行：补一条显式排除，否则「取消授权」成功返回却仍在线（§4.1）。
			p.WillDeny = true
			r2 = append(r2, store.HostScope{Kind: store.ScopeKindAsset, Effect: store.ScopeDeny, AssetID: c.AssetID})
		}
	case OpAssetBatchSet:
		targets = make([]store.ScopeFact, 0, len(c.AssetIDs))
		for _, id := range c.AssetIDs {
			f, err := st.Assets().ScopeFactOf(ctx, store.DefaultProjectID, id)
			if err != nil {
				return ScopePlan{}, notFound(err)
			}
			targets = append(targets, f)
			r2 = dropAssetRows(r2, id, !c.Authorized)
			if c.Authorized {
				r2 = append(r2, store.HostScope{Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, AssetID: id})
			} else if access.Decide(f, g2, r2).Authorized {
				p.WillDeny = true
				r2 = append(r2, store.HostScope{Kind: store.ScopeKindAsset, Effect: store.ScopeDeny, AssetID: id})
			}
		}
	}

	facts, err := st.Assets().ScopeFacts(ctx, store.DefaultProjectID)
	if err != nil {
		return ScopePlan{}, err
	}
	for _, f := range facts {
		before, after := snap.Decide(f), access.Decide(f, g2, r2)
		switch {
		case !before.Authorized && after.Authorized:
			p.Gained = append(p.Gained, scopeDevice(f, after))
		case before.Authorized && !after.Authorized:
			p.Lost = append(p.Lost, scopeDevice(f, after))
		}
	}
	if len(targets) > 0 && c.Authorized {
		var blockedCount int
		var firstHost, firstReason string
		for _, tf := range targets {
			if v := access.Decide(tf, g2, r2); !v.Authorized {
				blockedCount++
				if firstReason == "" {
					firstHost = assetDisplayHost(tf)
					firstReason = blockedBy(tf, v)
				}
			}
		}
		if blockedCount == 1 && len(targets) == 1 {
			p.Blocked = firstReason
		} else if blockedCount > 0 {
			p.Blocked = fmt.Sprintf("%d 台设备授权后仍不在范围内（例如 %s：%s）", blockedCount, firstHost, firstReason)
		}
	}
	sortDevices(p.Gained)
	sortDevices(p.Lost)
	p.Relax = relaxes(c)
	p.Risks, p.RisksEN = scopeRisks(p, dom)
	p.Digest = planDigest(c, p.Gained, p.Lost)
	return p, nil
}

// normalizeChange 校验并规范化请求。返回值中的域（若有）供摘要与风险说明使用。rules 是变更前的规则快照。
func normalizeChange(ctx context.Context, st store.Store, in ScopeChange, gate map[string]bool, rules []store.HostScope) (ScopeChange, *store.Domain, error) {
	c := ScopeChange{Op: in.Op, Note: strings.TrimSpace(in.Note)}
	switch in.Op {
	case OpDomainOpen, OpDomainClose:
		if in.DomainID == "" {
			return c, nil, errs.New(errs.CodeInvalidArgument, "缺少域")
		}
		d, err := scopeDomain(ctx, st, in.DomainID)
		if err != nil {
			return c, nil, err
		}
		c.DomainID = d.ID
		if in.Op == OpDomainOpen && gate[d.ID] {
			return c, nil, errs.New(errs.CodeConflict, "该域已打开范围")
		}
		if in.Op == OpDomainClose && !gate[d.ID] {
			return c, nil, errs.New(errs.CodeNotFound, "该域没有打开的范围")
		}
		return c, &d, nil

	case OpRuleAdd:
		if in.Effect != store.ScopeAllow && in.Effect != store.ScopeDeny {
			return c, nil, errs.New(errs.CodeInvalidArgument, "规则效果只能是放行或排除")
		}
		c.Kind, c.Effect = in.Kind, in.Effect
		var dom *store.Domain
		if in.DomainID != "" {
			d, err := scopeDomain(ctx, st, in.DomainID)
			if err != nil {
				return c, nil, err
			}
			dom, c.DomainID = &d, d.ID
		}
		if in.Kind == store.ScopeKindOU && dom == nil {
			return c, nil, errs.New(errs.CodeInvalidArgument, "OU 规则需要指定域")
		}
		pat, err := normalizePattern(in.Kind, in.Pattern, dom)
		if err != nil {
			return c, nil, err
		}
		c.Pattern = pat
		for _, r := range rules {
			if r.Kind == c.Kind && r.Effect == c.Effect && r.DomainID == c.DomainID && r.Pattern == c.Pattern {
				return c, nil, errs.New(errs.CodeConflict, "同样的范围规则已存在")
			}
		}
		return c, dom, nil

	case OpRuleDelete:
		for _, r := range rules {
			if r.ID != in.RuleID {
				continue
			}
			if r.Kind == store.ScopeKindAsset {
				return c, nil, errs.New(errs.CodeInvalidArgument, "设备的显式授权请用授权操作")
			}
			c.RuleID, c.Kind, c.Effect, c.DomainID, c.Pattern = r.ID, r.Kind, r.Effect, r.DomainID, r.Pattern
			return c, nil, nil
		}
		return c, nil, errs.New(errs.CodeNotFound, "规则不存在")

	case OpAssetSet:
		if in.AssetID == "" {
			return c, nil, errs.New(errs.CodeInvalidArgument, "缺少资产")
		}
		c.AssetID, c.Authorized = in.AssetID, in.Authorized
		return c, nil, nil

	case OpAssetBatchSet:
		seen := make(map[string]bool, len(in.AssetIDs))
		ids := make([]string, 0, len(in.AssetIDs))
		for _, raw := range in.AssetIDs {
			id := strings.TrimSpace(raw)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			return c, nil, errs.New(errs.CodeInvalidArgument, "请至少选择一台资产")
		}
		sort.Strings(ids)
		c.AssetIDs, c.Authorized = ids, in.Authorized
		return c, nil, nil
	}
	return c, nil, errs.New(errs.CodeInvalidArgument, "未知的范围操作")
}

// normalizePattern 按规则类型规范化模式。OU 必须落在域的 naming_contexts 之内（plan §2.3）。
func normalizePattern(kind, pattern string, dom *store.Domain) (string, error) {
	switch kind {
	case store.ScopeKindOU:
		dn, err := access.NormalizeOU(pattern)
		if err != nil {
			return "", errs.Wrap(errs.CodeInvalidArgument, "OU 格式无效", err)
		}
		if !inNamingContexts(dn, dom) {
			return "", errs.New(errs.CodeInvalidArgument, "OU 不在该域的 naming_contexts 内")
		}
		return dn, nil
	case store.ScopeKindHostname:
		p, err := access.NormalizeHostPattern(pattern)
		if err != nil {
			return "", errs.Wrap(errs.CodeInvalidArgument, "范围规则的模式无效", err)
		}
		return p, nil
	case store.ScopeKindCIDR:
		p, err := access.NormalizeCIDR(pattern)
		if err != nil {
			return "", errs.Wrap(errs.CodeInvalidArgument, "范围规则的模式无效", err)
		}
		return p, nil
	}
	return "", errs.New(errs.CodeInvalidArgument, "不支持的规则类型（设备授权请用授权操作）")
}

// inNamingContexts 报告 DN 是否等于或位于域的某个 naming context（含 BaseDN）之下。
func inNamingContexts(dn string, d *store.Domain) bool {
	for _, base := range append([]string{d.BaseDN}, d.NamingContexts...) {
		if base != "" && (ldapx.SameDN(dn, base) || ldapx.UnderDN(dn, base)) {
			return true
		}
	}
	return false
}

// mutateScope 在事务里写入一次已核对的变更。
func mutateScope(ctx context.Context, tx store.Store, p ScopePlan, actor access.Actor, now time.Time) error {
	c, sc := p.Change, tx.Scopes()
	switch c.Op {
	case OpDomainOpen:
		return scopeWriteErr(sc.PutDomainScope(ctx, store.DomainScope{ProjectID: store.DefaultProjectID,
			DomainID: c.DomainID, CreatedBy: string(actor), CreatedAt: now}), "该域已打开范围", "")
	case OpDomainClose:
		return scopeWriteErr(sc.DeleteDomainScope(ctx, store.DefaultProjectID, c.DomainID), "", "该域没有打开的范围")
	case OpRuleAdd:
		return scopeWriteErr(sc.CreateHostScope(ctx, store.HostScope{ID: store.NewID(), ProjectID: store.DefaultProjectID,
			Kind: c.Kind, Effect: c.Effect, DomainID: c.DomainID, Pattern: c.Pattern, Note: c.Note,
			CreatedBy: string(actor), CreatedAt: now}), "同样的范围规则已存在", "")
	case OpRuleDelete:
		return scopeWriteErr(sc.DeleteHostScope(ctx, store.DefaultProjectID, c.RuleID), "", "规则不存在")
	case OpAssetSet:
		// 授权：去掉该设备所有显式行，再写一条 allow。取消：只去掉 allow；仍被放行则补 deny。
		if err := deleteAssetRows(ctx, tx, c.AssetID, !c.Authorized); err != nil {
			return err
		}
		if c.Authorized {
			return sc.CreateHostScope(ctx, store.HostScope{ID: store.NewID(), ProjectID: store.DefaultProjectID,
				Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, AssetID: c.AssetID, CreatedBy: string(actor), CreatedAt: now})
		}
		if p.WillDeny {
			return sc.CreateHostScope(ctx, store.HostScope{ID: store.NewID(), ProjectID: store.DefaultProjectID,
				Kind: store.ScopeKindAsset, Effect: store.ScopeDeny, AssetID: c.AssetID, CreatedBy: string(actor), CreatedAt: now})
		}
		return nil
	case OpAssetBatchSet:
		for _, id := range c.AssetIDs {
			if err := deleteAssetRows(ctx, tx, id, !c.Authorized); err != nil {
				return err
			}
			if c.Authorized {
				if err := sc.CreateHostScope(ctx, store.HostScope{ID: store.NewID(), ProjectID: store.DefaultProjectID,
					Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, AssetID: id, CreatedBy: string(actor), CreatedAt: now}); err != nil {
					return err
				}
			}
		}
		if !c.Authorized && p.WillDeny {
			snap, err := access.LoadScopeSnapshot(ctx, tx, store.DefaultProjectID)
			if err != nil {
				return err
			}
			for _, id := range c.AssetIDs {
				f, err := tx.Assets().ScopeFactOf(ctx, store.DefaultProjectID, id)
				if err != nil {
					return notFound(err)
				}
				if snap.Decide(f).Authorized {
					if err := sc.CreateHostScope(ctx, store.HostScope{ID: store.NewID(), ProjectID: store.DefaultProjectID,
						Kind: store.ScopeKindAsset, Effect: store.ScopeDeny, AssetID: id, CreatedBy: string(actor), CreatedAt: now}); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	return errs.New(errs.CodeInvalidArgument, "未知的范围操作")
}

// scopeWriteErr 把存储层的唯一约束与不存在映射为可读错误；空消息表示该情况不适用。
func scopeWriteErr(err error, conflict, missing string) error {
	switch {
	case err == nil:
		return nil
	case conflict != "" && errors.Is(err, store.ErrConflict):
		return errs.New(errs.CodeConflict, conflict)
	case missing != "" && errors.Is(err, store.ErrNotFound):
		return errs.New(errs.CodeNotFound, missing)
	}
	return err
}

// scopeDomain 读取域；不存在时给出可读错误。
func scopeDomain(ctx context.Context, st store.Store, id string) (store.Domain, error) {
	d, err := st.Domains().Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.Domain{}, errs.New(errs.CodeNotFound, "域不存在")
	}
	return d, err
}

// relaxes 报告变更是否放宽范围（需要 asset.authorize 与两级确认）。
func relaxes(c ScopeChange) bool {
	switch c.Op {
	case OpDomainOpen:
		return true
	case OpRuleAdd:
		return c.Effect == store.ScopeAllow
	case OpRuleDelete:
		return c.Effect == store.ScopeDeny
	case OpAssetSet, OpAssetBatchSet:
		return c.Authorized
	}
	return false
}

// scopeDevice 把一台设备的判定转成预览展示字段。v 是变更后的判定。
func scopeDevice(f store.ScopeFact, v access.Verdict) ScopeDevice {
	d := ScopeDevice{ID: f.ID, Hostname: f.Hostname, Domain: f.DomainName, IP: f.IP, IsDC: f.DirIsDC,
		Enabled: f.DirEnabled, Source: f.Source}
	if f.Source == store.AssetSourceManual {
		d.Enabled = true
	}
	if d.Hostname == "" {
		d.Hostname = f.FQDN
	}
	if d.Hostname == "" {
		d.Hostname = f.IP
	}
	if f.DN != "" {
		d.OU, _ = ldapx.ParentDN(f.DN)
	}
	if v.Authorized {
		switch {
		case v.Rule == nil:
		case v.Rule.Kind == store.ScopeKindAsset:
			d.Via = "asset"
		case v.Rule.DomainID == "":
			d.Via = "project_rule"
		default:
			d.Via = "domain_rule"
		}
		return d
	}
	d.Reason = v.Reason
	if v.Excluded {
		d.Reason = "被排除规则拦住"
	}
	return d
}

// blockedBy 给出「显式授权后仍不在范围内」的原因（§4.1：预览即展示，不进入确认框）。
func blockedBy(f store.ScopeFact, v access.Verdict) string {
	switch {
	case f.DirState == store.DirStateDeleted:
		return "设备在目录中已删除"
	case v.Excluded:
		return "设备被排除规则拦住，先删除该排除规则"
	case v.Reason == access.ReasonDomainOut:
		return "设备所在域尚未开放范围，先打开该域"
	}
	return "设备没有可放行的规则，先添加放行规则"
}

// scopeRisks 生成确认框里的风险行（中英成对）。只对放宽的变更有意义。
func scopeRisks(p ScopePlan, dom *store.Domain) ([]string, []string) {
	if !p.Relax {
		return nil, nil
	}
	zh := []string{"授权后可对这些设备探测、建立远程会话并执行命令"}
	en := []string{"Once authorized, these devices can be probed, have remote sessions opened, and run commands"}
	add := func(z, e string) {
		zh, en = append(zh, z), append(en, e)
	}
	var dcs, viaProject, disabled int
	for _, d := range p.Gained {
		if d.IsDC {
			dcs++
		}
		if d.Via == "project_rule" {
			viaProject++
		}
		if d.Source == store.AssetSourceLDAP && !d.Enabled {
			disabled++
		}
	}
	if dcs > 0 {
		add(fmt.Sprintf("包含 %d 台域控制器", dcs), fmt.Sprintf("Includes %d domain controller(s)", dcs))
	}
	if viaProject > 0 {
		add(fmt.Sprintf("%d 台设备由项目级规则自动放行", viaProject),
			fmt.Sprintf("%d device(s) are auto-opened by a project-level rule", viaProject))
	}
	if disabled > 0 {
		add(fmt.Sprintf("%d 台是已禁用的计算机账户", disabled), fmt.Sprintf("%d disabled computer account(s)", disabled))
	}
	c := p.Change
	switch c.Op {
	case OpDomainOpen:
		add("打开该域后，匹配规则的目录设备（包括之后同步进来的）都会被放行",
			"Opening this domain also opens matching directory devices, including ones synced later")
	case OpRuleAdd:
		add("该规则也会自动放行之后同步到的匹配设备", "This rule also opens matching devices synced later")
		if c.Kind == store.ScopeKindOU && dom != nil && ldapx.SameDN(c.Pattern, dom.BaseDN) {
			add("规则覆盖整个域（域根 DN）", "The rule covers the whole domain (domain-root DN)")
		}
		if pf, err := netip.ParsePrefix(c.Pattern); c.Kind == store.ScopeKindCIDR && err == nil && pf.Addr().Is4() && pf.Bits() < 16 {
			add("网段过宽（前缀短于 /16）", "The network range is too broad (prefix shorter than /16)")
		}
		if c.Kind == store.ScopeKindHostname && literalCount(c.Pattern) < 3 {
			add("主机名模式过于宽泛（字面字符少于 3 个）", "The hostname pattern is too broad (fewer than 3 literal characters)")
		}
	}
	return zh, en
}

// literalCount 统计模式里的字面字母与数字（已规范化为小写 ASCII）。
func literalCount(p string) int {
	n := 0
	for _, r := range p {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			n++
		}
	}
	return n
}

// summarize 给出确认框的标题（中英）。
func summarize(p ScopePlan) (string, string) {
	c := p.Change
	switch c.Op {
	case OpDomainOpen:
		return "打开域范围：" + p.DomainName, "Open domain scope: " + p.DomainName
	case OpDomainClose:
		return "关闭域范围：" + p.DomainName, "Close domain scope: " + p.DomainName
	case OpRuleAdd:
		if c.Effect == store.ScopeAllow {
			return "添加放行规则：" + c.Pattern, "Add allow rule: " + c.Pattern
		}
		return "添加排除规则：" + c.Pattern, "Add deny rule: " + c.Pattern
	case OpRuleDelete:
		if c.Effect == store.ScopeAllow {
			return "删除放行规则：" + c.Pattern, "Remove allow rule: " + c.Pattern
		}
		return "删除排除规则：" + c.Pattern, "Remove deny rule: " + c.Pattern
	case OpAssetBatchSet:
		if c.Authorized {
			return "批量授权设备", "Authorize devices"
		}
		return "批量取消授权设备", "Deauthorize devices"
	}
	if c.Authorized {
		return "授权设备", "Authorize device"
	}
	return "取消授权设备", "Deauthorize device"
}

// sortDevices 让 DC 排在前面，其余按主机名、ID 排序，便于确认框里先看到最敏感的设备。
func sortDevices(ds []ScopeDevice) {
	sort.SliceStable(ds, func(i, j int) bool {
		a, b := ds[i], ds[j]
		if a.IsDC != b.IsDC {
			return a.IsDC
		}
		if a.Hostname != b.Hostname {
			return a.Hostname < b.Hostname
		}
		return a.ID < b.ID
	})
}

// deviceIDs 返回设备 ID 的排序副本（非 nil）。
func deviceIDs(ds []ScopeDevice) []string {
	ids := make([]string, 0, len(ds))
	for _, d := range ds {
		ids = append(ids, d.ID)
	}
	sort.Strings(ids)
	return ids
}

func gainedIDs(p ScopePlan) []string { return deviceIDs(p.Gained) }
func lostIDs(p ScopePlan) []string   { return deviceIDs(p.Lost) }

func changedIDs(p ScopePlan) []string {
	return append(gainedIDs(p), lostIDs(p)...)
}

// planDigest 是变更定义加上受影响设备 ID 的 SHA-256（§4.2）。备注不参与摘要：它不改变任何判定。
func planDigest(c ScopeChange, gained, lost []ScopeDevice) string {
	c.Note = ""
	// 结构体字段固定、切片已排序，Marshal 结果确定；字段都是字符串、布尔与切片，不会失败。
	body, _ := json.Marshal(struct {
		Change ScopeChange `json:"change"`
		Gained []string    `json:"gained"`
		Lost   []string    `json:"lost"`
	}{c, deviceIDs(gained), deviceIDs(lost)})
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// dropRule 返回去掉指定 ID 规则后的副本。
func dropRule(rules []store.HostScope, id string) []store.HostScope {
	out := make([]store.HostScope, 0, len(rules))
	for _, r := range rules {
		if r.ID != id {
			out = append(out, r)
		}
	}
	return out
}

// dropAssetRows 返回去掉某台资产显式行后的副本。allowOnly 为真时只去掉 allow。
func dropAssetRows(rules []store.HostScope, assetID string, allowOnly bool) []store.HostScope {
	out := make([]store.HostScope, 0, len(rules))
	for _, r := range rules {
		if r.Kind == store.ScopeKindAsset && r.AssetID == assetID && (!allowOnly || r.Effect == store.ScopeAllow) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func copyGate(g map[string]bool) map[string]bool {
	out := make(map[string]bool, len(g))
	for k, v := range g {
		out[k] = v
	}
	return out
}
