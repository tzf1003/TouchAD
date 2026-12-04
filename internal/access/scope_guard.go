package access

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/store"
)

// CodeOutOfScope 表示远程动作的目标资产不在授权清单内（§3.2）。
const CodeOutOfScope = "access.out_of_scope"

// judgeAsset 按台账现状判定一台资产（§2.2）。资产不存在视为未授权（fail closed）。
// host 是拨号名字（§2.5）：目录设备补上所属域的 DNS 名。
func (g *Guard) judgeAsset(ctx context.Context, projectID, assetID string) (Verdict, store.ScopeFact, string, error) {
	f, err := g.st.Assets().ScopeFactOf(ctx, projectID, assetID)
	if errors.Is(err, store.ErrNotFound) {
		return Verdict{Reason: ReasonUnauthorized}, store.ScopeFact{}, "", nil
	}
	if err != nil {
		return Verdict{}, store.ScopeFact{}, "", err
	}
	v, err := FactVerdict(ctx, g.st, projectID, f)
	if err != nil {
		return Verdict{}, f, "", err
	}
	dns := ""
	if f.Source == store.AssetSourceLDAP && f.DomainID != "" {
		d, err := g.st.Domains().Get(ctx, f.DomainID)
		switch {
		case err == nil:
			dns = d.DNSName
		case !errors.Is(err, store.ErrNotFound):
			return Verdict{}, f, "", err
		}
	}
	return v, f, DialName(f, dns), nil
}

// denyDial 记录结果并返回拒绝（与 AuthorizeDomainDial 的拒绝路径一致）。
// 允许时不写审计的动作（asset.probe_scheduled）在拨号阶段被拒绝，也必须留下拒绝记录（§3.1「拒绝一律写审计」）：
// 这时没有判定记录可以续写，所以补写一条拒绝的判定记录，不再写结果记录。
func (gr *Grant) denyDial(ctx context.Context, code, reason string) error {
	denied := &DeniedError{Action: gr.req.Action, Code: code, Reason: reason}
	if gr.audited {
		return gr.Finish(ctx, denied, nil)
	}
	gr.audited = true
	gr.finished.Store(true)
	gr.once.Do(func() {}) // 之后的 Finish（调用方的收尾）不得再写结果记录：拒绝记录已经是这次的全部审计
	if _, err := gr.g.rec.Append(ctx, gr.entry(store.PhaseDecision, store.ResultDenied, map[string]any{"code": code, "reason": reason})); err != nil {
		return fmt.Errorf("access: 拒绝记录写入审计失败: %w", err)
	}
	return denied
}

// AuthorizeDial 给出远程 Grant 的拨号地址（§2.5、§3.3）。地址只来自台账与解析，调用方不能传入。
// 手工设备登记了 IP 时以登记的 IP 为准（解析成功却不含它则拒绝）；目录设备取解析结果。
// 每个候选地址都按它自己重新判定：被 IP 规则排除，或同一地址属于一台已排除的设备，都不放行（§7.5）。
func (g *Guard) AuthorizeDial(ctx context.Context, gr *Grant) ([]dialaddr.Addr, error) {
	spec, ok := g.actions[gr.req.Action]
	if gr.g != g || !ok || !spec.Remote || gr.dialHost == "" {
		return nil, gr.denyDial(ctx, CodeDialNotPermitted, "该操作不允许远程拨号")
	}
	v, f, host, err := g.judgeAsset(ctx, gr.req.ProjectID, gr.req.TargetID)
	if err != nil {
		return nil, gr.denyDial(ctx, CodeOutOfScope, "读取授权清单失败，操作未执行")
	}
	if !v.Authorized {
		return nil, gr.denyDial(ctx, CodeOutOfScope, v.Reason)
	}
	resolved, rerr := resolveAddrs(ctx, g.getResolver(), host)
	var cands []dialaddr.Addr
	if f.Source == store.AssetSourceManual && f.IP != "" {
		ledger, perr := netip.ParseAddr(f.IP)
		if perr != nil {
			return nil, gr.denyDial(ctx, CodeDialUnavailable, "登记的 IP 无效")
		}
		if rerr == nil && !hasAddr(resolved, ledger) {
			return nil, gr.denyDial(ctx, CodeOutOfScope, ReasonAddrMismatch+"：解析结果与登记的 IP 不一致")
		}
		cands = []dialaddr.Addr{dialaddr.Authorized(ledger)}
	} else {
		if rerr != nil {
			return nil, gr.denyDial(ctx, CodeDialUnavailable, rerr.Error())
		}
		cands = resolved
	}
	gate, rules, err := loadScopeState(ctx, g.st, gr.req.ProjectID)
	if err != nil {
		return nil, gr.denyDial(ctx, CodeOutOfScope, "读取授权清单失败，操作未执行")
	}
	var pass []dialaddr.Addr
	for _, a := range cands {
		if !a.Valid() {
			continue
		}
		probe := f
		probe.IP = a.IP().String()
		if Decide(probe, gate, rules).Authorized {
			pass = append(pass, a)
		}
	}
	if len(pass) > 0 {
		facts, err := g.st.Assets().ScopeFacts(ctx, gr.req.ProjectID)
		if err != nil {
			return nil, gr.denyDial(ctx, CodeOutOfScope, "读取授权清单失败，操作未执行")
		}
		kept := pass[:0]
		for _, a := range pass {
			if !sharedWithExcluded(facts, f.ID, a.IP(), gate, rules) {
				kept = append(kept, a)
			}
		}
		pass = kept
	}
	if len(pass) == 0 {
		return nil, gr.denyDial(ctx, CodeOutOfScope, ReasonAddrMismatch+"：没有在范围内的地址")
	}
	return pass, nil
}

// KDCRealm 是一个 Kerberos realm 及其 KDC（T17：范围 = 资产所在域 ∪ 凭据 realm 所在域）。
// Home 标记资产所在域（第一项）；DNSName 是该域的 DNS 名，只用于生成 [domain_realm]（资产 SPN 映射到资产域 realm）。
// KDCs 来自域配置；域里没有配置 KDC 时由 Guard 经 SRV 发现（_kerberos._tcp.<realm>，plan §2.5 / §3.3）。
type KDCRealm struct {
	Realm   string
	DNSName string
	Home    bool
	KDCs    []DialTarget
}

// AuthorizeKDC 给出远程 Kerberos 认证允许使用的 KDC（T17）。只包括资产所在域与凭据 realm 所在域，且两者都须已打开范围；
// 其余 realm 不返回，kerb 层对未列出的 realm 取票据直接报错。手工设备不走 Kerberos（P3）。
func (g *Guard) AuthorizeKDC(ctx context.Context, gr *Grant, credentialRealm string) ([]KDCRealm, error) {
	spec, ok := g.actions[gr.req.Action]
	if gr.g != g || !ok || !spec.Remote || gr.dialHost == "" {
		return nil, gr.denyDial(ctx, CodeDialNotPermitted, "该操作不允许远程拨号")
	}
	v, f, _, err := g.judgeAsset(ctx, gr.req.ProjectID, gr.req.TargetID)
	if err != nil {
		return nil, gr.denyDial(ctx, CodeOutOfScope, "读取授权清单失败，操作未执行")
	}
	if !v.Authorized {
		return nil, gr.denyDial(ctx, CodeOutOfScope, v.Reason)
	}
	if f.Source != store.AssetSourceLDAP || f.DomainID == "" {
		return nil, gr.denyDial(ctx, CodeDialNotPermitted, "手工设备不使用 Kerberos")
	}
	home, err := g.st.Domains().Get(ctx, f.DomainID)
	if err != nil {
		return nil, gr.denyDial(ctx, CodeDialUnavailable, "资产所在域不存在")
	}
	if home.Realm == "" || home.DNSName == "" {
		return nil, gr.denyDial(ctx, CodeDialUnavailable, "资产所在域没有配置 Kerberos realm 或 DNS 名")
	}
	list := []store.Domain{home}
	if credentialRealm != "" && !strings.EqualFold(credentialRealm, home.Realm) {
		gate, _, err := loadScopeState(ctx, g.st, gr.req.ProjectID)
		if err != nil {
			return nil, gr.denyDial(ctx, CodeOutOfScope, "读取授权清单失败，操作未执行")
		}
		doms, err := g.st.Domains().List(ctx, gr.req.ProjectID)
		if err != nil {
			return nil, gr.denyDial(ctx, CodeDialUnavailable, "读取域配置失败")
		}
		var match []store.Domain
		for _, d := range doms {
			if strings.EqualFold(d.Realm, credentialRealm) {
				match = append(match, d)
			}
		}
		if len(match) != 1 || !gate[match[0].ID] {
			return nil, gr.denyDial(ctx, CodeOutOfScope, "凭据 realm "+credentialRealm+" 没有已打开范围的域")
		}
		list = append(list, match[0])
	}
	r := g.getResolver()
	out := make([]KDCRealm, 0, len(list))
	for i, d := range list {
		// 没配置 KDC 时 resolveKDCs 经 SRV 发现（_kerberos._tcp.<realm>）；配置了则逐个解析。
		kr := KDCRealm{Realm: d.Realm, DNSName: d.DNSName, Home: i == 0, KDCs: resolveKDCs(ctx, r, d.Realm, d.KDCs)}
		out = append(out, kr)
	}
	return out, nil
}

// StillInScope 复核一台资产是否仍在授权清单内（远程会话的保留检查，§3.5）。不写审计；不在范围内时返回 *DeniedError（CodeOutOfScope）。
func (g *Guard) StillInScope(ctx context.Context, projectID, assetID string) error {
	v, _, _, err := g.judgeAsset(ctx, projectID, assetID)
	if err != nil {
		return err
	}
	if !v.Authorized {
		return &DeniedError{Code: CodeOutOfScope, Reason: v.Reason}
	}
	return nil
}

// PartitionInScope 一次判定一组资产，分成仍在范围内与已移出范围（含已不存在）两组。不写审计。
func (g *Guard) PartitionInScope(ctx context.Context, projectID string, assetIDs []string) (in, out []string, err error) {
	facts, err := g.st.Assets().ScopeFacts(ctx, projectID)
	if err != nil {
		return nil, nil, err
	}
	gate, rules, err := loadScopeState(ctx, g.st, projectID)
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]store.ScopeFact, len(facts))
	for _, f := range facts {
		byID[f.ID] = f
	}
	for _, id := range assetIDs {
		if f, ok := byID[id]; ok && Decide(f, gate, rules).Authorized {
			in = append(in, id)
		} else {
			out = append(out, id)
		}
	}
	return in, out, nil
}

func hasAddr(list []dialaddr.Addr, ip netip.Addr) bool {
	for _, a := range list {
		if a.IP() == ip {
			return true
		}
	}
	return false
}

// sharedWithExcluded 报告地址 ip 是否属于另一台已被排除的设备（§7.5）：那台设备的 IP 与 ip 相同且判定为排除。
func sharedWithExcluded(facts []store.ScopeFact, self string, ip netip.Addr, gate map[string]bool, rules []store.HostScope) bool {
	for _, o := range facts {
		if o.ID == self || o.IP == "" {
			continue
		}
		if oip, err := netip.ParseAddr(o.IP); err != nil || oip != ip {
			continue
		}
		if Decide(o, gate, rules).Excluded {
			return true
		}
	}
	return false
}
