package directory

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// 组策略（只读）。数据全部来自目录：CN=Policies,CN=System 下的 groupPolicyContainer、域根/OU/站点上的 gPLink 与 gPOptions、
// CN=SOM,CN=WMIPolicy,CN=System 下的 WMI 过滤器。不读 SYSVOL（GPT.INI 与策略文件），所以版本号以目录为准，也不展示策略内容。

// MaxGPOs 与 MaxGPOTargets 是一次读取最多返回的 GPO 与带链接容器数。
const (
	MaxGPOs       = 5000
	MaxGPOTargets = 5000
)

var gpLinkRE = regexp.MustCompile(`(?i)\[LDAP://([^;\]]*);(\d+)\]`)
var gpoGUIDRE = regexp.MustCompile(`(?i)^cn=(\{[0-9a-f-]{36}\}),cn=policies,cn=system,(.+)$`)
var wqlFilterRE = regexp.MustCompile(`\{[0-9A-Fa-f-]{36}\}`)

type rawLink struct {
	gpoID    string
	domainDN string // GPO 所在域的 DN（链接里 cn=policies,cn=system, 之后的部分）；GUID 无法识别时为空
	disabled bool
	enforced bool
}

// parseGPLink 解析 gPLink：`[LDAP://cn={GUID},cn=policies,cn=system,DC=…;选项]…`。选项位 0=已禁用，位 1=强制。
// 字符串里靠前的链接优先级更低（Windows 把新链接追加在末尾，组策略管理控制台的「链接顺序」1 对应最后一项），
// 返回按字符串顺序，调用方换算 Order。无法识别的片段（不是本域的 GPO DN）按 gpoID 为空返回，显示为悬空链接。
func parseGPLink(v string) []rawLink {
	var out []rawLink
	for _, m := range gpLinkRE.FindAllStringSubmatch(v, -1) {
		opt := atoi(m[2])
		id, dom := "", ""
		if g := gpoGUIDRE.FindStringSubmatch(m[1]); g != nil {
			id, dom = strings.ToUpper(g[1]), g[2]
		}
		out = append(out, rawLink{gpoID: id, domainDN: dom, disabled: opt&1 != 0, enforced: opt&2 != 0})
	}
	return out
}

// parseWQLFilter 取 gPCWQLFilter（`[域;{GUID};标志]`）里的过滤器 GUID。
func parseWQLFilter(v string) string {
	return strings.ToUpper(wqlFilterRE.FindString(v))
}

// sameDN 比较两个 DN 是否相同（忽略大小写与逗号两侧空白；本视图里的域 DN 都是 DC= 组件，足够）。
func sameDN(a, b string) bool {
	norm := func(v string) string {
		parts := strings.Split(v, ",")
		for i := range parts {
			parts[i] = strings.ToLower(strings.TrimSpace(parts[i]))
		}
		return strings.Join(parts, ",")
	}
	return norm(a) == norm(b)
}

func targetKind(classes []string) string {
	for _, c := range classes {
		switch strings.ToLower(c) {
		case "domaindns":
			return "domain"
		case "organizationalunit":
			return "ou"
		case "site":
			return "site"
		}
	}
	return "other"
}

// GPOs 返回组策略的只读视图：全部 GPO（含版本、启用状态、WMI 过滤器、被链接到哪里）与带链接的容器（含继承阻止与链接顺序）。动作 directory.read。
func (s *Service) GPOs(ctx context.Context, actor access.Actor, domainID string) (GPOResult, error) {
	if domainID == "" {
		return GPOResult{}, errs.New(errs.CodeInvalidArgument, "缺少域")
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActDirectoryRead, domainID, "读取组策略", "Read group policies", "", nil))
	if err != nil {
		return GPOResult{}, err
	}
	var out GPOResult
	err = s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		r, e := s.readGPOs(ctx, c, domainID)
		if e != nil {
			return e
		}
		out = r
		return nil
	})
	return out, gr.Finish(ctx, err, map[string]any{"gpos": len(out.GPOs), "targets": len(out.Targets)})
}

func (s *Service) readGPOs(ctx context.Context, c ldapx.Conn, domainID string) (GPOResult, error) {
	root := s.rootOf(domainID)
	base := root.DefaultNamingContext
	if base == "" {
		return GPOResult{}, errs.New(errs.CodeInvalidArgument, "无法确定域的默认命名上下文")
	}
	res := GPOResult{GPOs: []GPO{}, Targets: []GPOTarget{}}
	ents, err := searchAll(ctx, c, ldapx.SearchRequest{BaseDN: "CN=Policies,CN=System," + base, Scope: ldapx.ScopeOne, Filter: "(objectClass=groupPolicyContainer)",
		Attributes: []string{"name", "displayName", "versionNumber", "flags", "gPCFileSysPath", "gPCFunctionalityVersion", "gPCWQLFilter", "whenCreated", "whenChanged"}, TimeLimit: searchTimeLimit}, MaxGPOs+1)
	if err != nil {
		if ldapx.ResultKind(err) == "no_such_object" {
			res.Warnings = append(res.Warnings, "目录里没有 CN=Policies,CN=System 容器")
		} else {
			return GPOResult{}, err
		}
	}
	if len(ents) > MaxGPOs {
		ents, res.Truncated = ents[:MaxGPOs], true
	}
	// WMI 过滤器：一次读完容器（通常只有几十个）；容器不存在或读不到不影响 GPO 列表。
	wmi := map[string]WMIFilter{}
	wents, werr := searchAll(ctx, c, ldapx.SearchRequest{BaseDN: "CN=SOM,CN=WMIPolicy,CN=System," + base, Scope: ldapx.ScopeOne, Filter: "(objectClass=msWMI-Som)",
		Attributes: []string{"msWMI-ID", "msWMI-Name", "msWMI-Parm1", "msWMI-Parm2"}, TimeLimit: searchTimeLimit}, 5000)
	switch {
	case werr == nil:
	case ldapx.IsConnError(werr) || ctx.Err() != nil:
		return GPOResult{}, werr
	case ldapx.ResultKind(werr) == "no_such_object":
	default:
		res.Warnings = append(res.Warnings, "WMI 过滤器读取失败，已省略其名称与查询")
	}
	for _, w := range wents {
		id := strings.ToUpper(first(w, "msWMI-ID"))
		if id == "" {
			id = strings.ToUpper(wqlFilterRE.FindString(w.DN))
		}
		wmi[id] = WMIFilter{ID: id, Name: first(w, "msWMI-Name"), Description: first(w, "msWMI-Parm1"), Query: first(w, "msWMI-Parm2"), Found: true}
	}
	byID := map[string]int{}
	for _, e := range ents {
		id := strings.ToUpper(first(e, "name"))
		g := GPO{DN: e.DN, ID: id, DisplayName: first(e, "displayName"), FileSysPath: first(e, "gPCFileSysPath"), Links: []GPOLinkRef{},
			FunctionalityVersion: atoi(first(e, "gPCFunctionalityVersion")), Flags: atoi(first(e, "flags")), VersionNumber: int64(atoi(first(e, "versionNumber")))}
		g.UserVersion, g.ComputerVersion = int(g.VersionNumber>>16)&0xFFFF, int(g.VersionNumber)&0xFFFF
		g.ComputerEnabled, g.UserEnabled = g.Flags&2 == 0, g.Flags&1 == 0
		if g.DisplayName == "" {
			g.DisplayName = id
		}
		if f := parseWQLFilter(first(e, "gPCWQLFilter")); f != "" {
			wf, ok := wmi[f]
			if !ok {
				wf = WMIFilter{ID: f}
			}
			g.WMIFilter = &wf
		}
		g.Created, g.Changed = genTime(first(e, "whenCreated")), genTime(first(e, "whenChanged"))
		byID[id] = len(res.GPOs)
		res.GPOs = append(res.GPOs, g)
	}
	// 链接：域根与全部 OU；站点在配置分区。
	scan := func(b string) error {
		ts, e := searchAll(ctx, c, ldapx.SearchRequest{BaseDN: b, Scope: ldapx.ScopeSub, Filter: "(|(gPLink=*)(gPOptions=1))",
			Attributes: []string{"name", "gPLink", "gPOptions", "objectClass"}, TimeLimit: searchTimeLimit}, MaxGPOTargets+1)
		if e != nil {
			if ldapx.ResultKind(e) == "no_such_object" {
				return nil
			}
			return e
		}
		for _, t := range ts {
			if len(res.Targets) >= MaxGPOTargets {
				res.Truncated = true
				break
			}
			links := parseGPLink(first(t, "gPLink"))
			blk := atoi(first(t, "gPOptions"))&1 != 0
			if len(links) == 0 && !blk {
				continue
			}
			tgt := GPOTarget{DN: t.DN, Name: first(t, "name"), Kind: targetKind(t.Get("objectClass")), BlockInheritance: blk, Links: []GPOLink{}}
			if tgt.Name == "" {
				tgt.Name = t.DN
			}
			for i, l := range links {
				gl := GPOLink{GPOID: l.gpoID, Disabled: l.disabled, Enforced: l.enforced, Index: i, Order: len(links) - i}
				// 默认域策略等 GPO 的 GUID 在各域相同：只有链接指向本域的策略容器时才按 GUID 匹配；指向其他域的标「其他域」，不算悬空。
				if l.gpoID != "" && !sameDN(l.domainDN, base) {
					gl.OtherDomain, gl.DomainDN = true, l.domainDN
				} else if idx, ok := byID[l.gpoID]; ok {
					gl.GPOName = res.GPOs[idx].DisplayName
					res.GPOs[idx].Links = append(res.GPOs[idx].Links, GPOLinkRef{TargetDN: t.DN, TargetKind: tgt.Kind, TargetName: tgt.Name,
						Disabled: l.disabled, Enforced: l.enforced, Order: gl.Order, Index: i})
				} else {
					gl.Dangling = true
				}
				tgt.Links = append(tgt.Links, gl)
			}
			res.Targets = append(res.Targets, tgt)
		}
		return nil
	}
	if err := scan(base); err != nil {
		return GPOResult{}, err
	}
	if cfg := root.ConfigurationNamingContext; cfg != "" {
		if err := scan("CN=Sites," + cfg); err != nil {
			if ldapx.IsConnError(err) || ctx.Err() != nil {
				return GPOResult{}, err
			}
			res.Warnings = append(res.Warnings, "站点上的组策略链接读取失败")
		}
	}
	sort.SliceStable(res.GPOs, func(i, j int) bool {
		return strings.ToLower(res.GPOs[i].DisplayName) < strings.ToLower(res.GPOs[j].DisplayName)
	})
	sort.SliceStable(res.Targets, func(i, j int) bool { return res.Targets[i].DN < res.Targets[j].DN })
	return res, nil
}
