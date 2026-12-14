package directory

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
)

// inChainRule 是 LDAP_MATCHING_RULE_IN_CHAIN（1.2.840.113556.1.4.1941）：沿 member 链向上展开传递成员关系。
const inChainRule = "1.2.840.113556.1.4.1941"

// maxChainRows 是一次传递成员查询接受的最多行数；达到它说明结果可能被截断，按无法判定处理（高风险）。
const maxChainRows = 1000

// 下面两条是固定文本（不带错误细节与数量）：预览与执行得到的原因必须逐字一致，才能通过 riskCovered 的比对。
const (
	unknownChainZH  = "无法判定目标组是否直接或经嵌套隶属于特权/受保护组（查询失败、超时、结果不完整，或涉及本域之外的组），按高风险处理"
	unknownChainEN  = "Cannot determine whether the target group is a direct or nested member of a privileged/protected group (query failed, timed out, result incomplete, or the group is outside this domain); treated as high risk"
	wholeMemberOfZH = "整体替换或清空 memberOf：无法列出受影响的组，按高风险处理"
	wholeMemberOfEN = "Replacing or clearing memberOf as a whole: the affected groups cannot be listed; treated as high risk"
)

// 带组名的原因模板（%s 为组的显示名）。
const (
	ancestorChainZH = "目标组 %s 直接或经嵌套隶属于特权/受保护组 %s（会间接授予或收回其管理权限）"
	ancestorChainEN = "Target group %s is a direct or nested member of privileged/protected group %s (indirectly grants or revokes its administrative rights)"
	selfMemberOfZH  = "把对象加入或移出特权/受保护组 %s（会授予或收回管理权限）"
	selfMemberOfEN  = "Adding or removing an object from privileged/protected group %s (grants or revokes administrative rights)"
)

// membershipTarget 是一次变更里受影响的组。
type membershipTarget struct {
	dn       string
	memberOf bool // true：对象被加入或移出这个组（memberOf）；false：这个组自己的成员变了（member）
}

// membershipTargets 列出变更涉及的组。member 变更的目标是对象自身，且只在它已存在时才查（新建对象还没有父组）；
// memberOf 的每个值都是一个被加入或移出的组。整体替换或清空 memberOf 列不出受影响的组，whole 为真。
func membershipTargets(dn string, changes []ldapx.Change, targetExists bool) (targets []membershipTarget, whole bool) {
	for _, ch := range changes {
		switch attrKey(ch.Attr) {
		case "member":
			if targetExists {
				targets = append(targets, membershipTarget{dn: dn})
			}
		case "memberof":
			if ch.Op == ldapx.ModAdd || (ch.Op == ldapx.ModDelete && len(ch.Vals) > 0) {
				for _, v := range ch.Vals {
					targets = append(targets, membershipTarget{dn: v, memberOf: true})
				}
			} else {
				whole = true
			}
		}
	}
	return targets, whole
}

// chainResult 是对一个目标组的传递成员查询结论（只保留判定需要的信息）。
type chainResult struct {
	name      string   // 目标组的显示名
	selfPriv  bool     // 目标组自身是特权/受保护对象
	ancestors []string // 直接或经嵌套包含目标组的特权/受保护组（显示名，按 DN 排序）
	unknown   bool     // 无法判定：查询失败、超时、结果不完整、目标不在本域、或结果里找不到它、或涉及本域之外的父组
	err       error    // 查询失败的原始错误，只用于审计，不进入风险原因
}

// memberWalk 在一轮判定里缓存各目标组的传递成员查询结果，同一个组只查一次。
// 预览期间不写目录，缓存整轮有效；执行路径每次新建，不跨记录复用：同一批里前一条写入可能改变嵌套关系。
type memberWalk struct {
	c        ldapx.Conn
	nc       string // 本域命名上下文（惰性读取）
	ncLoaded bool
	err      error // RootDSE 或查询里的第一个失败，供审计
	cache    map[string]chainResult
}

func newMemberWalk(c ldapx.Conn) *memberWalk {
	return &memberWalk{c: c, cache: map[string]chainResult{}}
}

func (w *memberWalk) noteErr(err error) {
	if err != nil && w.err == nil {
		w.err = err
	}
}

func (w *memberWalk) namingContext(ctx context.Context) string {
	if !w.ncLoaded {
		w.ncLoaded = true
		root, err := w.c.RootDSE(ctx)
		w.nc = root.DefaultNamingContext
		w.noteErr(err)
	}
	return w.nc
}

// risk 给出一次组成员变更在传递成员关系上的风险原因。直接特权（目标组自身或对象本身）由 classifyChanges 判定，这里不重复。
func (w *memberWalk) risk(ctx context.Context, dn string, changes []ldapx.Change, targetExists bool) WriteRisk {
	targets, whole := membershipTargets(dn, changes, targetExists)
	var r WriteRisk
	if whole {
		r.add(wholeMemberOfZH, wholeMemberOfEN)
	}
	for _, t := range targets {
		res := w.query(ctx, t.dn)
		if res.unknown {
			addOnce(&r, unknownChainZH, unknownChainEN)
			continue
		}
		if t.memberOf && res.selfPriv {
			addOnce(&r, fmt.Sprintf(selfMemberOfZH, res.name), fmt.Sprintf(selfMemberOfEN, res.name))
		}
		if len(res.ancestors) > 0 {
			addOnce(&r,
				fmt.Sprintf(ancestorChainZH, res.name, strings.Join(res.ancestors, "、")),
				fmt.Sprintf(ancestorChainEN, res.name, strings.Join(res.ancestors, ", ")))
		}
	}
	return r
}

// query 返回目标组的传递成员查询结论；同一个组再次出现时直接用缓存。
func (w *memberWalk) query(ctx context.Context, target string) chainResult {
	key := ldifKey(target)
	if res, ok := w.cache[key]; ok {
		return res
	}
	res := w.lookupChain(ctx, target)
	w.noteErr(res.err)
	w.cache[key] = res
	return res
}

// lookupChain 用一次子树搜索取回「目标组自身」加上「沿 member 链包含它的全部组」（LDAP_MATCHING_RULE_IN_CHAIN），
// 不逐层往上读。搜索只限本域命名上下文，所以本域之外的父组要靠 interpretChain 里的 memberOf 检查兜住。
func (w *memberWalk) lookupChain(ctx context.Context, target string) chainResult {
	nc := w.namingContext(ctx)
	if nc == "" || !ldapx.InNamingContext(target, nc) {
		return chainResult{unknown: true}
	}
	esc := escapeFilter(target)
	rows, truncated, err := searchAllWithTruncation(ctx, w.c, ldapx.SearchRequest{
		BaseDN:     nc,
		Scope:      ldapx.ScopeSub,
		Filter:     "(|(distinguishedName=" + esc + ")(member:" + inChainRule + ":=" + esc + "))",
		Attributes: []string{"objectClass", "objectSid", "adminCount", "sAMAccountName", "memberOf"},
		TimeLimit:  searchTimeLimit,
	}, maxChainRows)
	if err != nil {
		return chainResult{unknown: true, err: err}
	}
	// 服务器按大小上限截断（SizeLimited）时，遗漏的祖先可能就是特权组，只能按无法判定处理；行数达到上限同样视为截断。
	// 不单凭行数判断完整性，行数判断只作为第二道保险。
	if truncated || len(rows) >= maxChainRows {
		return chainResult{unknown: true}
	}
	return interpretChain(nc, target, rows)
}

// interpretChain 从查询结果里取出目标组的特权信息。某个组的 memberOf 指向本域之外（例如林根的 Enterprise Admins），
// 那个父组的特权在本域查不到，结论按无法判定处理。
func interpretChain(nc, target string, rows []ldapx.Entry) chainResult {
	type ref struct{ dn, name string }
	var res chainResult
	var anc []ref
	found := false
	for _, row := range rows {
		// memberOf 值太多时服务器会分段返回（memberOf;range=…），Get 只能看到一部分父组，本域之外的父组可能被漏掉：按无法判定处理。
		for k := range row.Attributes {
			if strings.HasPrefix(strings.ToLower(k), "memberof;range=") {
				return chainResult{unknown: true}
			}
		}
		for _, p := range row.Get("memberOf") {
			if !ldapx.InNamingContext(p, nc) {
				return chainResult{unknown: true}
			}
		}
		if ldapx.SameDN(row.DN, target) {
			found = true
			res.name = displayName(row)
			res.selfPriv = isPrivileged(row)
		} else if isPrivileged(row) {
			anc = append(anc, ref{row.DN, displayName(row)})
		}
	}
	if !found {
		return chainResult{unknown: true}
	}
	// 按名称排序（同名再按 DN）：批内移动特权祖先组会改变它的 DN，按 DN 排序会让预览与执行的原因文字顺序不一致。
	sort.Slice(anc, func(i, j int) bool {
		if anc[i].name != anc[j].name {
			return anc[i].name < anc[j].name
		}
		return anc[i].dn < anc[j].dn
	})
	for _, a := range anc {
		res.ancestors = append(res.ancestors, a.name)
	}
	return res
}

// displayName 取组的显示名（sAMAccountName，缺失时用 DN）。
func displayName(e ldapx.Entry) string {
	if v := e.Get("sAMAccountName"); len(v) > 0 && v[0] != "" {
		return v[0]
	}
	return e.DN
}

// addOnce 把原因加入 r，同一条中文原因只保留一次。
func addOnce(r *WriteRisk, zh, en string) {
	for _, have := range r.Risks {
		if have == zh {
			return
		}
	}
	r.add(zh, en)
}

// membershipRisk 判定一次目录写操作里组成员变更的间接特权。ModifyEntry、addEntry（含 LDIF 执行）都走这里。
// 查询失败、超时或结果不完整一律按高风险处理（fail-closed）：风险原因是固定的「无法判定」，不向上返回硬错误，也不会降级为低风险。
// 只有 Guard 拒绝这次读取时才返回错误。
func (s *Service) membershipRisk(ctx context.Context, actor access.Actor, domainID, dn string, changes []ldapx.Change, targetExists bool) (WriteRisk, error) {
	if targets, whole := membershipTargets(dn, changes, targetExists); len(targets) == 0 && !whole {
		return WriteRisk{}, nil
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActDirectoryRead, domainID, "读取组的嵌套成员关系（判定间接特权）", "Read nested group membership (to judge indirect privilege)", dn, map[string]any{"purpose": "write_membership"}))
	if err != nil {
		return WriteRisk{}, err
	}
	var risk WriteRisk
	var walkErr error
	qerr := s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		w := newMemberWalk(c)
		risk = w.risk(ctx, dn, changes, targetExists)
		walkErr = w.err
		return nil
	})
	if qerr == nil {
		qerr = walkErr
	}
	// 允许的读取不写审计（ActDirectoryRead 的 AuditAllowed 为 false），所以 Finish 不会返回审计错误；这里照常收尾。
	ferr := gr.Finish(ctx, qerr, nil)
	if qerr != nil {
		// 查询出错、超时或被取消：按高风险 fail-closed。Finish 会把读取错误原样返回，这里有意不向上抛。
		addOnce(&risk, unknownChainZH, unknownChainEN)
		return risk, nil
	}
	return risk, ferr
}

// membership 是 LDIF 预览里的组成员风险。预览整轮在一个租约里运行且不写目录，所以同一轮里同一个组只查一次。
func (st *ldifState) membership(dn string, changes []ldapx.Change, targetExists bool) WriteRisk {
	if st.walk == nil {
		st.walk = newMemberWalk(st.c)
	}
	return st.walk.risk(st.ctx, st.realDN(dn), st.realChanges(changes), targetExists)
}

// realDN 返回 dn 在目录里实际的 DN。批内移动或改名过的对象，预览时目录里仍是移动前的 DN，查询要用它；
// 否则查不到这个对象，判为无法判定，而执行时它已在新位置，查到的是真实的特权链，两边结论对不上。
func (st *ldifState) realDN(dn string) string {
	if orig, ok := st.origin[st.key(dn)]; ok {
		return orig
	}
	return dn
}

// realChanges 把 memberOf 值里批内移动过的 DN 换成真实 DN。返回新切片，不改动调用方的 changes。
func (st *ldifState) realChanges(changes []ldapx.Change) []ldapx.Change {
	if len(st.origin) == 0 {
		return changes
	}
	out := make([]ldapx.Change, len(changes))
	for i, ch := range changes {
		out[i] = ch
		if attrKey(ch.Attr) != "memberof" {
			continue
		}
		vals := make([]string, len(ch.Vals))
		for j, v := range ch.Vals {
			vals[j] = st.realDN(v)
		}
		out[i].Vals = vals
	}
	return out
}
