package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/protocol/secdesc"
)

// 嵌套成员链查询的假实现：只认 membership 判定发出的那种 filter（(|(distinguishedName=T)(member:1.2.840.113556.1.4.1941:=T))），
// 返回目标组自身以及沿 member 链向上包含它的全部组，与真实目录的 LDAP_MATCHING_RULE_IN_CHAIN 语义一致。

var chainUnescape = strings.NewReplacer(`\5c`, `\`, `\2a`, `*`, `\28`, `(`, `\29`, `)`, `\00`, "\x00")

// chainSearch 在 fakeConn.SearchPage 里调用，调用方已持有 c.mu。
func (c *fakeConn) chainSearch(r ldapx.PageRequest) (ldapx.PageResult, error) {
	if r.PageSize <= 0 { // 中止（abandon）请求：不计入链查询次数
		return ldapx.PageResult{Done: true}, nil
	}
	c.chainQueries++
	if c.chainErr != nil {
		return ldapx.PageResult{}, c.chainErr
	}
	const mid = ")(member:" + inChainRule + ":="
	at := strings.Index(r.Filter, mid)
	if !strings.HasPrefix(r.Filter, "(|(distinguishedName=") || at < 0 {
		return ldapx.PageResult{}, fmt.Errorf("假目录不认识的嵌套链查询: %s", r.Filter)
	}
	target := chainUnescape.Replace(r.Filter[len("(|(distinguishedName="):at])

	var rows []ldapx.Entry
	seen := map[string]bool{}
	for _, e := range c.byDN {
		if ldapx.SameDN(e.DN, target) {
			rows = append(rows, e)
			seen[strings.ToLower(e.DN)] = true
		}
	}
	frontier := []string{target}
	for len(frontier) > 0 {
		cur := frontier[0]
		frontier = frontier[1:]
		for _, e := range c.byDN {
			if seen[strings.ToLower(e.DN)] || !containsDN(e.Get("member"), cur) {
				continue
			}
			seen[strings.ToLower(e.DN)] = true
			rows = append(rows, e)
			frontier = append(frontier, e.DN)
		}
	}
	for i := 0; i < c.chainPad; i++ { // 占位行只用来把结果撑到截断阈值
		rows = append(rows, ldapx.Entry{DN: fmt.Sprintf("CN=pad%05d,OU=Corp,%s", i, baseDN), Attributes: map[string][]string{
			"objectClass": {"top", "group"}, "sAMAccountName": {fmt.Sprintf("pad%05d", i)}}})
	}
	return ldapx.PageResult{Entries: rows, Done: true}, nil
}

func containsDN(vals []string, dn string) bool {
	for _, v := range vals {
		if ldapx.SameDN(v, dn) {
			return true
		}
	}
	return false
}

func hasReason(reasons []string, want string) bool {
	for _, r := range reasons {
		if r == want {
			return true
		}
	}
	return false
}

// chainGroup 造一个组。rid 决定它是否为众所周知的特权组（512 Domain Admins 等）；adminCount 为 "1" 时模拟 SDProp 受保护标记。
func chainGroup(t *testing.T, dn, sam string, rid uint32, adminCount string) ldapx.Entry {
	t.Helper()
	sid, err := secdesc.SIDBinary(fmt.Sprintf("%s-%d", secDomSID, rid))
	if err != nil {
		t.Fatal(err)
	}
	attrs := map[string][]string{"cn": {sam}, "sAMAccountName": {sam}, "objectClass": {"top", "group"},
		"objectSid": {string(sid)}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"7"}}
	if adminCount != "" {
		attrs["adminCount"] = []string{adminCount}
	}
	return ldapx.Entry{DN: dn, Attributes: attrs}
}

const (
	chainDA    = "CN=Domain Admins,CN=Users," + baseDN
	chainStaff = "CN=Staff,OU=Corp," + baseDN
	chainNest  = "CN=Nest1,OU=Corp," + baseDN
	chainProt  = "CN=Protected,OU=Corp," + baseDN
	chainGrp   = groupDN // staff 组（objects_test.go 的固定夹具），这里当作要加成员的目标组
)

// chainLab 返回写模式已开启的测试域：OU=Corp 下有用户 alice（普通账户）、Domain Admins（RID 512）和目标组 chainGrp。
func chainLab(t *testing.T) *env {
	t.Helper()
	e := setup(t, 0)
	e.writable(t)
	e.put("OU=Corp,"+baseDN, map[string][]string{"ou": {"Corp"}, "objectClass": {"top", "organizationalUnit"}})
	e.withAlice("512")
	e.put(chainDA, chainGroup(t, chainDA, "Domain Admins", 512, "").Attributes)
	e.put(chainGrp, chainGroup(t, chainGrp, "staff", 1200, "").Attributes)
	return e
}

// nest 在假目录里建立嵌套：parent 的 member 加入 child，child 的 memberOf 加入 parent（与真实目录的反向链接一致）。
func (e *env) nest(parent, child string) {
	e.conn.mu.Lock()
	defer e.conn.mu.Unlock()
	p, c := e.conn.byDN[parent], e.conn.byDN[child]
	p.Attributes["member"] = append(p.Attributes["member"], child)
	c.Attributes["memberOf"] = append(c.Attributes["memberOf"], parent)
}

func addAliceToGroup(e *env, group string) (WriteResult, error) {
	return e.svc.AddMembers(context.Background(), local, MembersRequest{DomainID: "d1", GroupDN: group, Members: []string{aliceDN}})
}

// 两层嵌套：Domain Admins ⊃ Nest1 ⊃ staff，把 alice 加进 staff 时要判为高风险（这是 Issue #75 的核心场景）。
func TestAddMemberToGroupNestedTwoLevelsUnderDomainAdminsIsHighRisk(t *testing.T) {
	e := chainLab(t)
	e.put(chainNest, chainGroup(t, chainNest, "Nest1", 1201, "").Attributes)
	e.nest(chainDA, chainNest)
	e.nest(chainNest, chainGrp)
	want := fmt.Sprintf(ancestorChainZH, "staff", "Domain Admins")

	e.conf.answer = false
	if _, err := addAliceToGroup(e, chainGrp); err == nil || e.conf.n != 1 || len(e.writes()) != 0 {
		t.Fatalf("两层嵌套进 Domain Admins 的组加成员应弹确认，拒绝后零写入: err=%v confirms=%d writes=%v", err, e.conf.n, e.writes())
	}
	if !hasReason(e.conf.last.Risks, want) {
		t.Fatalf("确认框应写明间接特权原因 %q: %v", want, e.conf.last.Risks)
	}
	e.conf.answer = true
	e.adv(access.DeclineCooldown + time.Second)
	res, err := addAliceToGroup(e, chainGrp)
	if err != nil || res.Risk != "high" || len(e.writes()) != 1 {
		t.Fatalf("确认后应按高风险写入: %+v %v writes=%v", res, err, e.writes())
	}
}

// 普通组嵌套进普通组：不误报，仍是普通风险，不弹确认。
func TestAddMemberToGroupNestedUnderNormalGroupStaysLowRisk(t *testing.T) {
	e := chainLab(t)
	e.put(chainNest, chainGroup(t, chainNest, "Nest1", 1201, "").Attributes)
	e.put(chainStaff, chainGroup(t, chainStaff, "Staff", 1202, "").Attributes)
	e.nest(chainStaff, chainNest)
	e.nest(chainNest, chainGrp)
	res, err := addAliceToGroup(e, chainGrp)
	if err != nil || res.Risk != "low" || e.conf.n != 0 || len(e.writes()) != 1 {
		t.Fatalf("嵌套在普通组里的组加成员应是低风险、不弹确认: %+v %v confirms=%d writes=%v", res, err, e.conf.n, e.writes())
	}
}

// adminCount=1 的受保护组（即使 RID 不在特权清单里）经嵌套包含目标组时也是高风险。
func TestAddMemberToGroupNestedUnderAdminCountProtectedGroupIsHighRisk(t *testing.T) {
	e := chainLab(t)
	e.put(chainProt, chainGroup(t, chainProt, "Protected", 1203, "1").Attributes)
	e.nest(chainProt, chainGrp)
	res, err := addAliceToGroup(e, chainGrp)
	if err != nil || res.Risk != "high" || !hasReason(e.conf.last.Risks, fmt.Sprintf(ancestorChainZH, "staff", "Protected")) {
		t.Fatalf("adminCount=1 的受保护组嵌套进来应是高风险并写明原因: %+v %v risks=%v", res, err, e.conf.last.Risks)
	}
}

// 查询失败或超时：一律按高风险处理，且原因是固定的「无法判定」（fail-closed，绝不降级为普通风险）。
func TestChainQueryFailureOrTimeoutIsFailClosed(t *testing.T) {
	for _, qerr := range []error{errors.New("ldap busy"), context.DeadlineExceeded} {
		e := chainLab(t)
		e.conn.chainErr = qerr
		res, err := addAliceToGroup(e, chainGrp)
		if err != nil || res.Risk != "high" || !hasReason(e.conf.last.Risks, unknownChainZH) {
			t.Fatalf("查询出错（%v）应按高风险 fail-closed: %+v %v risks=%v", qerr, res, err, e.conf.last.Risks)
		}
	}
}

// 调用方的 ctx 已取消（例如整轮判定超时）：同样按高风险处理。
func TestMemberWalkCanceledContextIsHighRisk(t *testing.T) {
	e := chainLab(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	changes := []ldapx.Change{{Op: ldapx.ModAdd, Attr: "member", Vals: []string{aliceDN}}}
	r := newMemberWalk(e.conn).risk(ctx, chainGrp, changes, true)
	if !r.High || !hasReason(r.Risks, unknownChainZH) {
		t.Fatalf("ctx 取消时应按高风险 fail-closed: %+v", r)
	}
}

// 结果被截断（达到 maxChainRows）时不能当作「只有这些父组」，按高风险处理。
func TestTruncatedChainResultIsFailClosed(t *testing.T) {
	e := chainLab(t)
	e.conn.chainPad = maxChainRows
	res, err := addAliceToGroup(e, chainGrp)
	if err != nil || res.Risk != "high" || !hasReason(e.conf.last.Risks, unknownChainZH) {
		t.Fatalf("结果截断应按高风险 fail-closed: %+v %v risks=%v", res, err, e.conf.last.Risks)
	}
}

// 父组的 memberOf 指向本域之外（林根的 Enterprise Admins 等），本域的查询覆盖不到它的特权，按高风险处理。
func TestGroupWithParentOutsideDomainIsFailClosed(t *testing.T) {
	e := chainLab(t)
	attrs := chainGroup(t, chainGrp, "staff", 1200, "").Attributes
	attrs["memberOf"] = []string{"CN=Enterprise Admins,CN=Users,DC=root,DC=test"}
	e.put(chainGrp, attrs)
	res, err := addAliceToGroup(e, chainGrp)
	if err != nil || res.Risk != "high" || !hasReason(e.conf.last.Risks, unknownChainZH) {
		t.Fatalf("父组在本域之外应按高风险 fail-closed: %+v %v risks=%v", res, err, e.conf.last.Risks)
	}
}

// 把对象加入特权组（memberOf 方向）：目标组本身特权，原因写的是「对象加入特权组」。
func TestModifyMemberOfPrivilegedGroupIsHighRisk(t *testing.T) {
	e := chainLab(t)
	ctx := context.Background()
	res, err := e.svc.ModifyEntry(ctx, local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: []AttrChange{{Op: OpAdd, Attr: "memberOf", Values: []string{chainDA}}}})
	if err != nil || res.Risk != "high" || !hasReason(e.conf.last.Risks, fmt.Sprintf(selfMemberOfZH, "Domain Admins")) {
		t.Fatalf("memberOf 加入 Domain Admins 应是高风险: %+v %v risks=%v", res, err, e.conf.last.Risks)
	}
}

// 整体替换或清空 memberOf 列不出受影响的组：直接按高风险处理，且不发起链查询。
func TestWholeMemberOfChangeIsHighRiskWithoutChainQuery(t *testing.T) {
	for _, ch := range []AttrChange{
		{Op: OpReplace, Attr: "memberOf", Values: []string{chainGrp}},
		{Op: OpDelete, Attr: "memberOf"},
	} {
		e := chainLab(t)
		res, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: []AttrChange{ch}})
		if err != nil || res.Risk != "high" || !hasReason(e.conf.last.Risks, wholeMemberOfZH) || e.conn.chainQueries != 0 {
			t.Fatalf("整体改 memberOf（%v）应是高风险且不查链: %+v %v risks=%v chainQueries=%d", ch.Op, res, err, e.conf.last.Risks, e.conn.chainQueries)
		}
	}
}

// 新建对象时直接带上特权组的 memberOf：对象本身加入特权组，判为高风险。
func TestCreateObjectWithPrivilegedMemberOfIsHighRisk(t *testing.T) {
	e := chainLab(t)
	res, err := e.svc.AddEntry(context.Background(), local, AddRequest{DomainID: "d1", ParentDN: "OU=Corp," + baseDN, RDN: "CN=newbie",
		ObjectClasses: []string{"top", "person", "user"}, Attributes: []AttrChange{{Op: OpAdd, Attr: "memberOf", Values: []string{chainDA}}}})
	if err != nil || res.Risk != "high" || !hasReason(e.conf.last.Risks, fmt.Sprintf(selfMemberOfZH, "Domain Admins")) {
		t.Fatalf("新建时 memberOf 指向 Domain Admins 应是高风险: %+v %v risks=%v", res, err, e.conf.last.Risks)
	}
}

// LDIF：同一个组的两条 modify 在预览里只发起一次链查询，两条都判为高风险；执行时结果与预览一致。
func TestLDIFPreviewSharesChainQueryAndMatchesExecution(t *testing.T) {
	e := ldifEnv(t)
	e.writable(t)
	bobDN := "CN=bob,OU=Corp," + baseDN
	e.put(bobDN, map[string][]string{"cn": {"bob"}, "sAMAccountName": {"bob"}, "objectClass": {"top", "person", "user"}, "userAccountControl": {"512"}})
	e.put(chainDA, chainGroup(t, chainDA, "Domain Admins", 512, "").Attributes)
	e.put(chainNest, chainGroup(t, chainNest, "Nest1", 1201, "").Attributes)
	e.put(chainGrp, chainGroup(t, chainGrp, "staff", 1200, "").Attributes)
	e.nest(chainDA, chainNest)
	e.nest(chainNest, chainGrp)
	e.withAlice("512")

	src := fmt.Sprintf("dn: %s\nchangetype: modify\nadd: member\nmember: %s\n-\n\ndn: %s\nchangetype: modify\nadd: member\nmember: %s\n-\n",
		chainGrp, aliceDN, chainGrp, bobDN)
	before := e.conn.chainQueries
	plan := e.previewDigest(t, src)
	if got := e.conn.chainQueries - before; got != 1 {
		t.Fatalf("同一预览里同一个组只应查一次链，实际 %d 次", got)
	}
	for _, it := range plan.Items {
		if !it.HighRisk {
			t.Fatalf("两条都应判为高风险: %+v", plan.Items)
		}
	}
	if !hasRiskText(plan.Risks, fmt.Sprintf(ancestorChainZH, "staff", "Domain Admins")) {
		t.Fatalf("预览风险应写明间接特权原因: %+v", plan.Risks)
	}
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: plan.PlanDigest}, nil)
	if err != nil || res.Succeeded != 2 || len(e.writes()) != 2 {
		t.Fatalf("执行应与预览判定一致并写入两条: %+v %v writes=%v", res, err, e.writes())
	}
}

func hasRiskText(risks []ImportRisk, text string) bool {
	for _, r := range risks {
		if r.Text == text {
			return true
		}
	}
	return false
}

// memberOf 分段返回（值数超过服务器单次上限）时，本域之外的父组可能被漏掉，判定必须按无法判定处理。
func TestRangedMemberOfIsFailClosed(t *testing.T) {
	row := ldapx.Entry{DN: chainGrp, Attributes: map[string][]string{
		"sAMAccountName":        {"staff"},
		"memberOf;range=0-1499": {"CN=Enterprise Admins,CN=Users,DC=root,DC=test"},
	}}
	if res := interpretChain(baseDN, chainGrp, []ldapx.Entry{row}); !res.unknown {
		t.Fatalf("memberOf 分段返回应按无法判定处理: %+v", res)
	}
}
