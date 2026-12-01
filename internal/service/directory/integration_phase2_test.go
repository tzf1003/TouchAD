//go:build integration

package directory

// Phase 2 靶场数据（#22，deploy/samba-ad/seed-phase2.sh）上的端到端验收：
//   - 种子形状：嵌套组、成环组、大成员组（1600 成员）、各 OS 的计算机、GPO 与链接；
//   - 权限不足：委派账号只能做被委派的事，其余被目录拒绝（directory.write_access_denied），没有委派的账号什么都写不了；
//   - 敏感属性：带值的 LAPS（ms-Mcs-AdmPwd）与 BitLocker（msFVE-RecoveryPassword）在读取/搜索里一律屏蔽，
//     只有 RevealSecret（ReadSecret）经确认后才拿到明文，审计不含值；目录自己对无权账号隐藏机密属性。
// 已有测试覆盖的场景（只读/到期、确认被拒、口令策略冲突、明文连接拒绝重置口令、5000 对象分页）不在这里重复。

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/domain"
	"github.com/tzf1003/touchad/internal/store"
)

const (
	p2Lab     = "OU=P2Lab," + labBase
	p2Pass    = "TouchAD-Lab-User1!" // 公开的靶场测试口令，仅用于隔离环境
	p2Laps    = "CN=P2-LAPS01,OU=Secrets," + p2Lab
	p2LapsPwd = "P2Laps-Secret-7f3a91"
	p2BitLock = "CN=P2-BITLOCK01,OU=Secrets," + p2Lab
	p2FVEPwd  = "111111-222222-333333-444444-555555-666666-777777-888888"
)

func p2upn(sam string) string { return sam + "@lab.touchad.test" }

// asUser 以靶场账号身份建一个写模式放开的服务。
func asUser(t *testing.T, sam string) *lab {
	t.Helper()
	lb := newLab(t, p2upn(sam), p2Pass, 10636, "")
	lb.setDomainReadOnly(t, false)
	return lb
}

func TestLabPhase2SeedShape(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	ctx := context.Background()
	op := access.Local("lab")

	// 嵌套组：p2-nested 经 IN_CHAIN 属于 L1…L4 四层；成环组（A⊃B⊃A）展开必须终止。
	// 应用自己不做客户端递归展开，嵌套只靠服务器端 LDAP_MATCHING_RULE_IN_CHAIN；若以后加客户端展开，必须有环检测并保留这个用例。
	nested := "CN=p2-nested,OU=Accounts," + p2Lab
	pg, err := lb.svc.ListObjects(ctx, op, ListRequest{DomainID: lb.domID, Kind: KindGroup, BaseDN: p2Lab, Query: "P2-Nest", Max: 100})
	if err != nil || len(pg.Objects) != 4 {
		t.Fatalf("P2-Nest-* 组应有 4 个: %v %+v", err, pg.Returned)
	}
	for _, l := range []string{"L1", "L4"} {
		g, err := lb.svc.ListObjects(ctx, op, ListRequest{DomainID: lb.domID, Kind: KindUser, BaseDN: p2Lab, MemberOf: "CN=P2-Nest-" + l + ",OU=Groups," + p2Lab, Nested: true, Max: 100})
		if err != nil || len(g.Objects) != 1 || !strings.EqualFold(g.Objects[0].DN, nested) {
			t.Fatalf("嵌套展开 P2-Nest-%s 应只含 p2-nested: %v %+v", l, err, g.Objects)
		}
	}
	direct, err := lb.svc.ListObjects(ctx, op, ListRequest{DomainID: lb.domID, Kind: KindUser, BaseDN: p2Lab, MemberOf: "CN=P2-Nest-L1,OU=Groups," + p2Lab, Max: 100})
	if err != nil || len(direct.Objects) != 0 {
		t.Fatalf("L1 的直接成员里没有用户（只有 L2 组）: %v %+v", err, direct.Objects)
	}
	cyc, err := lb.svc.ListObjects(ctx, op, ListRequest{DomainID: lb.domID, Kind: KindGroup, BaseDN: p2Lab, MemberOf: "CN=P2-Cycle-A,OU=Groups," + p2Lab, Nested: true, Max: 100})
	if err != nil || len(cyc.Objects) != 2 {
		t.Fatalf("成环组展开应终止且含 A、B 两个组: %v %+v", err, cyc.Objects)
	}

	// 大成员组：1600 个成员。Samba 不像 Windows 那样把默认请求按 1500 分段（实测 member / member;range=0-* 都一次返回全部），
	// 所以这里验证的是「大组能完整读出、不被截断」；ldapx.ReadEntry 的分段续取由 rangeread_test.go 的 fake 覆盖，真实 Windows DC 的覆盖记在 #82。
	big := "CN=P2-BigGroup,OU=Groups," + p2Lab
	er, err := lb.svc.ReadEntry(ctx, op, lb.domID, big, []string{"member"})
	if err != nil {
		t.Fatalf("读大成员组: %v", err)
	}
	var memberVals int
	for _, a := range er.Entry.Attributes {
		if strings.EqualFold(a.Name, "member") {
			memberVals = len(a.Values)
			if a.Truncated || a.Count != 1600 {
				t.Fatalf("member 不应被截断：count=%d truncated=%v", a.Count, a.Truncated)
			}
		}
	}
	if memberVals != 1600 {
		t.Fatalf("member 值数 %d，应严格等于 1600", memberVals)
	}

	// 各 OS 的计算机：按操作系统子串过滤。
	cases := map[string]int{"Windows 10": 2, "Windows 11": 1, "Server 2012": 1, "Server 2019": 1, "Server 2022": 1, "Ubuntu": 1, "macOS": 1}
	for os, want := range cases {
		pg, err := lb.svc.ListObjects(ctx, op, ListRequest{DomainID: lb.domID, Kind: KindComputer, BaseDN: "OU=Computers," + p2Lab, OS: os, Max: 100})
		if err != nil || len(pg.Objects) != want {
			t.Fatalf("操作系统含 %q 的计算机应有 %d 台: %v %d", os, want, err, len(pg.Objects))
		}
	}
	dis, err := lb.svc.ListObjects(ctx, op, ListRequest{DomainID: lb.domID, Kind: KindComputer, BaseDN: "OU=Computers," + p2Lab, Status: "disabled", Max: 100})
	if err != nil || len(dis.Objects) != 1 || !strings.EqualFold(dis.Objects[0].Name, "P2-DISABLED") {
		t.Fatalf("已禁用的计算机应只有 P2-DISABLED: %v %+v", err, dis.Objects)
	}

	// GPO：两个种子 GPO 都读得到，链接在 OU=Policy，Baseline 启用且链接强制，Disabled 的配置与链接都禁用。
	gp, err := lb.svc.GPOs(ctx, op, lb.domID)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]GPO{}
	for _, g := range gp.GPOs {
		seen[g.DisplayName] = g
	}
	base, off := seen["P2 Baseline Policy"], seen["P2 Disabled Policy"]
	if base.ID == "" || off.ID == "" {
		t.Fatalf("缺少种子 GPO: %v", seen)
	}
	if !base.UserEnabled || !base.ComputerEnabled || off.UserEnabled || off.ComputerEnabled {
		t.Fatalf("GPO 启用状态不符: base=%+v off=%+v", base, off)
	}
	if len(base.Links) != 1 || !strings.EqualFold(base.Links[0].TargetDN, "OU=Policy,"+p2Lab) || base.Links[0].Disabled || !base.Links[0].Enforced {
		t.Fatalf("Baseline 的链接不符: %+v", base.Links)
	}
	if len(off.Links) != 1 || !off.Links[0].Disabled || off.Links[0].Enforced {
		t.Fatalf("Disabled 的链接应为已禁用链接: %+v", off.Links)
	}
}

// 权限不足：写权限由目录判定，服务层不替目录放行。
func TestLabPhase2DelegationAndAccessDenied(t *testing.T) {
	ctx := context.Background()
	op := access.Local("lab")
	target1 := "CN=p2-target1,OU=Delegated," + p2Lab
	target2 := "CN=p2-target2,OU=Delegated," + p2Lab
	outside := "CN=p2-nested,OU=Accounts," + p2Lab

	// p2-limited：普通域用户，没有任何委派 → 写 description 被目录拒绝，错误码为 write_access_denied。
	lim := asUser(t, "p2-limited")
	_, err := lim.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lim.domID, DN: target1, Changes: []AttrChange{{Op: OpReplace, Attr: "description", Values: []string{"x"}}}})
	if codeOf(err) != CodeWriteDenied {
		t.Fatalf("无委派账号写应被目录拒绝为 %s: %v", CodeWriteDenied, err)
	}
	// 目录拒绝发生在 Guard 放行之后：审计里有判定与结果两段，结果是失败。
	if recs := lim.auditRecs(t, string(access.ActDirectoryModify)); len(recs) < 2 {
		t.Fatalf("拒绝的写也应有两段审计: %d", len(recs))
	}
	if _, err := lim.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: lim.domID, DN: target1, Password: secret.FromString("TouchAD-Lab-Denied1!")}); codeOf(err) != CodeWriteDenied {
		// Samba 对无权重置口令返回 insufficient_access → directory.write_access_denied；不接受其它码（含口令策略），更不能成功。
		t.Fatalf("无委派账号重置口令应被拒绝: %v", err)
	}

	// p2-helpdesk：委派范围内可以改 description 与重置口令；范围外（displayName、别的 OU）被拒。
	hd := asUser(t, "p2-helpdesk")
	before := hd.conf.count()
	if _, err := hd.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: hd.domID, DN: target2, Changes: []AttrChange{{Op: OpReplace, Attr: "description", Values: []string{"由 p2-helpdesk 修改"}}}}); err != nil {
		t.Fatalf("委派范围内改 description 应成功: %v", err)
	}
	if v, ok := hd.entryAttr(t, target2, "description"); !ok || len(v) != 1 || v[0] != "由 p2-helpdesk 修改" {
		t.Fatalf("description = %v", v)
	}
	if _, err := hd.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: hd.domID, DN: target2, Changes: []AttrChange{{Op: OpReplace, Attr: "displayName", Values: []string{"越权"}}}}); codeOf(err) != CodeWriteDenied {
		t.Fatalf("委派范围外的属性应被拒绝: %v", err)
	}
	if _, err := hd.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: hd.domID, DN: outside, Changes: []AttrChange{{Op: OpReplace, Attr: "description", Values: []string{"越权"}}}}); codeOf(err) != CodeWriteDenied {
		t.Fatalf("委派 OU 之外的对象应被拒绝: %v", err)
	}
	if _, err := hd.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: hd.domID, DN: target1, Password: secret.FromString("TouchAD-Lab-Reset1!"), MustChange: true}); err != nil {
		t.Fatalf("委派范围内重置口令应成功: %v", err)
	}
	if hd.conf.count() != before+2 {
		t.Fatalf("重置口令应触发恰好两级确认（#94）: %d→%d", before, hd.conf.count())
	}
	if _, err := hd.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: hd.domID, DN: outside, Password: secret.FromString("TouchAD-Lab-Reset2!")}); codeOf(err) != CodeWriteDenied {
		t.Fatalf("委派 OU 之外重置口令应被拒绝: %v", err)
	}
	// 失败的写不留下数据，口令不进审计。
	for _, r := range hd.auditRecs(t, string(access.ActDirectoryResetPassword)) {
		if strings.Contains(string(r.Detail), "TouchAD-Lab-Reset") {
			t.Fatal("审计里出现了口令")
		}
	}
}

// 敏感属性：屏蔽 + RevealSecret。
func TestLabPhase2SensitiveMaskAndReveal(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	ctx := context.Background()
	op := access.Local("lab")
	fve := fveChild(t, lb)

	// 读取与搜索里值一律屏蔽（即使管理员能读到明文）。
	for _, c := range []struct{ dn, attr string }{{p2Laps, "ms-Mcs-AdmPwd"}, {fve, "msFVE-RecoveryPassword"}} {
		er, err := lb.svc.ReadEntry(ctx, op, lb.domID, c.dn, []string{"*", c.attr})
		if err != nil {
			t.Fatalf("读 %s: %v", c.dn, err)
		}
		masked := false
		for _, a := range er.Entry.Attributes {
			if strings.EqualFold(a.Name, c.attr) {
				masked = a.Masked
				for _, v := range a.Values {
					if v.Raw != "" || v.Display != MaskText {
						t.Fatalf("%s 未屏蔽: %+v", c.attr, v)
					}
				}
			}
		}
		if !masked {
			t.Fatalf("%s 应出现且被屏蔽", c.attr)
		}
	}
	sr, err := lb.svc.Search(ctx, op, SearchRequest{DomainID: lb.domID, BaseDN: "OU=Secrets," + p2Lab, Scope: ScopeSub, Filter: "(|(sAMAccountName=P2-LAPS01$)(objectClass=msFVE-RecoveryInformation))", Attributes: []string{"ms-Mcs-AdmPwd", "msFVE-RecoveryPassword"}})
	if err != nil || len(sr.Entries) != 2 {
		t.Fatalf("搜索 Secrets: %v %d", err, len(sr.Entries))
	}
	for _, e := range sr.Entries {
		for _, a := range e.Attributes {
			for _, v := range a.Values {
				if v.Raw != "" {
					t.Fatalf("搜索结果泄露 %s", a.Name)
				}
			}
		}
	}
	// MCP 来源既不能按敏感属性过滤，也拿不到明文。
	var de *access.DeniedError
	if _, err := lb.svc.Search(ctx, access.MCP("claude"), SearchRequest{DomainID: lb.domID, Filter: "(ms-Mcs-AdmPwd=*)"}); !asDenied(err, &de) || de.Code != CodeSensitiveQuery {
		t.Fatalf("MCP 按 LAPS 属性过滤应被拒绝: %v", err)
	}
	if _, err := lb.svc.ReadSecret(ctx, access.MCP("claude"), lb.domID, p2Laps, "ms-Mcs-AdmPwd"); !errors.Is(err, access.ErrDenied) || codeOf(err) != "access.confirm_required" {
		t.Fatalf("MCP 读明文应被拒为 access.confirm_required: %v", err)
	}
	// MCP 来源的普通 Search 也只拿到屏蔽值。
	msr, err := lb.svc.Search(ctx, access.MCP("claude"), SearchRequest{DomainID: lb.domID, BaseDN: p2Laps, Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: []string{"ms-Mcs-AdmPwd"}})
	if err != nil {
		t.Fatalf("MCP 搜索 LAPS 对象: %v", err)
	}
	sawLaps := false
	for _, e := range msr.Entries {
		for _, a := range e.Attributes {
			if strings.EqualFold(a.Name, "ms-Mcs-AdmPwd") {
				sawLaps = true
				if !a.Masked {
					t.Fatal("MCP 搜索结果里 ms-Mcs-AdmPwd 应被屏蔽")
				}
			}
			for _, v := range a.Values {
				if v.Raw != "" {
					t.Fatalf("MCP 搜索泄露 %s", a.Name)
				}
			}
		}
	}
	if !sawLaps {
		t.Fatalf("MCP 搜索应返回 ms-Mcs-AdmPwd（已屏蔽），而不是整个属性消失: %+v", msr.Entries)
	}

	// RevealSecret：拒绝确认 → 没有值；同意确认 → 明文，审计只有 DN 与属性名。
	// 拒绝确认单独用一个靶场实例：Guard 对刚被取消的同类操作有冷却，不影响下面的同意路径。
	dec := newLab(t, labAdmin, adminPass, 10636, "")
	dec.conf.set(false)
	if v, err := dec.svc.ReadSecret(ctx, op, dec.domID, p2Laps, "ms-Mcs-AdmPwd"); codeOf(err) != "access.confirm_declined" || len(v.Values) != 0 {
		t.Fatalf("确认被拒应读不到值: %v %+v", err, v)
	}
	if dec.conf.count() != 1 {
		t.Fatal("读取明文应弹一次确认")
	}
	for _, c := range []struct{ dn, attr, want string }{{p2Laps, "ms-Mcs-AdmPwd", p2LapsPwd}, {fve, "msFVE-RecoveryPassword", p2FVEPwd}} {
		v, err := lb.svc.ReadSecret(ctx, op, lb.domID, c.dn, c.attr)
		if err != nil || len(v.Values) != 1 || v.Values[0].Raw != c.want {
			t.Fatalf("RevealSecret %s: %v %+v", c.attr, err, v)
		}
	}
	if _, err := lb.svc.ReadSecret(ctx, op, lb.domID, p2Laps, "description"); codeOf(err) != CodeNotSensitive {
		t.Fatalf("非敏感属性应走普通读取: %v", err)
	}
	recs := lb.auditRecs(t, access.ActDirectoryReadSecret)
	if len(recs) < 4 {
		t.Fatalf("读取明文应有判定+结果两段审计: %d", len(recs))
	}
	for _, r := range lb.auditRecordsAll(t) {
		if strings.Contains(string(r.Detail), p2LapsPwd) || strings.Contains(string(r.Detail), p2FVEPwd) {
			t.Fatalf("审计里出现了机密值 (%s)", r.Action)
		}
	}

	// 目录自己对无权账号隐藏机密属性：p2-limited 读不到 LAPS 值（即使 RevealSecret 也只拿到空）；p2-secret-reader 读得到。
	lim := asUser(t, "p2-limited")
	if v, err := lim.svc.ReadSecret(ctx, op, lim.domID, p2Laps, "ms-Mcs-AdmPwd"); err != nil || len(v.Values) != 0 {
		t.Fatalf("无权账号应得到空值（目录隐藏该属性）而不是错误或明文: err=%v %+v", err, v)
	}
	rd := asUser(t, "p2-secret-reader")
	for _, c := range []struct{ dn, attr, want string }{{p2Laps, "ms-Mcs-AdmPwd", p2LapsPwd}, {fve, "msFVE-RecoveryPassword", p2FVEPwd}} {
		v, err := rd.svc.ReadSecret(ctx, op, rd.domID, c.dn, c.attr)
		if err != nil || len(v.Values) != 1 || v.Values[0].Raw != c.want {
			t.Fatalf("p2-secret-reader 应能 RevealSecret %s: %v %+v", c.attr, err, v)
		}
	}
}

func (lb *lab) auditRecordsAll(t *testing.T) []store.AuditRecord {
	t.Helper()
	rs, _, err := lb.rec.List(context.Background(), store.AuditFilter{}, store.Page{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// fveChild 返回 BitLocker 恢复信息子对象的 DN（RDN 里带时间戳与 GUID，按类查）。
func fveChild(t *testing.T, lb *lab) string {
	t.Helper()
	sr, err := lb.svc.Search(context.Background(), access.Local("lab"), SearchRequest{DomainID: lb.domID, BaseDN: p2BitLock, Scope: ScopeOne, Filter: "(objectClass=msFVE-RecoveryInformation)", Attributes: []string{"cn"}})
	if err != nil || len(sr.Entries) != 1 {
		t.Fatalf("找 BitLocker 恢复对象: %v", err)
	}
	return sr.Entries[0].DN
}

// 重置口令只在加密连接上可用：StartTLS 可以（与 LDAPS 等价），默认配置的明文 LDAP 连口令都不会发出（客户端先拒绝）。
func TestLabPhase2PasswordResetTransports(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	lb.setDomainReadOnly(t, false)
	ctx := context.Background()
	op := access.Local("lab")
	target := "CN=p2-target3,OU=Delegated," + p2Lab

	// StartTLS（dc-strict 的 10389）：明文端口升级后重置成功。
	st, err := lb.dom.Create(ctx, op, domain.Input{Name: "lab-starttls", Servers: []domain.Server{{Host: "dc1.lab.touchad.test", Addr: "127.0.0.1"}}, Port: 10389,
		Transport: domain.TransportStartTLS, AuthType: domain.AuthSimple, CredentialID: lb.admin, TLSCAPEM: lb.ca})
	if err != nil {
		t.Fatalf("建 StartTLS 域: %v", err)
	}
	if _, err := lb.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: st.ID, DN: target, Password: secret.FromString("TouchAD-Lab-StartTLS1!")}); err != nil {
		t.Fatalf("StartTLS 上重置口令应成功: %v", err)
	}
	if err := bindAs(t, lb.ca, p2upn("p2-target3"), "TouchAD-Lab-StartTLS1!"); err != nil {
		t.Fatalf("StartTLS 重置后新口令应能绑定: %v", err)
	}

	// 明文 LDAP + 默认设置（不允许明文绑定）：连到同一台带 P2 数据的 dc-strict 的明文端口 10389。
	// 连接阶段客户端就拒绝（口令没有离开本机），所以错误码必须是 ldap.bind.plaintext_refused，而不是「对象不存在」之类的别的错误。
	pl, err := lb.dom.Create(ctx, op, domain.Input{Name: "lab-plain-default", Servers: []domain.Server{{Host: "dc1.lab.touchad.test", Addr: "127.0.0.1"}}, Port: 10389,
		Transport: domain.TransportLDAP, AuthType: domain.AuthSimple, CredentialID: lb.admin})
	if err != nil {
		t.Fatalf("建明文域: %v", err)
	}
	if _, err := lb.svc.ReadEntry(ctx, op, pl.ID, p2Lab, []string{"cn"}); codeOf(err) != access.CodePlaintextRefused {
		t.Fatalf("默认配置的明文 LDAP 上带口令绑定必须被客户端拒绝为 %s: %v", access.CodePlaintextRefused, err)
	}
	if _, err := lb.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: pl.ID, DN: target, Password: secret.FromString("TouchAD-Lab-Plain9!")}); codeOf(err) != access.CodePlaintextRefused {
		t.Fatalf("明文连接上重置口令必须被拒绝为 %s: %v", access.CodePlaintextRefused, err)
	}
	if err := bindAs(t, lb.ca, p2upn("p2-target3"), "TouchAD-Lab-StartTLS1!"); err != nil {
		t.Fatalf("口令不应被明文连接改动: %v", err)
	}
}
