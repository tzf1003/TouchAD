//go:build integration

package directory

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
)

// sambaOut 在靶场 dc-strict 上执行 samba-tool 并返回输出；清理与残留核对用它，失败不中断测试。
func sambaOut(args ...string) (string, error) {
	full := append([]string{"compose", "-f", "../../../deploy/samba-ad/compose.yaml", "exec", "-T", "dc-strict", "samba-tool"}, args...)
	out, err := exec.Command("docker", full...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("samba-tool %v: %w: %s", args, err, out)
	}
	return string(out), nil
}

// sambaRun 与 sambaTool 相同，只返回错误；清理阶段用它，失败不中断测试。
func sambaRun(args ...string) error {
	_, err := sambaOut(args...)
	return err
}

// TestLabNestedPrivilegedMembershipIsHighRisk 在真实 Samba 上验证 #75 的间接特权判定：
// 目标组 L2 是普通组，经两层嵌套隶属于 Domain Admins（Domain Admins ⊃ L1 ⊃ L2）。把用户加入 L2 必须判为高风险、
// 弹出确认框，并且风险原因点名 Domain Admins；不在任何特权组里的 L3 加入同一个用户仍为低风险（不误报）；
// 查询超时时，在真实连接上同样按高风险处理（fail-closed）。嵌套关系用 samba-tool 直接建立，不经本产品的写路径。
func TestLabNestedPrivilegedMembershipIsHighRisk(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	suffix := fmt.Sprint(time.Now().UnixNano() % 1000000000)
	l1, l2, l3 := "p75L1"+suffix, "p75L2"+suffix, "p75L3"+suffix

	mkGroup := func(name string) string {
		t.Helper()
		g, err := lb.svc.CreateGroup(ctx, op, CreateGroupRequest{DomainID: lb.domID, ParentDN: ou, Name: name, Scope: "global", Security: true, Description: "t75"})
		if err != nil {
			t.Fatalf("CreateGroup %s: %v", name, err)
		}
		return g.DN
	}
	mkGroup(l1) // L1 只作中间层，不需要 DN
	l2DN, l3DN := mkGroup(l2), mkGroup(l3)
	u, err := lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: "p75 user", SAM: "p75u" + suffix, UPN: "p75u" + suffix + "@lab.touchad.test"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	userDN := u.DN

	// 嵌套关系：L2 ∈ L1，L1 ∈ Domain Admins。清理在 newWriteLab 删除临时 OU 之前执行，先把 L1 移出 Domain Admins。
	sambaTool(t, "group", "addmembers", l1, l2)
	sambaTool(t, "group", "addmembers", "Domain Admins", l1)
	t.Cleanup(func() { _ = sambaRun("group", "removemembers", "Domain Admins", l1) })

	// 目标 L2 经两层嵌套隶属于 Domain Admins：必须高风险，弹确认，原因点名 Domain Admins。
	lb.conf.set(true)
	before := lb.conf.count()
	res, err := lb.svc.AddMembers(ctx, op, MembersRequest{DomainID: lb.domID, GroupDN: l2DN, Members: []string{userDN}})
	if err != nil || res.Risk != "high" {
		t.Fatalf("经两层嵌套隶属于 Domain Admins 的组应判为高风险: res=%+v err=%v", res, err)
	}
	if lb.conf.count() != before+1 {
		t.Fatalf("高风险写入应弹出一次确认: 确认次数 %d -> %d", before, lb.conf.count())
	}
	lb.conf.mu.Lock()
	last := lb.conf.reqs[len(lb.conf.reqs)-1]
	lb.conf.mu.Unlock()
	if !strings.Contains(strings.Join(last.Risks, "\n"), "Domain Admins") {
		t.Fatalf("确认框的风险原因应点名 Domain Admins: %v", last.Risks)
	}

	// 对照：L3 不在任何特权组里，加入同一个用户仍为低风险，不弹确认。
	before = lb.conf.count()
	res, err = lb.svc.AddMembers(ctx, op, MembersRequest{DomainID: lb.domID, GroupDN: l3DN, Members: []string{userDN}})
	if err != nil || res.Risk != "low" || lb.conf.count() != before {
		t.Fatalf("普通组不应误报: res=%+v err=%v 确认次数 %d -> %d", res, err, before, lb.conf.count())
	}

	// 查询超时：先在真实连接上取得域命名上下文，再用已超时的上下文查询传递成员，查询必然失败，判定必须按高风险处理。
	var got WriteRisk
	var walkErr error
	if err := lb.svc.do(ctx, op, lb.domID, 0, func(c ldapx.Conn, _ uint64) error {
		w := newMemberWalk(c)
		if w.namingContext(ctx) == "" || w.err != nil {
			t.Fatalf("取不到域命名上下文: %v", w.err)
		}
		tctx, cancel := context.WithTimeout(ctx, time.Nanosecond)
		defer cancel()
		got = w.risk(tctx, l3DN, []ldapx.Change{{Op: ldapx.ModAdd, Attr: "member", Vals: []string{userDN}}}, true)
		walkErr = w.err
		return nil
	}); err != nil {
		t.Fatalf("租约: %v", err)
	}
	if walkErr == nil || !got.High || !hasReason(got.Risks, unknownChainZH) {
		t.Fatalf("传递成员查询超时应按高风险处理（fail-closed）: walkErr=%v got=%+v", walkErr, got)
	}
}

// 验证 LDIF 批内 ModRDN 改名或移动嵌套特权组后再修改其 member：fake 目录只能证明内存中的逻辑，这里在真实 Samba 上验证。
// 改名或移动后，目录按新 DN 返回的 memberOf 仍指向中间组；预览判为高风险并点名特权组；执行时风险原因与预览一致，
// 整批只确认一次、完整执行，成员写入新 DN。普通组批内改名后加成员作为对照，不应误报为高风险。
func TestLabLDIFRenamedMovedGroupMemberChangeMatchesExecution(t *testing.T) {
	// 靶场未启动时整个用例跳过：requireLab 必须先于残留核对的注册。否则跳过后核对仍会运行，docker 失败会把跳过变成失败。
	requireLab(t)
	suffix := fmt.Sprint(time.Now().UnixNano() % 1000000000)
	// 先注册残留核对、再建临时 OU：清理按注册的逆序执行，核对在 OU 递归删除之后才运行（此时数据库已关闭，只用 samba-tool 核对）。
	t.Cleanup(func() { assertNoLabResidue(t, suffix) })
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")

	cases := []struct {
		name   string
		nested bool // 目标组经一层中间组嵌套隶属于 Domain Admins
		move   bool // modrdn 带 newsuperior 移到另一个 OU；否则只改名
	}{
		{"nested-rename", true, false},
		{"nested-move", true, true},
		{"normal-rename", false, false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gName := fmt.Sprintf("p124g%d%s", i, suffix)
			gNew := gName + "r"
			mName := fmt.Sprintf("p124m%d%s", i, suffix)
			uName := fmt.Sprintf("p124u%d%s", i, suffix)

			grp, err := lb.svc.CreateGroup(ctx, op, CreateGroupRequest{DomainID: lb.domID, ParentDN: ou, Name: gName, Scope: "global", Security: true, Description: "p124"})
			if err != nil {
				t.Fatalf("CreateGroup %s: %v", gName, err)
			}
			usr, err := lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: uName, SAM: uName, UPN: uName + "@lab.touchad.test"})
			if err != nil {
				t.Fatalf("CreateUser %s: %v", uName, err)
			}
			gDN, userDN := grp.DN, usr.DN

			midDN := ""
			if tc.nested {
				mid, err := lb.svc.CreateGroup(ctx, op, CreateGroupRequest{DomainID: lb.domID, ParentDN: ou, Name: mName, Scope: "global", Security: true, Description: "p124"})
				if err != nil {
					t.Fatalf("CreateGroup %s: %v", mName, err)
				}
				midDN = mid.DN
				// gName ∈ mName ∈ Domain Admins：目标组经一层中间组隶属于特权组。
				sambaTool(t, "group", "addmembers", mName, gName)
				sambaTool(t, "group", "addmembers", "Domain Admins", mName)
				// 中间组只在本用例里加入 Domain Admins，结束时先移出（早于临时 OU 删除），不污染固定组。
				t.Cleanup(func() {
					if err := sambaRun("group", "removemembers", "Domain Admins", mName); err != nil {
						t.Errorf("清理：把 %s 移出 Domain Admins 失败: %v", mName, err)
					}
				})
			}

			newSup := ou
			if tc.move {
				dst, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: fmt.Sprintf("OU=d%d%s", i, suffix), ObjectClasses: []string{"top", "organizationalUnit"}})
				if err != nil {
					t.Fatalf("建目标 OU: %v", err)
				}
				newSup = dst.DN
			}
			newDN := "CN=" + gNew + "," + newSup
			// 同一份文件：先改名/移动，再向新 DN 加成员。
			ldif := fmt.Sprintf("dn: %s\nchangetype: modrdn\nnewrdn: CN=%s\ndeleteoldrdn: 1\n", gDN, gNew)
			if tc.move {
				ldif += fmt.Sprintf("newsuperior: %s\n", newSup)
			}
			ldif += fmt.Sprintf("\ndn: %s\nchangetype: modify\nadd: member\nmember: %s\n-\n", newDN, userDN)

			p, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(ldif)))
			if err != nil || p.Counts.Invalid != 0 || p.Counts.Total != 2 || p.Counts.Rename != 1 {
				t.Fatalf("预览 %+v %v", p.Counts, err)
			}
			mod := ldifItem(t, p.Items, 2)
			if tc.nested {
				if !mod.HighRisk || p.Counts.HighRisk == 0 {
					t.Fatalf("经嵌套隶属于 Domain Admins 的组改名/移动后加成员，预览应判为高风险: counts=%+v item=%+v", p.Counts, mod)
				}
				if !riskMentions(p.Risks, gName, "Domain Admins") {
					t.Fatalf("预览风险原因应点名目标组与 Domain Admins: %+v", p.Risks)
				}
			} else if mod.HighRisk || p.Counts.HighRisk != 0 {
				t.Fatalf("普通组改名后加成员不应误报为高风险: counts=%+v item=%+v", p.Counts, mod)
			}
			t.Logf("预览计数 %+v 风险原因 %+v", p.Counts, p.Risks)

			before := lb.conf.count()
			r, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(ldif)), ImportOptions{PlanDigest: p.PlanDigest}, nil)
			if err != nil || r.Stopped || r.Failed != 0 || r.Skipped != 0 || r.Succeeded != 2 {
				t.Fatalf("整批应按预览完整执行、不得半途中止: %+v %v", r, err)
			}
			if got := lb.conf.count(); got != before+1 {
				t.Fatalf("整批应只确认一次: 确认次数 %d -> %d", before, got)
			}
			lb.conf.mu.Lock()
			confirm := lb.conf.reqs[len(lb.conf.reqs)-1]
			lb.conf.mu.Unlock()
			if tc.nested && !strings.Contains(strings.Join(confirm.Risks, "\n"), "Domain Admins") {
				t.Fatalf("确认框的风险原因应点名 Domain Admins: %v", confirm.Risks)
			}
			t.Logf("执行结果 %+v", r)

			// 真实目录：成员写到新 DN；原 DN 已不存在。
			if vals, ok := lb.entryAttr(t, newDN, "member"); !ok || !containsDN(vals, userDN) {
				t.Fatalf("成员应已写入新 DN %s: ok=%v vals=%v", newDN, ok, vals)
			}
			if _, ok := lb.entryAttr(t, gDN, "cn"); ok {
				t.Fatalf("改名/移动后原 DN %s 不应再存在", gDN)
			}
			if tc.nested {
				// 执行时按新 DN 查祖先链：目录对新 DN 返回的 memberOf 仍须指向中间组，与预览的结论一致。
				if vals, ok := lb.entryAttr(t, newDN, "memberOf"); !ok || !containsDN(vals, midDN) {
					t.Fatalf("改名/移动后新 DN 的 memberOf 应仍包含中间组 %s: ok=%v vals=%v", midDN, ok, vals)
				}
			}
		})
	}
}

// riskMentions 报告是否有一条风险原因同时包含 parts 中的每一段文本。
func riskMentions(risks []ImportRisk, parts ...string) bool {
	for _, r := range risks {
		hit := true
		for _, part := range parts {
			if !strings.Contains(r.Text, part) {
				hit = false
				break
			}
		}
		if hit {
			return true
		}
	}
	return false
}

// assertNoLabResidue 在临时 OU 已递归删除之后核对：samba-tool 里不应再有带本次后缀的用户或组，
// Domain Admins 的成员里也不应还有本次建的中间组（清理失败在这里暴露，不静默残留）。
func assertNoLabResidue(t *testing.T, tag string) {
	t.Helper()
	for _, args := range [][]string{{"user", "list"}, {"group", "list"}, {"group", "listmembers", "Domain Admins"}} {
		out, err := sambaOut(args...)
		if err != nil {
			t.Errorf("清理后核对失败: %v", err)
			continue
		}
		if strings.Contains(out, tag) {
			t.Errorf("清理后仍残留带后缀 %s 的对象（samba-tool %v）:\n%s", tag, args, out)
		}
	}
}
