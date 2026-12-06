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

// sambaRun 与 sambaTool 相同，只返回错误；清理阶段用它，失败不中断测试。
func sambaRun(args ...string) error {
	full := append([]string{"compose", "-f", "../../../deploy/samba-ad/compose.yaml", "exec", "-T", "dc-strict", "samba-tool"}, args...)
	if out, err := exec.Command("docker", full...).CombinedOutput(); err != nil {
		return fmt.Errorf("samba-tool %v: %w: %s", args, err, out)
	}
	return nil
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
