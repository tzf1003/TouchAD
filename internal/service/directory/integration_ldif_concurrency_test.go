//go:build integration

package directory

// LDIF 导入的乐观并发检查对 Samba AD 靶场的端到端测试（Issue #85）：预览之后同 DN 的对象被修改（uSNChanged 变化）
// 或被删除后重建（objectGUID 变化），导入必须以并发冲突拒绝，且不改动目录里的对象。测试对象全部建在本测试自己的临时 OU 下。

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
)

// ccAddUser 在临时 OU 下建一个用户并返回其 DN。回调里（确认期间）用它，因此只返回错误、不调用 t.Fatal。
func ccAddUser(lb *lab, ou, cn, desc string) (string, error) {
	sam := fmt.Sprintf("%s%d", strings.ToLower(cn), time.Now().UnixNano()%1e9)
	res, err := lb.svc.AddEntry(context.Background(), access.Local("lab"), AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "CN=" + cn,
		ObjectClasses: []string{"top", "person", "organizationalPerson", "user"},
		Attributes:    []AttrChange{{Attr: "sAMAccountName", Values: []string{sam}}, {Attr: "description", Values: []string{desc}}}})
	if err != nil {
		return "", err
	}
	return res.DN, nil
}

// ccModifyLDIF 生成一条 LDIF modify：把 description 替换为 v。
func ccModifyLDIF(dn, v string) string {
	return "dn: " + dn + "\nchangetype: modify\nreplace: description\ndescription: " + v + "\n-\n\n"
}

// ccDesc 读回对象的 description（必须恰好一个值）。
func ccDesc(t *testing.T, lb *lab, dn string) string {
	t.Helper()
	v, ok := lb.entryAttr(t, dn, "description")
	if !ok || len(v) != 1 {
		t.Fatalf("%s 的 description = %v（存在=%t）", dn, v, ok)
	}
	return v[0]
}

// 预览之后、导入之前，同 DN 的对象被别人修改（uSNChanged 变化）：预览摘要不再一致，整批在确认前被拒绝，目录保持别人的修改。
func TestLabLDIFTargetModifiedAfterPreviewRefusesImport(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	dn, err := ccAddUser(lb, ou, "cc1", "seed")
	if err != nil {
		t.Fatalf("建用户: %v", err)
	}
	src := ccModifyLDIF(dn, "from-ldif")
	plan, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(src)))
	if err != nil || plan.Counts.Modify != 1 || plan.Counts.Invalid != 0 {
		t.Fatalf("预览: err=%v counts=%+v", err, plan.Counts)
	}
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: dn, Changes: []AttrChange{{Op: OpReplace, Attr: "description", Values: []string{"after-preview"}}}}); err != nil {
		t.Fatalf("预览之后的改动: %v", err)
	}
	before := lb.conf.count()
	_, err = lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(src)), ImportOptions{PlanDigest: plan.PlanDigest}, nil)
	if codeOf(err) != CodeWriteConflict {
		t.Fatalf("预览之后目标已改动，导入应以冲突拒绝，得到 %v", err)
	}
	if lb.conf.count() != before || ccDesc(t, lb, dn) != "after-preview" {
		t.Fatalf("冲突时不应弹确认或写入: 确认 %d→%d description=%q", before, lb.conf.count(), ccDesc(t, lb, dn))
	}
}

// 预览之后、导入之前，同 DN 的对象被删除后又重新创建（objectGUID 变化，uSNChanged 不一定变）：预览里的删除必须被拒绝，新对象保留。
func TestLabLDIFTargetRecreatedAfterPreviewRefusesImport(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	dn, err := ccAddUser(lb, ou, "cc2", "old-gen")
	if err != nil {
		t.Fatalf("建用户: %v", err)
	}
	src := "dn: " + dn + "\nchangetype: delete\n\n"
	plan, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(src)))
	if err != nil || plan.Counts.Delete != 1 || plan.Counts.Invalid != 0 {
		t.Fatalf("预览: err=%v counts=%+v", err, plan.Counts)
	}
	g1, _ := lb.entryAttr(t, dn, "objectGUID")
	if _, err := lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: dn}); err != nil {
		t.Fatalf("预览之后删除: %v", err)
	}
	if _, err := ccAddUser(lb, ou, "cc2", "new-gen"); err != nil {
		t.Fatalf("预览之后重建: %v", err)
	}
	if g2, ok := lb.entryAttr(t, dn, "objectGUID"); !ok || fmt.Sprint(g2) == fmt.Sprint(g1) {
		t.Fatalf("重建后 objectGUID 应已变化（否则场景无效）: 之前 %v 之后 %v", g1, g2)
	}
	before := lb.conf.count()
	_, err = lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(src)), ImportOptions{PlanDigest: plan.PlanDigest}, nil)
	if codeOf(err) != CodeWriteConflict {
		t.Fatalf("预览之后对象已被重建，导入应以冲突拒绝，得到 %v", err)
	}
	if lb.conf.count() != before || ccDesc(t, lb, dn) != "new-gen" {
		t.Fatalf("冲突时不应删除新对象: 确认 %d→%d description=%q", before, lb.conf.count(), ccDesc(t, lb, dn))
	}
}

// 确认框挂着期间，同 DN 的对象被修改（uSNChanged 变化）：这一条按并发冲突中止，对象保持确认期间的修改。
func TestLabLDIFTargetModifiedDuringConfirmAbortsRecord(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	dn, err := ccAddUser(lb, ou, "cc3", "seed")
	if err != nil {
		t.Fatalf("建用户: %v", err)
	}
	src := ccModifyLDIF(dn, "from-ldif")
	plan, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(src)))
	if err != nil || plan.Counts.Modify != 1 {
		t.Fatalf("预览: err=%v counts=%+v", err, plan.Counts)
	}
	lb.conf.mu.Lock()
	lb.conf.during = func() {
		if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: dn, Changes: []AttrChange{{Op: OpReplace, Attr: "description", Values: []string{"admin-during"}}}}); err != nil {
			t.Errorf("确认期间的改动: %v", err)
		}
	}
	lb.conf.mu.Unlock()
	res, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(src)), ImportOptions{PlanDigest: plan.PlanDigest}, nil)
	if err != nil || !res.Stopped || res.Failed != 1 || len(res.Failures) != 1 || res.Failures[0].Code != CodeWriteConflict {
		t.Fatalf("确认期间目标被改动，应按冲突中止: err=%v res=%+v", err, res)
	}
	if got := ccDesc(t, lb, dn); got != "admin-during" {
		t.Fatalf("冲突的那一条不应写入: description=%q", got)
	}
}

// 确认框挂着期间，同 DN 的对象被删除后又重建（objectGUID 变化）：预览里的删除按并发冲突中止，新对象保留。
func TestLabLDIFObjectRecreatedDuringConfirmAbortsDelete(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	dn, err := ccAddUser(lb, ou, "cc4", "old-gen")
	if err != nil {
		t.Fatalf("建用户: %v", err)
	}
	src := "dn: " + dn + "\nchangetype: delete\n\n"
	plan, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(src)))
	if err != nil || plan.Counts.Delete != 1 {
		t.Fatalf("预览: err=%v counts=%+v", err, plan.Counts)
	}
	g1, _ := lb.entryAttr(t, dn, "objectGUID")
	lb.conf.mu.Lock()
	lb.conf.during = func() {
		if _, err := lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: dn}); err != nil {
			t.Errorf("确认期间删除: %v", err)
			return
		}
		if _, err := ccAddUser(lb, ou, "cc4", "new-gen"); err != nil {
			t.Errorf("确认期间重建: %v", err)
		}
	}
	lb.conf.mu.Unlock()
	res, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(src)), ImportOptions{PlanDigest: plan.PlanDigest}, nil)
	if err != nil || !res.Stopped || res.Failed != 1 || len(res.Failures) != 1 || res.Failures[0].Code != CodeWriteConflict {
		t.Fatalf("确认期间对象被重建，删除应按冲突中止: err=%v res=%+v", err, res)
	}
	if g2, ok := lb.entryAttr(t, dn, "objectGUID"); !ok || fmt.Sprint(g2) == fmt.Sprint(g1) {
		t.Fatalf("重建后 objectGUID 应已变化（否则场景无效）")
	}
	if got := ccDesc(t, lb, dn); got != "new-gen" {
		t.Fatalf("冲突的删除不应删掉新对象: description=%q", got)
	}
}

// 同一个 DN 在一个文件里改两次：真实目录里第一次写入会推进 uSNChanged，第二次不能被自己的写入误判为并发修改。
func TestLabLDIFSameDNModifiedTwiceSucceeds(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	dn, err := ccAddUser(lb, ou, "cc5", "seed")
	if err != nil {
		t.Fatalf("建用户: %v", err)
	}
	src := ccModifyLDIF(dn, "one") + ccModifyLDIF(dn, "two")
	plan, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(src)))
	if err != nil || plan.Counts.Modify != 2 {
		t.Fatalf("预览: err=%v counts=%+v", err, plan.Counts)
	}
	res, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(src)), ImportOptions{PlanDigest: plan.PlanDigest}, nil)
	if err != nil || res.Succeeded != 2 || res.Failed != 0 || res.Stopped {
		t.Fatalf("同一 DN 的两次修改都应成功: err=%v res=%+v", err, res)
	}
	if got := ccDesc(t, lb, dn); got != "two" {
		t.Fatalf("description = %q，期望 two", got)
	}
}
