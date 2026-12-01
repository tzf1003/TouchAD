//go:build integration

package directory

// 目录写操作对 Samba AD 靶场的端到端测试（#17）：真实 LDAPS 上的 add / modify / rename / move / delete，
// 只读与写模式到期的拒绝，确认被拒时不写，两段式审计。写入全部发生在本测试自己建的临时 OU 下，用完删除。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/domain"
	"github.com/tzf1003/touchad/internal/store"
)

func codeOf(err error) string {
	var c interface{ ErrorCode() string }
	if errors.As(err, &c) {
		return c.ErrorCode()
	}
	return ""
}

func (lb *lab) entryAttr(t *testing.T, dn, attr string) ([]string, bool) {
	t.Helper()
	r, err := lb.svc.ReadEntry(context.Background(), access.Local("lab"), lb.domID, dn, []string{attr, "whenChanged"})
	if err != nil {
		if ldapx.ResultKind(err) == "no_such_object" || strings.Contains(err.Error(), "不存在") {
			return nil, false
		}
		t.Fatalf("读取 %s: %v", dn, err)
	}
	for _, a := range r.Entry.Attributes {
		if strings.EqualFold(a.Name, attr) {
			var vs []string
			for _, v := range a.Values {
				vs = append(vs, v.Raw)
			}
			return vs, true
		}
	}
	return nil, true
}

func (lb *lab) auditRecs(t *testing.T, action string) []store.AuditRecord {
	t.Helper()
	rs, _, err := lb.rec.List(context.Background(), store.AuditFilter{}, store.Page{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AuditRecord
	for _, r := range rs {
		if r.Action == action {
			out = append(out, r)
		}
	}
	return out
}

// newWriteLab 返回一个以管理员身份连 dc-strict 的靶场，并在其下建一个唯一的临时 OU（结束时递归删除）。
// setDomainReadOnly 改写靶场域的「只读」标记（newLab 默认建成只读域，写测试需要先放开）。
func (lb *lab) setDomainReadOnly(t *testing.T, ro bool) {
	t.Helper()
	ctx := context.Background()
	op := access.Local("lab")
	cur, err := lb.dom.Get(ctx, op, lb.domID)
	if err != nil {
		t.Fatal(err)
	}
	in := domain.Input{Name: cur.Name, DNSName: cur.DNSName, BaseDN: cur.BaseDN, NetBIOSName: cur.NetBIOSName, Servers: cur.Servers, Port: cur.Port, Transport: cur.Transport,
		AuthType: cur.AuthType, CredentialID: cur.CredentialID, TLSCAPEM: cur.TLSCAPEM, ReadOnly: ro, TimeoutSec: cur.TimeoutSec}
	if _, err := lb.dom.Update(ctx, op, lb.domID, in); err != nil {
		t.Fatal(err)
	}
}

func newWriteLab(t *testing.T) (*lab, string) {
	t.Helper()
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	ctx := context.Background()
	op := access.Local("lab")
	lb.setDomainReadOnly(t, false)
	ou := fmt.Sprintf("p2w%d", time.Now().UnixNano())
	res, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: labBase, RDN: "OU=" + ou, ObjectClasses: []string{"top", "organizationalUnit"}})
	if err != nil {
		t.Fatalf("建临时 OU: %v", err)
	}
	t.Cleanup(func() {
		// 清理不受只读/确认状态影响：恢复写模式并同意。
		lb.g.SetClock(time.Now)
		lb.conf.set(true)
		_, _ = lb.svc.DeleteEntry(context.Background(), op, DeleteRequest{DomainID: lb.domID, DN: res.DN, Recursive: true})
	})
	return lb, res.DN
}

func TestLabWriteCRUD(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	userDN := "CN=w1," + ou

	// add（低风险，无确认）
	before := lb.conf.count()
	res, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "CN=w1", ObjectClasses: []string{"top", "person", "organizationalPerson", "user"},
		Attributes: []AttrChange{{Attr: "sAMAccountName", Values: []string{fmt.Sprintf("w1%d", time.Now().UnixNano()%1e9)}}, {Attr: "description", Values: []string{"created"}}}})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if res.DN != userDN || res.Risk != "low" || lb.conf.count() != before {
		t.Fatalf("add 结果 %+v，确认次数 %d→%d", res, before, lb.conf.count())
	}
	if v, ok := lb.entryAttr(t, userDN, "description"); !ok || len(v) != 1 || v[0] != "created" {
		t.Fatalf("add 后 description = %v", v)
	}

	// modify：replace / add / delete 三种操作
	r1, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: userDN, Changes: []AttrChange{
		{Op: OpReplace, Attr: "description", Values: []string{"v2"}},
		{Op: OpAdd, Attr: "otherTelephone", Values: []string{"111", "222"}},
	}})
	if err != nil {
		t.Fatalf("modify: %v", err)
	}
	if v, _ := lb.entryAttr(t, userDN, "description"); len(v) != 1 || v[0] != "v2" {
		t.Fatalf("replace 后 = %v", v)
	}
	if v, _ := lb.entryAttr(t, userDN, "otherTelephone"); len(v) != 2 {
		t.Fatalf("add 后 = %v", v)
	}
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: userDN, Changes: []AttrChange{{Op: OpDelete, Attr: "otherTelephone", Values: []string{"111"}}}}); err != nil {
		t.Fatalf("delete 值: %v", err)
	}
	if v, _ := lb.entryAttr(t, userDN, "otherTelephone"); len(v) != 1 || v[0] != "222" {
		t.Fatalf("delete 值后 = %v", v)
	}
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: userDN, Changes: []AttrChange{{Op: OpDelete, Attr: "otherTelephone"}}}); err != nil {
		t.Fatalf("delete 属性: %v", err)
	}
	if v, _ := lb.entryAttr(t, userDN, "otherTelephone"); len(v) != 0 {
		t.Fatalf("delete 属性后 = %v", v)
	}
	if r1.WhenChanged == "" {
		t.Fatalf("写后应带 whenChanged: %+v", r1)
	}

	// rename（低风险）
	rn, err := lb.svc.RenameEntry(ctx, op, RenameRequest{DomainID: lb.domID, DN: userDN, NewRDN: "CN=w1r"})
	if err != nil || !ldapx.SameDN(rn.DN, "CN=w1r,"+ou) {
		t.Fatalf("rename: %+v %v", rn, err)
	}
	if _, ok := lb.entryAttr(t, userDN, "cn"); ok {
		t.Fatal("旧 DN 应已不存在")
	}

	// move 到子 OU（叶子对象，低风险）
	sub, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "OU=sub", ObjectClasses: []string{"top", "organizationalUnit"}})
	if err != nil {
		t.Fatal(err)
	}
	mv, err := lb.svc.MoveEntry(ctx, op, MoveRequest{DomainID: lb.domID, DN: rn.DN, NewParentDN: sub.DN})
	if err != nil || !ldapx.SameDN(mv.DN, "CN=w1r,"+sub.DN) {
		t.Fatalf("move: %+v %v", mv, err)
	}
	if _, ok := lb.entryAttr(t, mv.DN, "cn"); !ok {
		t.Fatal("移动后应能在新位置读到")
	}

	// delete 叶子条目：始终高风险 → 确认一次
	before = lb.conf.count()
	if _, err := lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: mv.DN}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if lb.conf.count() != before+1 {
		t.Fatalf("删除应弹一次确认，实际 %d→%d", before, lb.conf.count())
	}
	if _, ok := lb.entryAttr(t, mv.DN, "cn"); ok {
		t.Fatal("删除后条目仍在")
	}

	// 两段式审计：每类写动作都有 判定(allowed) + 结果(ok)
	for _, act := range []string{access.ActDirectoryAdd, access.ActDirectoryModify, access.ActDirectoryRename, access.ActDirectoryMove, access.ActDirectoryDelete} {
		var dec, out int
		for _, r := range lb.auditRecs(t, act) {
			switch {
			case r.Phase == store.PhaseDecision && r.Result == store.ResultAllowed:
				dec++
			case r.Phase == store.PhaseOutcome && r.Result == store.ResultOK:
				out++
			}
		}
		if dec == 0 || dec != out {
			t.Errorf("%s 审计：判定 %d 条、结果 %d 条（应成对）", act, dec, out)
		}
	}
}

func TestLabWriteRecursiveDeleteAndNonLeaf(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	parent, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "OU=tree", ObjectClasses: []string{"top", "organizationalUnit"}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: parent.DN, RDN: fmt.Sprintf("OU=c%d", i), ObjectClasses: []string{"top", "organizationalUnit"}}); err != nil {
			t.Fatal(err)
		}
	}
	before := lb.conf.count()
	_, err = lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: parent.DN})
	if codeOf(err) != CodeWriteNotLeaf {
		t.Fatalf("非叶子且未递归应报 not_leaf: %v", err)
	}
	if lb.conf.count() != before {
		t.Fatal("非叶子预检失败不应弹确认框")
	}
	res, err := lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: parent.DN, Recursive: true})
	if err != nil {
		t.Fatalf("递归删除: %v", err)
	}
	if res.Deleted < 4 {
		t.Fatalf("应报告至少删除 4 个条目: %+v", res)
	}
	if lb.conf.count() != before+1 {
		t.Fatal("递归删除应只弹一次确认")
	}
	lb.conf.mu.Lock()
	last := lb.conf.reqs[len(lb.conf.reqs)-1]
	lb.conf.mu.Unlock()
	if last.Risk != access.RiskHigh || len(last.Risks) == 0 || len(last.Risks) != len(last.RisksEN) || last.SummaryEN == "" || len(last.Targets) != 1 || last.Digest == "" {
		t.Fatalf("确认请求不完整: %+v", last)
	}
	if _, ok := lb.entryAttr(t, parent.DN, "cn"); ok {
		t.Fatal("子树应已删除")
	}
}

func TestLabWriteDeclinedConfirmDoesNotWrite(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	leaf, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "OU=keep", ObjectClasses: []string{"top", "organizationalUnit"}})
	if err != nil {
		t.Fatal(err)
	}
	lb.conf.set(false)
	_, err = lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: leaf.DN})
	if codeOf(err) != "access.confirm_declined" || !errors.Is(err, access.ErrDenied) {
		t.Fatalf("应被拒: %v", err)
	}
	if _, ok := lb.entryAttr(t, leaf.DN, "ou"); !ok {
		t.Fatal("确认被拒后条目不应被删除")
	}
	// 拒绝留了审计（denied 判定），没有 outcome。
	var denied, outcome int
	for _, r := range lb.auditRecs(t, access.ActDirectoryDelete) {
		if r.Phase == store.PhaseDecision && r.Result == store.ResultDenied {
			denied++
		}
		if r.Phase == store.PhaseOutcome {
			outcome++
		}
	}
	if denied != 1 || outcome != 0 {
		t.Fatalf("denied=%d outcome=%d", denied, outcome)
	}
}

func TestLabWriteReadOnlyAndExpiry(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	target, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "OU=ro", ObjectClasses: []string{"top", "organizationalUnit"}})
	if err != nil {
		t.Fatal(err)
	}
	try := func(label, code string) {
		t.Helper()
		calls := map[string]func() error{
			"add": func() error {
				_, e := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "OU=x", ObjectClasses: []string{"top", "organizationalUnit"}})
				return e
			},
			"modify": func() error {
				_, e := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: target.DN, Changes: []AttrChange{{Op: OpReplace, Attr: "description", Values: []string{"x"}}}})
				return e
			},
			"rename": func() error {
				_, e := lb.svc.RenameEntry(ctx, op, RenameRequest{DomainID: lb.domID, DN: target.DN, NewRDN: "OU=ro2"})
				return e
			},
			"move": func() error {
				_, e := lb.svc.MoveEntry(ctx, op, MoveRequest{DomainID: lb.domID, DN: target.DN, NewParentDN: labBase})
				return e
			},
			"delete": func() error {
				_, e := lb.svc.DeleteEntry(ctx, op, DeleteRequest{DomainID: lb.domID, DN: target.DN})
				return e
			},
		}
		for name, fn := range calls {
			if err := fn(); codeOf(err) != code || !errors.Is(err, access.ErrDenied) {
				t.Errorf("%s/%s 应被只读拒绝: %v", label, name, err)
			}
		}
		if _, ok := lb.entryAttr(t, target.DN, "ou"); !ok {
			t.Fatalf("%s：目标条目不应被改动", label)
		}
		if v, _ := lb.entryAttr(t, target.DN, "description"); len(v) != 0 {
			t.Fatalf("%s：description 不应被写入: %v", label, v)
		}
	}

	// 1) 显式回到只读
	if err := lb.g.SetReadOnly(ctx, op, true); err != nil {
		t.Fatal(err)
	}
	try("只读", "access.read_only")

	// 2) 重新开启写模式后，时钟越过到期时间 → 拒绝（不依赖定时器）
	if err := lb.g.EnableWriteMode(ctx, op, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: target.DN, Changes: []AttrChange{{Op: OpReplace, Attr: "description", Values: []string{"ok"}}}}); err != nil {
		t.Fatalf("写模式内应可写: %v", err)
	}
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: target.DN, Changes: []AttrChange{{Op: OpDelete, Attr: "description"}}}); err != nil {
		t.Fatal(err)
	}
	lb.g.SetClock(func() time.Time { return time.Now().Add(access.DefaultWriteWindow + time.Minute) })
	try("写模式到期", "access.write_expired")

	// 拒绝都有审计，且没有产生任何 outcome=ok 的写记录对应的额外变更。
	var denied int
	for _, act := range []string{access.ActDirectoryAdd, access.ActDirectoryModify, access.ActDirectoryRename, access.ActDirectoryMove, access.ActDirectoryDelete} {
		for _, r := range lb.auditRecs(t, act) {
			if r.Phase == store.PhaseDecision && r.Result == store.ResultDenied {
				denied++
			}
		}
	}
	if denied < 10 {
		t.Fatalf("两轮 × 5 类动作应至少有 10 条拒绝审计，实际 %d", denied)
	}
}

func TestLabWriteConflictAndPasswordAndAudit(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	obj, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "CN=c1", ObjectClasses: []string{"top", "person", "organizationalPerson", "contact"}, Attributes: []AttrChange{{Attr: "sn", Values: []string{"c1"}}}})
	if err != nil {
		t.Fatal(err)
	}
	// 第一次写拿到基线
	r1, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: obj.DN, Changes: setDesc("one")})
	if err != nil {
		t.Fatal(err)
	}
	// 他人（这里是我们自己的第二次写）改动后，用旧基线写 → 冲突，且没有写入
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: obj.DN, Changes: setDesc("two")}); err != nil {
		t.Fatal(err)
	}
	_, err = lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: obj.DN, Changes: setDesc("three"), Expect: Expect{USNChanged: r1.USNChanged, WhenChanged: r1.WhenChanged}})
	if codeOf(err) != CodeWriteConflict {
		t.Fatalf("应报 write_conflict: %v", err)
	}
	if v, _ := lb.entryAttr(t, obj.DN, "description"); len(v) != 1 || v[0] != "two" {
		t.Fatalf("冲突时不应写入: %v", v)
	}

	// 口令类属性：Guard 拒绝（不连接目录写），且不泄露值
	const pw = "Sup3r-Secret-Pw!"
	_, err = lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: obj.DN, Changes: []AttrChange{{Op: OpReplace, Attr: "unicodePwd", Values: []string{pw}}}})
	if codeOf(err) != CodePasswordAttribute {
		t.Fatalf("unicodePwd 应被拒绝: %v", err)
	}

	// 审计不含口令值，也不含任何写入值之外的明文凭据
	rs, _, _ := lb.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 500})
	for _, r := range rs {
		if strings.Contains(fmt.Sprint(r.Detail), pw) {
			t.Fatalf("审计泄露了口令: %+v", r)
		}
	}
}

// 域自身标为只读时，即使全局写模式已开启，写操作也被 Guard 拒绝（access.domain_read_only），且审计里有拒绝判定。
func TestLabWriteDomainReadOnlyDenied(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	lb.setDomainReadOnly(t, true)
	_, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: ou, Changes: []AttrChange{{Op: OpReplace, Attr: "description", Values: []string{"x"}}}})
	if codeOf(err) != "access.domain_read_only" {
		t.Fatalf("只读域上的写应被拒绝: %v", err)
	}
	if v, _ := lb.entryAttr(t, ou, "description"); len(v) != 0 {
		t.Fatalf("被拒绝的写不应生效: %v", v)
	}
	lb.setDomainReadOnly(t, false)
}
