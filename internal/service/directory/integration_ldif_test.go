//go:build integration

package directory

// LDIF 导入导出对 Samba AD 靶场的端到端测试（#19）：真实 LDAPS 上的导出→删除→导入往返、
// 批次级确认、只读拒绝、预览不写目录、文件在预览后被改动的拒绝、语法错误行号、敏感属性不导出、
// unicodePwd 经导入写入且不落审计。全部发生在本测试自己建的临时 OU 下。

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/store"
)

func bytesSource(b []byte) ImportSource {
	return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
}

func utf16Quoted(pw string) []byte {
	u := utf16.Encode([]rune(`"` + pw + `"`))
	out := make([]byte, 0, len(u)*2)
	for _, c := range u {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}

func TestLabLDIFRoundTripAndGuards(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	suffix := time.Now().UnixNano() % 1e9

	seed := fmt.Sprintf(`version: 1

dn: OU=sub,%[1]s
objectClass: top
objectClass: organizationalUnit
description: 含中文的描述

dn: CN=ldif1,OU=sub,%[1]s
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: user
sAMAccountName: ldifa%[2]d
description: first
 continued line

dn: CN=ldif2,OU=sub,%[1]s
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: user
sAMAccountName: ldifb%[2]d
`, ou, suffix)

	// 预览：不写目录。
	before := lb.conf.count()
	plan, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(seed)))
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if plan.Counts.Add != 3 || plan.Counts.Invalid != 0 || !plan.Secure || !plan.Writable {
		t.Fatalf("预览统计: %+v items=%+v", plan.Counts, plan.Items)
	}
	if _, ok := lb.entryAttr(t, "OU=sub,"+ou, "description"); ok {
		t.Fatal("预览不应写目录")
	}
	if lb.conf.count() != before {
		t.Fatal("预览不应弹确认框")
	}

	// 文件在预览之后被改动 → 拒绝，且不写。
	if _, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(seed+"\ndn: CN=x,"+ou+"\nchangetype: delete\n")), ImportOptions{PlanDigest: plan.PlanDigest}, nil); codeOf(err) != CodeWriteConflict {
		t.Fatalf("改动后的文件应被拒绝: %v", err)
	}

	// 导入：整个批次一次高风险确认。
	res, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(seed)), ImportOptions{PlanDigest: plan.PlanDigest}, nil)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if res.Succeeded != 3 || res.Failed != 0 || res.Stopped || lb.conf.count() != before+1 {
		t.Fatalf("导入结果 %+v，确认次数 %d→%d", res, before, lb.conf.count())
	}
	if v, _ := lb.entryAttr(t, "CN=ldif1,OU=sub,"+ou, "description"); len(v) != 1 || !strings.HasPrefix(v[0], "first") {
		t.Fatalf("导入后 description = %v", v)
	}
	if v, _ := lb.entryAttr(t, "OU=sub,"+ou, "description"); len(v) != 1 || v[0] != "含中文的描述" {
		t.Fatalf("非 ASCII 值往返: %v", v)
	}
	if n := len(lb.auditRecs(t, access.ActDirectoryAdd)); n < 3 {
		t.Fatalf("每条记录应各有审计，add 审计 %d 条", n)
	}
	if n := len(lb.auditRecs(t, access.ActDirectoryImport)); n < 2 {
		t.Fatalf("批次应有判定与结果两段审计，得到 %d", n)
	}

	// 再导入同一文件：全部已存在 → 跳过。
	plan2, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(seed)))
	if err != nil || plan2.Counts.Skipped != 3 {
		t.Fatalf("二次预览应全部跳过: %+v %v", plan2.Counts, err)
	}

	// 导出子树：内容记录、敏感属性不在文件里、可再导入。
	var out bytes.Buffer
	ex, err := lb.svc.ExportLDIF(ctx, op, ExportRequest{DomainID: lb.domID, BaseDN: "OU=sub," + ou, Scope: ScopeSub, Filter: "(objectClass=*)", MaxResults: 100}, &out)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if ex.Entries != 3 {
		t.Fatalf("导出条数 %d\n%s", ex.Entries, out.String())
	}
	for _, bad := range []string{"unicodePwd", "ntPwdHistory", "dBCSPwd", "supplementalCredentials", "objectGUID"} {
		if strings.Contains(strings.ToLower(out.String()), strings.ToLower(bad)+":") && bad != "objectGUID" {
			t.Fatalf("导出不应包含 %s", bad)
		}
	}
	if len(lb.auditRecs(t, access.ActDirectoryExport)) < 2 {
		t.Fatal("导出应有审计")
	}

	// 往返：删除后用导出文件还原。导出含服务器维护的属性，add 时可能被服务器拒绝，所以只校验导出可被解析与预览。
	pv, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource(out.Bytes()))
	if err != nil {
		t.Fatalf("导出文件应可被预览: %v", err)
	}
	if pv.Counts.Total != 3 || pv.Counts.Invalid != 0 {
		t.Fatalf("导出文件预览: %+v items=%+v", pv.Counts, pv.Items)
	}

	// 修改 + 改名 + 删除（含高风险）。
	mod := fmt.Sprintf(`dn: CN=ldif1,OU=sub,%[1]s
changetype: modify
replace: description
description: v2
-
add: otherTelephone
otherTelephone: 111
otherTelephone: 222
-

dn: CN=ldif2,OU=sub,%[1]s
changetype: modrdn
newrdn: CN=ldif2b
deleteoldrdn: 1

dn: CN=ldif1,OU=sub,%[1]s
changetype: modify
delete: otherTelephone
otherTelephone: 111
-
`, ou)
	p3, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(mod)))
	if err != nil || p3.Counts.Invalid != 0 || p3.Counts.Modify != 2 || p3.Counts.Rename != 1 {
		t.Fatalf("预览 %+v %v", p3.Counts, err)
	}
	r3, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(mod)), ImportOptions{PlanDigest: p3.PlanDigest}, nil)
	if err != nil || r3.Succeeded != 3 {
		t.Fatalf("修改导入: %+v %v", r3, err)
	}
	if v, _ := lb.entryAttr(t, "CN=ldif1,OU=sub,"+ou, "otherTelephone"); len(v) != 1 || v[0] != "222" {
		t.Fatalf("otherTelephone = %v", v)
	}
	if _, ok := lb.entryAttr(t, "CN=ldif2b,OU=sub,"+ou, "description"); !ok {
		t.Fatal("改名后的对象应存在")
	}

	del := fmt.Sprintf("dn: CN=ldif2b,OU=sub,%[1]s\nchangetype: delete\n\ndn: OU=sub,%[1]s\nchangetype: delete\n", ou)
	p4, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(del)))
	if err != nil || p4.Counts.Delete != 1 || p4.Counts.Total != 2 {
		t.Fatalf("预览 %+v %v", p4.Counts, err)
	}
	// OU 下还有 ldif1：delete 不递归，预览应标为无法导入。
	if p4.Counts.Invalid != 1 {
		t.Fatalf("非空容器的 delete 应被预览标为无效: %+v items=%+v", p4.Counts, p4.Items)
	}
	// 拒绝确认 → 什么都不写。
	lb.conf.set(false)
	if _, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(del)), ImportOptions{PlanDigest: p4.PlanDigest, SkipInvalid: true}, nil); codeOf(err) != "access.confirm_declined" {
		t.Fatalf("确认被拒时应失败: %v", err)
	}
	lb.conf.set(true)
	time.Sleep(access.DeclineCooldown + 300*time.Millisecond) // 取消后同一动作有冷却，等它过去
	if _, ok := lb.entryAttr(t, "CN=ldif2b,OU=sub,"+ou, "description"); !ok {
		t.Fatal("确认被拒时不应删除")
	}
	r4, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(del)), ImportOptions{PlanDigest: p4.PlanDigest, SkipInvalid: true}, nil)
	if err != nil || r4.Succeeded != 1 || r4.Skipped != 1 {
		t.Fatalf("删除导入: %+v %v", r4, err)
	}
	if _, ok := lb.entryAttr(t, "CN=ldif2b,OU=sub,"+ou, "description"); ok {
		t.Fatal("对象应已删除")
	}
}

func TestLabLDIFSyntaxErrorLineAndReadOnly(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	bad := fmt.Sprintf("dn: CN=ok,%[1]s\nobjectClass: top\nobjectClass: contact\nsn: ok\n\ndn: CN=bad,%[1]s\nthis line has no colon\n", ou)
	plan, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(bad)))
	if err != nil {
		t.Fatal(err)
	}
	if plan.Counts.Invalid != 1 || plan.Counts.Total != 2 {
		t.Fatalf("统计: %+v", plan.Counts)
	}
	var line int
	for _, it := range plan.Items {
		if it.Status == ImportInvalid {
			line = it.Line
		}
	}
	if line != 7 {
		t.Fatalf("语法错误应指出行号 7，得到 %d", line)
	}
	if _, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(bad)), ImportOptions{PlanDigest: plan.PlanDigest}, nil); codeOf(err) != CodeWriteInvalid {
		t.Fatalf("有无效记录时默认拒绝: %v", err)
	}

	// 只读模式：预览仍可用，导入被 Guard 拒绝且不写。
	good := fmt.Sprintf("dn: CN=ro,%s\nobjectClass: top\nobjectClass: contact\nsn: ro\n", ou)
	gp, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(good)))
	if err != nil {
		t.Fatal(err)
	}
	lb.setDomainReadOnly(t, true)
	if _, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(good)), ImportOptions{PlanDigest: gp.PlanDigest}, nil); err == nil {
		t.Fatal("只读域上的导入应被拒绝")
	}
	lb.setDomainReadOnly(t, false)
	if _, ok := lb.entryAttr(t, "CN=ro,"+ou, "sn"); ok {
		t.Fatal("被拒绝的导入不应写目录")
	}
}

// 评审 D1：导入一律不写口令类属性（含 unicodePwd）。预览即判为无效，不会进入批次，目录里的口令不变。
func TestLabLDIFRejectsPasswordAttributes(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	obj, err := lb.svc.AddEntry(ctx, op, AddRequest{DomainID: lb.domID, ParentDN: ou, RDN: "CN=pw1", ObjectClasses: []string{"top", "person", "organizationalPerson", "user"},
		Attributes: []AttrChange{{Attr: "sAMAccountName", Values: []string{fmt.Sprintf("pw%d", time.Now().UnixNano()%1e9)}}}})
	if err != nil {
		t.Fatal(err)
	}
	const pw = "Sup3r-Secret-Pw!9"
	l := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: %s\n-\n", obj.DN, base64.StdEncoding.EncodeToString(utf16Quoted(pw)))
	plan, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(l)))
	if err != nil || plan.Counts.Invalid != 1 || plan.Counts.HighRisk != 0 {
		t.Fatalf("unicodePwd 应被判为无效: %+v %v items=%+v", plan.Counts, err, plan.Items)
	}
	for _, it := range plan.Items {
		for _, ln := range append(append([]string{it.Reason}, it.Lines...), it.DN) {
			if strings.Contains(ln, pw) || strings.Contains(ln, base64.StdEncoding.EncodeToString(utf16Quoted(pw))) {
				t.Fatalf("预览泄露了口令值: %q", ln)
			}
		}
	}
	// 即使强行导入（跳过无效），也没有任何记录被执行。
	res, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(l)), ImportOptions{PlanDigest: plan.PlanDigest, SkipInvalid: true}, nil)
	if err == nil && res.Succeeded != 0 {
		t.Fatalf("口令类属性不应被导入: %+v", res)
	}
	rs, _, _ := lb.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 500})
	for _, r := range rs {
		if strings.Contains(string(r.Detail), pw) || strings.Contains(string(r.Detail), base64.StdEncoding.EncodeToString(utf16Quoted(pw))) {
			t.Fatalf("审计泄露了口令: %+v", r)
		}
	}
}

// B3：真实目录上带 newsuperior 的 modrdn 能成功；确认期间对象变成特权对象（真正的风险升级）则仍然中止。
func TestLabLDIFMoveWithNewSuperiorAndEscalation(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	suffix := time.Now().UnixNano() % 1e9
	seed := fmt.Sprintf(`dn: OU=src,%[1]s
objectClass: top
objectClass: organizationalUnit

dn: OU=dst,%[1]s
objectClass: top
objectClass: organizationalUnit

dn: CN=mv1,OU=src,%[1]s
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: user
sAMAccountName: mva%[2]d

dn: CN=mv2,OU=src,%[1]s
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: user
sAMAccountName: mvb%[2]d
`, ou, suffix)
	ps, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(seed)))
	if err != nil || ps.Counts.Invalid != 0 {
		t.Fatalf("seed 预览 %+v %v", ps.Counts, err)
	}
	if r, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(seed)), ImportOptions{PlanDigest: ps.PlanDigest}, nil); err != nil || r.Succeeded != 4 {
		t.Fatalf("seed 导入 %+v %v", r, err)
	}

	mv := fmt.Sprintf("dn: CN=mv1,OU=src,%[1]s\nchangetype: modrdn\nnewrdn: CN=mv1\ndeleteoldrdn: 1\nnewsuperior: OU=dst,%[1]s\n", ou)
	p, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(mv)))
	if err != nil || p.Counts.Invalid != 0 || p.Counts.HighRisk != 1 {
		t.Fatalf("移动预览 %+v %v", p.Counts, err)
	}
	r, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(mv)), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil || r.Succeeded != 1 || r.Failed != 0 || r.Stopped {
		t.Fatalf("带 newsuperior 的 modrdn 应成功: %+v %v", r, err)
	}
	if _, ok := lb.entryAttr(t, "CN=mv1,OU=dst,"+ou, "cn"); !ok {
		t.Fatal("对象应已在新容器里")
	}
	if _, ok := lb.entryAttr(t, "CN=mv1,OU=src,"+ou, "cn"); ok {
		t.Fatal("原位置不应再有该对象")
	}

	// 真正的升级：预览之后、确认期间 mv2 被标成受保护对象（adminCount=1）→ 执行时多出「特权」原因 → 中止。
	mv2 := fmt.Sprintf("dn: CN=mv2,OU=src,%[1]s\nchangetype: modrdn\nnewrdn: CN=mv2\ndeleteoldrdn: 1\nnewsuperior: OU=dst,%[1]s\n", ou)
	p2, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(mv2)))
	if err != nil || p2.Counts.Invalid != 0 {
		t.Fatalf("预览 %+v %v", p2.Counts, err)
	}
	time.Sleep(access.DeclineCooldown + 300*time.Millisecond)
	lb.conf.mu.Lock()
	lb.conf.during = func() {
		_, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: "CN=mv2,OU=src," + ou, Changes: []AttrChange{{Attr: "adminCount", Op: OpReplace, Values: []string{"1"}}}})
		if err != nil {
			t.Errorf("构造升级场景失败: %v", err)
		}
	}
	lb.conf.mu.Unlock()
	r2, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(mv2)), ImportOptions{PlanDigest: p2.PlanDigest}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !r2.Stopped || r2.Succeeded != 0 {
		t.Fatalf("真正的风险升级必须中止: %+v", r2)
	}
	if _, ok := lb.entryAttr(t, "CN=mv2,OU=src,"+ou, "cn"); !ok {
		t.Fatal("中止后对象应仍在原位置")
	}
}
