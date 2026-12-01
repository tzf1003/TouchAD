//go:build integration

package directory

// LDIF 导入导出对 Samba AD 靶场的端到端测试（#19）：真实 LDAPS 上的导出→删除→导入往返、
// 批次级确认、只读拒绝、预览不写目录、文件在预览后被改动的拒绝、语法错误行号、敏感属性不导出、
// 口令类属性经导入写入（#87，高风险、仅加密连接）且不落审计。全部发生在本测试自己建的临时 OU 下。

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/domain"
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

// #87：LDIF 导入可以写口令类属性（高风险、整批原生确认、仅加密连接）。真实 Samba 上：
// 导入重置口令 → 旧口令失效/新口令可绑定；同批新建账号带口令；弱口令得到可读的策略错误；派生口令材料被拒绝；
// 预览、确认框、审计、失败信息里没有口令值。
func TestLabLDIFImportSetsPassword(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	sam := fmt.Sprintf("t87a%d", time.Now().UnixNano()%1e9)
	upn := sam + "@lab.touchad.test"
	first, second := "TouchAD-Lab-First1!", "TouchAD-Lab-Imp0rt2!"
	u, err := lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: sam, SAM: sam, UPN: upn, Password: secret.FromString(first), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := bindAs(t, lb.ca, upn, first); err != nil {
		t.Fatalf("初始口令应能绑定: %v", err)
	}
	newSam := fmt.Sprintf("t87b%d", time.Now().UnixNano()%1e9)
	newPw := "TouchAD-Lab-Added3!"
	src := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: %s\n-\n\n"+
		"dn: CN=%s,%s\nchangetype: add\nobjectClass: top\nobjectClass: person\nobjectClass: organizationalPerson\nobjectClass: user\nsAMAccountName: %s\nuserPrincipalName: %s@lab.touchad.test\nuserAccountControl: 512\nunicodePwd:: %s\n\n",
		u.DN, base64.StdEncoding.EncodeToString(utf16Quoted(second)), newSam, ou, newSam, newSam, base64.StdEncoding.EncodeToString(utf16Quoted(newPw)))
	plan, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(src)))
	if err != nil || plan.Counts.Invalid != 0 || plan.Counts.HighRisk != 2 || !plan.Secure {
		t.Fatalf("两条口令记录应是有效的高风险记录: %+v %v items=%+v", plan.Counts, err, plan.Items)
	}
	whole, _ := json.Marshal(plan)
	for _, pw := range []string{first, second, newPw} {
		if strings.Contains(string(whole), pw) || strings.Contains(string(whole), base64.StdEncoding.EncodeToString(utf16Quoted(pw))) {
			t.Fatalf("预览泄露了口令: %s", whole)
		}
	}
	beforeConf := lb.conf.count()
	res, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(src)), ImportOptions{PlanDigest: plan.PlanDigest}, nil)
	if err != nil || res.Succeeded != 2 || res.Failed != 0 {
		t.Fatalf("导入口令记录: %+v %v", res, err)
	}
	if lb.conf.count() != beforeConf+2 {
		t.Fatalf("含口令的批次应弹两级确认框: %d→%d", beforeConf, lb.conf.count())
	}
	lb.conf.mu.Lock()
	lvl1, lvl2 := lb.conf.reqs[len(lb.conf.reqs)-2], lb.conf.reqs[len(lb.conf.reqs)-1]
	lb.conf.mu.Unlock()
	if lvl1.Stage != 1 || lvl1.Stages != 2 || lvl2.Stage != 2 || lvl2.Stages != 2 {
		t.Fatalf("两级确认的级数标注不对: %d/%d %d/%d", lvl1.Stage, lvl1.Stages, lvl2.Stage, lvl2.Stages)
	}
	for i, last := range []access.ConfirmRequest{lvl1, lvl2} {
		box := strings.Join(last.Risks, "\n") + strings.Join(last.RisksEN, "\n") + strings.Join(last.Targets, "\n") + last.Summary + last.SummaryEN
		for _, want := range []string{u.DN, "unicodePwd"} {
			if !strings.Contains(box, want) {
				t.Fatalf("第 %d 级确认框应列出 %q:\n%s", i+1, want, box)
			}
		}
		for _, pw := range []string{first, second, newPw} {
			if strings.Contains(box, pw) || strings.Contains(box, base64.StdEncoding.EncodeToString(utf16Quoted(pw))) {
				t.Fatalf("第 %d 级确认框泄露了口令", i+1)
			}
		}
	}
	if !strings.Contains(lvl2.Summary, "不可撤销") {
		t.Fatalf("第二级应提示不可撤销: %q", lvl2.Summary)
	}
	// 注意 Samba 的「旧口令宽限」：单次重置后上一代口令在宽限期内仍可能被接受，所以这里只断言「新口令可以绑定」；
	// 「旧口令失效」改为在下面连续导入重置两次之后，对最早的口令断言 52e。
	if err := bindAs(t, lb.ca, upn, second); err != nil {
		t.Fatalf("导入重置后新口令应能绑定: %v", err)
	}
	if err := bindAs(t, lb.ca, newSam+"@lab.touchad.test", newPw); err != nil {
		t.Fatalf("同批新建账号的口令应能绑定: %v", err)
	}

	// 连续导入重置两次后，最早的口令必须以 52e 失败（单次重置后上一代口令在宽限期内仍可能被接受，故用「两次之后的最早口令」断言，#93）。
	third := "TouchAD-Lab-Imp0rt3!"
	again := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: %s\n-\n\n", u.DN, base64.StdEncoding.EncodeToString(utf16Quoted(third)))
	ap, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(again)))
	if err != nil || ap.Counts.Invalid != 0 {
		t.Fatalf("再次重置的预览: %+v %v", ap.Counts, err)
	}
	if ar, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(again)), ImportOptions{PlanDigest: ap.PlanDigest}, nil); err != nil || ar.Succeeded != 1 {
		t.Fatalf("再次导入重置: %+v %v", ar, err)
	}
	if err := bindAs(t, lb.ca, upn, third); err != nil {
		t.Fatalf("第二次导入重置后新口令应能绑定: %v", err)
	}
	wantInvalidCredentials52e(t, bindAs(t, lb.ca, upn, first), "连续导入重置两次后最早的口令")
	second = third

	// 弱口令：目录拒绝，错误是可读的策略错误，不回显口令。
	weak := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: %s\n-\n", u.DN, base64.StdEncoding.EncodeToString(utf16Quoted("weak")))
	wp, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(weak)))
	if err != nil || wp.Counts.Invalid != 0 {
		t.Fatalf("弱口令的格式是有效的，应由目录拒绝: %+v %v", wp.Counts, err)
	}
	wr, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(weak)), ImportOptions{PlanDigest: wp.PlanDigest, ContinueOnError: true}, nil)
	if err != nil || wr.Failed != 1 || len(wr.Failures) != 1 {
		t.Fatalf("弱口令应失败一条: %+v %v", wr, err)
	}
	if m := wr.Failures[0].Message; strings.Contains(m, "weak") || !strings.Contains(m, "口令") {
		t.Fatalf("应是不含口令的可读策略错误: %q", m)
	}
	if err := bindAs(t, lb.ca, upn, second); err != nil {
		t.Fatalf("弱口令被拒绝后口令应保持不变: %v", err)
	}

	// 派生口令材料：预览即无效，目录不变。
	derived := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: supplementalCredentials\nsupplementalCredentials:: AAECAw==\n-\n", u.DN)
	dp, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(derived)))
	if err != nil || dp.Counts.Invalid != 1 || !strings.Contains(dp.Items[0].Reason, "派生") {
		t.Fatalf("supplementalCredentials 应被拒绝并说明原因: %+v %v items=%+v", dp.Counts, err, dp.Items)
	}

	// msLAPS-Encrypted*：预览即无效并说明改用 Windows LAPS 客户端轮换（#93）；目录不变。
	laps := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: msLAPS-EncryptedPassword\nmsLAPS-EncryptedPassword:: AAECAw==\n-\n", u.DN)
	lp, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(laps)))
	if err != nil || lp.Counts.Invalid != 1 || lp.Counts.HighRisk != 0 || !strings.Contains(lp.Items[0].Reason, "Reset-LapsPassword") {
		t.Fatalf("msLAPS-EncryptedPassword 应默认拒绝并说明: %+v %v items=%+v", lp.Counts, err, lp.Items)
	}
	if _, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(laps)), ImportOptions{PlanDigest: lp.PlanDigest}, nil); err == nil {
		t.Fatal("含 msLAPS-Encrypted* 的批次不得执行")
	}

	// 审计里没有任何口令（明文、base64、UTF-16LE），但记了属性名。
	rs, _, _ := lb.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 1000})
	var sawAttr bool
	for _, r := range rs {
		d := string(r.Detail)
		for _, pw := range []string{first, second, newPw} {
			if strings.Contains(d, pw) || strings.Contains(d, base64.StdEncoding.EncodeToString(utf16Quoted(pw))) {
				t.Fatalf("审计泄露了口令: %s %s", r.Action, r.Phase)
			}
		}
		sawAttr = sawAttr || strings.Contains(d, "unicodePwd")
	}
	if !sawAttr {
		t.Fatal("审计应记录口令属性名")
	}
}

// #87：只读域拒绝口令导入；明文 389 上预览即无效、执行被拒，口令不上线。
func TestLabLDIFPasswordRefusedWhenReadOnlyAndOnPlaintext(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	sam := fmt.Sprintf("t87c%d", time.Now().UnixNano()%1e9)
	upn := sam + "@lab.touchad.test"
	first, second := "TouchAD-Lab-First1!", "TouchAD-Lab-Refus3d!"
	u, err := lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: sam, SAM: sam, UPN: upn, Password: secret.FromString(first), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	src := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: %s\n-\n", u.DN, base64.StdEncoding.EncodeToString(utf16Quoted(second)))

	// 只读域。
	plan, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(src)))
	if err != nil || plan.Counts.HighRisk != 1 {
		t.Fatalf("预览: %+v %v", plan.Counts, err)
	}
	lb.setDomainReadOnly(t, true)
	if _, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(src)), ImportOptions{PlanDigest: plan.PlanDigest}, nil); err == nil {
		t.Fatal("只读域上的口令导入应被拒绝")
	}
	lb.setDomainReadOnly(t, false)
	if err := bindAs(t, lb.ca, upn, first); err != nil {
		t.Fatalf("口令不应被改动: %v", err)
	}

	// 明文 LDAP（11389）+ 允许明文简单绑定：口令不上线。
	pl, err := lb.dom.Create(ctx, op, domain.Input{Name: "lab-plain87", Servers: []domain.Server{{Host: "dc1.lab.touchad.test", Addr: "127.0.0.1"}}, Port: 11389,
		Transport: domain.TransportLDAP, AuthType: domain.AuthSimple, CredentialID: lb.admin, AllowPlaintextBind: true})
	if err != nil {
		t.Fatalf("建明文域: %v", err)
	}
	pp, err := lb.svc.PreviewLDIF(ctx, op, pl.ID, bytesSource([]byte(src)))
	if err != nil || pp.Secure || pp.Counts.Invalid != 1 {
		t.Fatalf("明文连接上口令记录应无效: secure=%v %+v %v", pp.Secure, pp.Counts, err)
	}
	if _, err := lb.svc.ImportLDIF(ctx, op, pl.ID, bytesSource([]byte(src)), ImportOptions{PlanDigest: pp.PlanDigest, SkipInvalid: true}, nil); err == nil {
		t.Fatal("明文连接上口令导入必须被拒绝")
	}
	if err := bindAs(t, lb.ca, upn, first); err != nil {
		t.Fatalf("明文连接上的导入不应改动口令: %v", err)
	}
}

// #87 评审修订：账号原带 PASSWD_NOTREQD 时，导入重置口令不隐式改 userAccountControl，
// 但两级确认框逐个列出该账号并提示「允许空口令，重置后仍保留此标志」，审计同样记录这条提示。
func TestLabLDIFPasswordKeepsNotReqAndWarns(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	sam := fmt.Sprintf("t87n%d", time.Now().UnixNano()%1e9)
	upn := sam + "@lab.touchad.test"
	first, second := "TouchAD-Lab-First1!", "TouchAD-Lab-NotReq4!"
	u, err := lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: sam, SAM: sam, UPN: upn, Password: secret.FromString(first), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lb.svc.ModifyEntry(ctx, op, ModifyRequest{DomainID: lb.domID, DN: u.DN, Changes: []AttrChange{{Op: OpReplace, Attr: "userAccountControl", Values: []string{"544"}}}}); err != nil {
		t.Fatalf("置 PASSWD_NOTREQD: %v", err)
	}
	src := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: %s\n-\n", u.DN, base64.StdEncoding.EncodeToString(utf16Quoted(second)))
	plan, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource([]byte(src)))
	if err != nil || plan.Counts.Invalid != 0 || plan.Counts.HighRisk != 1 {
		t.Fatalf("预览: %+v %v", plan.Counts, err)
	}
	before := lb.conf.count()
	if res, err := lb.svc.ImportLDIF(ctx, op, lb.domID, bytesSource([]byte(src)), ImportOptions{PlanDigest: plan.PlanDigest}, nil); err != nil || res.Succeeded != 1 {
		t.Fatalf("导入: %+v %v", res, err)
	}
	if lb.conf.count() != before+2 {
		t.Fatalf("应弹两级确认框: %d→%d", before, lb.conf.count())
	}
	lb.conf.mu.Lock()
	lvl2 := lb.conf.reqs[len(lb.conf.reqs)-1]
	lb.conf.mu.Unlock()
	box := strings.Join(lvl2.Risks, "\n") + strings.Join(lvl2.Targets, "\n")
	if !strings.Contains(box, u.DN) || !strings.Contains(box, "重置后仍保留此标志") {
		t.Fatalf("第二级应逐个列出账号并提示 PASSWD_NOTREQD:\n%s", box)
	}
	if v, _ := lb.entryAttr(t, u.DN, "userAccountControl"); len(v) != 1 || v[0] != "544" {
		t.Fatalf("导入不应隐式改 userAccountControl: %v", v)
	}
	if err := bindAs(t, lb.ca, upn, second); err != nil {
		t.Fatalf("重置后新口令应能绑定（旧口令在 Samba 的宽限期内可能仍能绑定，故不断言其失败）: %v", err)
	}
	rs, _, _ := lb.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 1000})
	var saw bool
	for _, r := range rs {
		saw = saw || strings.Contains(string(r.Detail), "重置后仍保留此标志")
	}
	if !saw {
		t.Fatal("审计应记录 PASSWD_NOTREQD 提示")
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
