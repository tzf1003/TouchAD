package directory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/store"
)

func (e *env) addUsers(n int, prefix string) []string {
	e.conn.mu.Lock()
	defer e.conn.mu.Unlock()
	var dns []string
	for i := 0; i < n; i++ {
		dn := fmt.Sprintf("CN=%s%02d,%s", prefix, i, corpDN)
		e.conn.byDN[dn] = ldapx.Entry{DN: dn, Attributes: map[string][]string{"cn": {fmt.Sprintf("%s%02d", prefix, i)}, "objectClass": {"top", "person", "user"},
			"userAccountControl": {"512"}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"100"}}}
		dns = append(dns, dn)
	}
	return dns
}

func deleteLDIF(dns []string) string {
	var b strings.Builder
	for _, dn := range dns {
		fmt.Fprintf(&b, "dn: %s\nchangetype: delete\n\n", dn)
	}
	return b.String()
}

// D1：LDIF 导入一律拒绝口令类属性（含 unicodePwd），改口令只能走专门流程。
func TestImportLDIFRejectsPasswordAttributes(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := `dn: ` + aliceDN + `
changetype: modify
replace: unicodePwd
unicodePwd:: UwBlAGMAcgBlAHQAMQAhAA==
-

dn: ` + aliceDN + `
changetype: modify
add: userPassword
userPassword: Secret1!
-

dn: CN=newbie,OU=Corp,DC=lab,DC=test
changetype: add
objectClass: top
objectClass: person
cn: newbie
unicodePwd:: UwBlAGMAcgBlAHQAMQAhAA==

`
	p := e.previewDigest(t, src)
	if p.Counts.Invalid != 3 || p.Counts.HighRisk != 0 {
		t.Fatalf("三条都应检查未通过: %+v items=%+v", p.Counts, p.Items)
	}
	for _, it := range p.Items {
		if it.Status != ImportInvalid || !strings.Contains(it.Reason, "口令") {
			t.Fatalf("应明确报口令类属性不支持: %+v", it)
		}
		if strings.Contains(strings.Join(it.Lines, "\n"), "UwBlAGMA") || strings.Contains(strings.Join(it.Lines, "\n"), "Secret1") {
			t.Fatalf("预览泄露口令: %+v", it)
		}
	}
	// 即便选择跳过检查失败的记录，也没有任何可导入的内容；不得弹框、不得写入。
	_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, SkipInvalid: true}, nil)
	wantCode(t, err, CodeWriteInvalid)
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("writes=%v confirms=%d", e.writes(), e.conf.n)
	}
}

// B2：确认框必须写明总数与各类计数，并逐条列出每一条高风险记录；被省略的只能是低风险记录。
func TestImportLDIFConfirmListsEveryHighRiskRecord(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	highs := e.addUsers(12, "hi")
	src := ""
	for i := 0; i < 25; i++ { // 25 条普通修改排在前面：旧实现只取文件前 20 个目标，高风险会被挤掉
		src += fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: description\ndescription: n%d\n-\n\n", aliceDN, i)
	}
	src += deleteLDIF(highs)
	p := e.previewDigest(t, src)
	if p.Counts.HighRisk != 12 || p.Counts.Total != 37 || p.HighRiskLimit != MaxHighRiskRecords {
		t.Fatalf("plan = %+v", p.Counts)
	}
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil || res.Succeeded != 37 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if e.conf.n != 1 {
		t.Fatalf("只应弹一次确认框: %d", e.conf.n)
	}
	cr := e.conf.last
	if cr.TargetsTotal != 37 {
		t.Fatalf("确认框应写明真实总数 37，得到 %d", cr.TargetsTotal)
	}
	for i, dn := range highs { // 高风险目标排在最前面，一个不缺
		if cr.Targets[i] != dn {
			t.Fatalf("Targets[%d] = %q，应为高风险 %q（高风险优先）", i, cr.Targets[i], dn)
		}
	}
	if len(cr.Targets) > maxBatchTargets {
		t.Fatalf("Targets 超过上限: %d", len(cr.Targets))
	}
	joined := strings.Join(cr.Risks, "\n")
	if !strings.Contains(cr.Risks[1], "37") || !strings.Contains(cr.Risks[1], "删除 12") || !strings.Contains(cr.Risks[1], "修改 25") || !strings.Contains(cr.Risks[1], "高风险 12") {
		t.Fatalf("总览行缺少总数/各类计数: %q", cr.Risks[1])
	}
	for _, dn := range highs {
		if !strings.Contains(joined, dn) {
			t.Fatalf("高风险记录 %s 没有出现在确认框风险项里:\n%s", dn, joined)
		}
	}
	if len(cr.RisksEN) != len(cr.Risks) {
		t.Fatalf("中英风险项条数须一致: %d vs %d", len(cr.RisksEN), len(cr.Risks))
	}
	// 审计的判定记录带完整高风险目标 DN。
	var found int
	for _, r := range e.auditFor(t, access.ActDirectoryImport) {
		if r.Phase == store.PhaseDecision {
			for _, dn := range highs {
				if strings.Contains(string(r.Detail), dn) {
					found++
				}
			}
		}
	}
	if found != 12 {
		t.Fatalf("审计判定记录应带 12 个高风险 DN，实际 %d", found)
	}
}

func TestImportLDIFRefusesTooManyHighRiskRecords(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	dns := e.addUsers(MaxHighRiskRecords+1, "x")
	src := deleteLDIF(dns)
	p := e.previewDigest(t, src)
	if p.Counts.HighRisk != MaxHighRiskRecords+1 {
		t.Fatalf("counts = %+v", p.Counts)
	}
	_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	wantCode(t, err, CodeWriteInvalid)
	if e.conf.n != 0 || len(e.writes()) != 0 {
		t.Fatalf("超限时不得弹框或写入: confirms=%d writes=%v", e.conf.n, e.writes())
	}
}

// 写模式在批次中途到期：后面的记录各自被 Guard 拒绝，批次停止并写明已执行/未执行，每条仍有审计。
func TestImportLDIFWriteModeExpiresMidBatch(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := ""
	for i := 0; i < 3; i++ {
		src += fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: description\ndescription: v%d\n-\n\n", aliceDN, i)
	}
	p := e.previewDigest(t, src)
	e.conn.mu.Lock()
	e.conn.afterWrite = func(string) { e.adv(access.DefaultWriteWindow + time.Hour) }
	e.conn.mu.Unlock()
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, ContinueOnError: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Succeeded != 1 || res.Failed != 1 || res.NotExecuted != 1 || !res.Stopped {
		t.Fatalf("res = %+v", res)
	}
	if len(res.Failures) != 1 || res.Failures[0].Code != "access.read_only" {
		t.Fatalf("失败明细应是只读拒绝: %+v", res.Failures)
	}
	if w := e.writes(); len(w) != 1 {
		t.Fatalf("到期后不得再写: %v", w)
	}
	var denied bool
	for _, r := range e.auditFor(t, access.ActDirectoryModify) {
		if r.Result == store.ResultDenied {
			denied = true
		}
	}
	if !denied {
		t.Fatal("被拒绝的那一条应有拒绝审计")
	}
}

// 确认框挂着期间文件被改：重新读取时发现与预览不一致，已执行的保留，其余不执行。
func TestImportLDIFFileChangedAfterConfirmStopsAndReports(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	orig := ""
	for i := 0; i < 3; i++ {
		orig += fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: description\ndescription: v%d\n-\n\n", aliceDN, i)
	}
	tampered := strings.Replace(orig, "description: v1", "description: EVIL", 1)
	p := e.previewDigest(t, orig)
	opens, switched := 0, false
	src := func() (io.ReadCloser, error) {
		opens++
		if switched {
			return ldifSrc(tampered)()
		}
		return ldifSrc(orig)()
	}
	// 第 1 次打开是导入前的重新分析；确认框期间切换成被改过的内容，第 2 次打开（执行遍）读到的就是新文件。
	e.conf.during = func() { switched = true }
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", src, ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Stopped || res.Succeeded != 1 || res.NotExecuted != 2 || !strings.Contains(res.StopReason, "变化") {
		t.Fatalf("res = %+v", res)
	}
	if w := e.writes(); len(w) != 1 {
		t.Fatalf("被改动的记录不得执行: %v", w)
	}
	if opens != 2 {
		t.Fatalf("opens = %d", opens)
	}
}

// 确认只覆盖预览里列出的高风险：确认之后目录变化使某条记录升级为高风险，必须停下（即使选了「出错继续」）。
func TestImportLDIFStopsWhenRiskEscalatesAfterPreview(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	grp := "CN=grp," + corpDN
	e.conn.mu.Lock()
	e.conn.byDN[grp] = ldapx.Entry{DN: grp, Attributes: map[string][]string{"cn": {"grp"}, "objectClass": {"top", "group"}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"7"}}}
	e.conn.mu.Unlock()
	e.writable(t)
	src := "dn: " + grp + "\nchangetype: modify\nadd: member\nmember: " + aliceDN + "\n-\n\n" +
		"dn: " + aliceDN + "\nchangetype: modify\nreplace: description\ndescription: later\n-\n\n"
	p := e.previewDigest(t, src)
	if p.Counts.HighRisk != 0 {
		t.Fatalf("预览时不应是高风险: %+v", p.Counts)
	}
	e.conf.during = func() { // 确认框期间，该组被加入 AdminSDHolder 保护
		e.conn.mu.Lock()
		defer e.conn.mu.Unlock()
		ent := e.conn.byDN[grp]
		ent.Attributes["adminCount"] = []string{"1"}
		e.conn.byDN[grp] = ent
	}
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, ContinueOnError: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Stopped || res.Failed != 1 || res.Succeeded != 0 || res.NotExecuted != 1 || len(e.writes()) != 0 {
		t.Fatalf("res=%+v writes=%v", res, e.writes())
	}
	_ = errors.Is
}

// 导入批次的 Grant 不能再去覆盖另一个导入请求（Covered 只覆盖逐条写操作）。
func TestCoveredCannotCoverImportAction(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	ctx := context.Background()
	batch, err := e.g.Check(ctx, access.Request{Actor: local, Action: access.ActDirectoryImport, DomainID: "d1", Risk: access.RiskHigh, Summary: "batch"})
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Finish(ctx, nil, nil)
	n := e.conf.n
	_, err = e.g.Check(ctx, access.Request{Actor: local, Action: access.ActDirectoryImport, DomainID: "d1", Risk: access.RiskHigh, Summary: "nested", Covered: batch})
	if !errors.Is(err, access.ErrDenied) {
		t.Fatalf("导入请求不得被导入批次覆盖: %v", err)
	}
	if e.conf.n != n {
		t.Fatal("被拒绝时不应弹框")
	}
}

// 评审：导出必须排除各种写法的敏感属性——带选项（;binary）、数字 OID（含前导零与 OID. 前缀）、
// 架构里 CONFIDENTIAL 的自定义属性，以及机密属性集读取失败时（fail closed）的未知自定义属性。
func TestExportLDIFExcludesOIDAndOptionVariants(t *testing.T) {
	e := ldifEnv(t)
	e.conn.users = []ldapx.Entry{{DN: "CN=pc1," + corpDN, Attributes: map[string][]string{
		"cn": {"pc1"}, "objectClass": {"top", "computer"}, "description": {"ok"},
		"unicodePwd;binary":          {"S1"},
		"1.2.840.113556.1.4.90":      {"S2"}, // unicodePwd 的 OID
		"OID.1.2.840.113556.1.4.090": {"S3"}, // OID. 前缀 + 前导零
		"msLAPS-Password":            {"S4"},
		"customSecret":               {"S6"}, // 不在静态清单；架构里标了 CONFIDENTIAL（下面登记）
		"9.9.9.9.99":                 {"S7"}, // 解析不到的数字 OID：按敏感处理
		"userCertificate;binary":     {"CERT"},
	}}}
	e.conn.schema = append(e.conn.schema, ldapx.Entry{DN: "CN=customSecret," + schemaNC, Attributes: map[string][]string{
		"lDAPDisplayName": {"customSecret"}, "attributeID": {"9.9.customSecret"}, "searchFlags": {"128"}}})
	var buf bytes.Buffer
	res, err := e.svc.ExportLDIF(context.Background(), local, ExportRequest{DomainID: "d1", BaseDN: corpDN, Scope: ScopeSub}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, secret := range []string{"S1", "S2", "S3", "S4", "S6", "S7"} {
		if strings.Contains(out, secret) {
			t.Fatalf("敏感值 %s 出现在导出里:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "description: ok") {
		t.Fatalf("普通属性应保留:\n%s", out)
	}
	if len(res.ExcludedAttributes) < 6 {
		t.Fatalf("被排除的属性名应逐个报告: %v", res.ExcludedAttributes)
	}
}

// 机密属性集读取失败时，除确定无害的少数属性外一律不导出（fail closed）。
func TestExportLDIFFailsClosedWhenConfidentialSetUnavailable(t *testing.T) {
	e := ldifEnv(t)
	e.conn.failConf.Store(true)
	e.conn.users = []ldapx.Entry{{DN: "CN=x," + corpDN, Attributes: map[string][]string{
		"cn": {"x"}, "objectClass": {"top", "person"}, "description": {"ok"}, "someCustomAttr": {"MAYBE-SECRET"}}}}
	var buf bytes.Buffer
	if _, err := e.svc.ExportLDIF(context.Background(), local, ExportRequest{DomainID: "d1", BaseDN: corpDN, Scope: ScopeSub}, &buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "MAYBE-SECRET") || !strings.Contains(buf.String(), "description: ok") {
		t.Fatalf("应只放行已知无害属性:\n%s", buf.String())
	}
}
