package directory

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/store"
)

const corpDN = "OU=Corp," + baseDN

func ldifSrc(s string) ImportSource {
	return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }
}

// ldifEnv 在 setup 的基础上补齐架构里的常用属性与 OU=Corp，让 LDIF 检查能通过。
func ldifEnv(t *testing.T) *env {
	t.Helper()
	e := setup(t, 0)
	for _, n := range []string{"description", "displayName", "objectClass", "userAccountControl", "member", "unicodePwd", "sAMAccountName", "ou", "mail", "telephoneNumber"} {
		e.conn.schema = append(e.conn.schema, ldapx.Entry{DN: "CN=" + n + "," + schemaNC, Attributes: map[string][]string{
			"lDAPDisplayName": {n}, "attributeID": {"9.9." + n}, "searchFlags": {"0"}, "attributeSyntax": {"2.5.5.12"}, "isSingleValued": {"FALSE"}}})
	}
	e.conn.mu.Lock()
	e.conn.byDN[corpDN] = ldapx.Entry{DN: corpDN, Attributes: map[string][]string{"ou": {"Corp"}, "objectClass": {"top", "organizationalUnit"}}}
	e.conn.mu.Unlock()
	return e
}

const sampleLDIF = `version: 1

dn: CN=bob,OU=Corp,DC=lab,DC=test
changetype: add
objectClass: top
objectClass: person
cn: bob
description: new user

dn: CN=alice,OU=Corp,DC=lab,DC=test
changetype: modify
replace: description
description: changed
-

`

func (e *env) previewDigest(t *testing.T, src string) ImportPlan {
	t.Helper()
	p, err := e.svc.PreviewLDIF(context.Background(), local, "d1", ldifSrc(src))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPreviewLDIFListsChangesAndWritesNothing(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	p := e.previewDigest(t, sampleLDIF) // 只读模式下也能预览
	if p.Counts.Total != 2 || p.Counts.Add != 1 || p.Counts.Modify != 1 || p.Counts.Invalid != 0 {
		t.Fatalf("counts = %+v", p.Counts)
	}
	if p.Writable || !p.Secure || len(p.Digest) != 64 || p.PlanDigest == "" {
		t.Fatalf("plan = %+v", p)
	}
	if len(p.Items) != 2 || p.Items[0].Type != "add" || p.Items[1].Type != "modify" {
		t.Fatalf("items = %+v", p.Items)
	}
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("预览不得写入或弹框: %v %d", e.writes(), e.conf.n)
	}
}

func TestPreviewLDIFFlagsInvalidRecordsWithLine(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	src := `dn: CN=bob,OU=Corp,DC=lab,DC=test
changetype: add
objectClass: top
cn: bob
bogusAttr: x

dn: CN=ghost,OU=Corp,DC=lab,DC=test
changetype: modify
replace: description
description: x
-

dn: CN=oops
this line has no colon
`
	p := e.previewDigest(t, src)
	if p.Counts.Total != 3 || p.Counts.Invalid != 3 {
		t.Fatalf("counts = %+v items=%+v", p.Counts, p.Items)
	}
	for _, it := range p.Items {
		if it.Status != ImportInvalid || it.Reason == "" {
			t.Fatalf("item = %+v", it)
		}
	}
	if p.Items[2].Line == 0 {
		t.Fatalf("语法错误应带行号: %+v", p.Items)
	}
}

func TestPreviewLDIFMasksSensitiveValues(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	src := `dn: CN=pc1,OU=Corp,DC=lab,DC=test
changetype: modify
replace: ms-Mcs-AdmPwd
ms-Mcs-AdmPwd: TopSecretValue1!
-

`
	p := e.previewDigest(t, src)
	b := new(bytes.Buffer)
	for _, it := range p.Items {
		b.WriteString(strings.Join(it.Lines, "\n"))
	}
	if strings.Contains(b.String(), "TopSecretValue1!") {
		t.Fatalf("预览泄露了敏感值: %s", b.String())
	}
}

func TestImportLDIFRequiresPlanAndWriteMode(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	ctx := context.Background()
	p := e.previewDigest(t, sampleLDIF)
	if _, err := e.svc.ImportLDIF(ctx, local, "d1", ldifSrc(sampleLDIF), ImportOptions{}, nil); err == nil {
		t.Fatal("缺少预览摘要应拒绝")
	}
	_, err := e.svc.ImportLDIF(ctx, local, "d1", ldifSrc(sampleLDIF), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	wantCode(t, err, "access.read_only")
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("只读下不得写入或弹框: %v %d", e.writes(), e.conf.n)
	}
}

func TestImportLDIFRunsAllWithOneConfirmAndPerRecordAudit(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	ctx := context.Background()
	p := e.previewDigest(t, sampleLDIF)
	var last ImportProgress
	res, err := e.svc.ImportLDIF(ctx, local, "d1", ldifSrc(sampleLDIF), ImportOptions{PlanDigest: p.PlanDigest}, func(pr ImportProgress) { last = pr })
	if err != nil {
		t.Fatal(err)
	}
	if res.Succeeded != 2 || res.Failed != 0 || res.NotExecuted != 0 || res.Stopped || res.Digest != p.Digest {
		t.Fatalf("res = %+v", res)
	}
	if last.Done != 2 || last.Total != 2 {
		t.Fatalf("progress = %+v", last)
	}
	if w := e.writes(); len(w) != 2 || !strings.EqualFold(w[0], "add|CN=bob,OU=Corp,DC=lab,DC=test") || w[1] != "modify|"+aliceDN {
		t.Fatalf("writes = %v", w)
	}
	if e.conf.n != 1 {
		t.Fatalf("整个批次只应弹一次确认框，实际 %d", e.conf.n)
	}
	if n := len(e.auditFor(t, access.ActDirectoryImport)); n != 2 {
		t.Fatalf("批次应有判定+结果两段审计，实际 %d", n)
	}
	if n := len(e.auditFor(t, access.ActDirectoryAdd)); n != 2 {
		t.Fatalf("逐条 add 应有两段审计，实际 %d", n)
	}
	if n := len(e.auditFor(t, access.ActDirectoryModify)); n != 2 {
		t.Fatalf("逐条 modify 应有两段审计，实际 %d", n)
	}
}

func TestImportLDIFDeclinedWritesNothing(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	e.conf.answer = false
	p := e.previewDigest(t, sampleLDIF)
	_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(sampleLDIF), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err == nil || len(e.writes()) != 0 {
		t.Fatalf("拒绝确认后不得写入: err=%v writes=%v", err, e.writes())
	}
}

func TestImportLDIFRejectsChangedFile(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	p := e.previewDigest(t, sampleLDIF)
	changed := strings.Replace(sampleLDIF, "changed", "tampered", 1)
	_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(changed), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	wantCode(t, err, CodeWriteConflict)
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("文件变化后不得写入或弹框: %v %d", e.writes(), e.conf.n)
	}
}

func TestImportLDIFRefusesInvalidUnlessSkipped(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := sampleLDIF + `dn: CN=ghost,OU=Corp,DC=lab,DC=test
changetype: delete

`
	p := e.previewDigest(t, src)
	if p.Counts.Invalid != 1 {
		t.Fatalf("counts = %+v", p.Counts)
	}
	_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	wantCode(t, err, CodeWriteInvalid)
	if len(e.writes()) != 0 {
		t.Fatalf("writes = %v", e.writes())
	}
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, SkipInvalid: true}, nil)
	if err != nil || res.Succeeded != 2 || res.Skipped != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestImportLDIFStopsOnFirstErrorAndReportsNotExecuted(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := `dn: CN=alice,OU=Corp,DC=lab,DC=test
changetype: modify
replace: description
description: one
-

dn: CN=alice,OU=Corp,DC=lab,DC=test
changetype: modify
replace: description
description: two
-

dn: CN=alice,OU=Corp,DC=lab,DC=test
changetype: modify
replace: description
description: three
-

`
	p := e.previewDigest(t, src)
	e.conn.mu.Lock()
	e.conn.writeErr = errors.New("boom")
	e.conn.mu.Unlock()
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Stopped || res.Failed != 1 || res.Succeeded != 0 || res.NotExecuted != 2 || len(res.Failures) != 1 || res.Failures[0].Index != 1 {
		t.Fatalf("res = %+v", res)
	}
	// 继续模式：三条都尝试。
	res, err = e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, ContinueOnError: true}, nil)
	if err != nil || res.Stopped || res.Failed != 3 || res.NotExecuted != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	// 批次结果审计记失败。
	var failed bool
	for _, r := range e.auditFor(t, access.ActDirectoryImport) {
		if r.Phase == store.PhaseOutcome && r.Result != store.ResultOK {
			failed = true
		}
	}
	if !failed {
		t.Fatal("批次结果审计应记录失败")
	}
}

func TestImportLDIFAddExistingIsSkipped(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := `dn: ` + aliceDN + `
changetype: add
objectClass: top
objectClass: person
cn: alice

`
	p := e.previewDigest(t, src)
	if p.Counts.Skipped != 1 || p.Items[0].Status != ImportSkip {
		t.Fatalf("plan = %+v", p)
	}
	_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err == nil { // 没有可导入的记录
		t.Fatal("全部跳过时应提示没有可导入的记录")
	}
	if len(e.writes()) != 0 {
		t.Fatalf("writes = %v", e.writes())
	}
}

func TestImportLDIFDeleteAndRenameAreHighRiskCoveredByBatch(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := `dn: ` + aliceDN + `
changetype: modrdn
newrdn: CN=alice2
deleteoldrdn: 1

`
	p := e.previewDigest(t, src)
	if p.Counts.Rename != 1 || p.Counts.Invalid != 0 {
		t.Fatalf("plan = %+v", p)
	}
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil || res.Succeeded != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if w := e.writes(); len(w) != 1 || !strings.HasPrefix(strings.ToLower(w[0]), strings.ToLower("moddn|"+aliceDN+"|CN=alice2")) {
		t.Fatalf("writes = %v", w)
	}
	if e.conf.n != 1 {
		t.Fatalf("批次只确认一次: %d", e.conf.n)
	}
}

func TestImportLDIFUnicodePwdValueNeverLogged(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := `dn: ` + aliceDN + `
changetype: modify
replace: unicodePwd
unicodePwd:: UwBlAGMAcgBlAHQAMQAhAA==
-

`
	p := e.previewDigest(t, src)
	if p.Counts.HighRisk != 1 {
		t.Fatalf("unicodePwd 应是高风险: %+v", p.Counts)
	}
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil || res.Succeeded != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	for _, r := range e.audits(t) {
		b := string(r.Detail) + r.TargetID
		if strings.Contains(b, "UwBlAGMA") || strings.Contains(b, "Secret1") {
			t.Fatalf("审计泄露口令: %+v", r)
		}
	}
}

func TestExportLDIFExcludesSensitiveAndMergesRanges(t *testing.T) {
	e := ldifEnv(t)
	e.conn.users = []ldapx.Entry{
		{DN: "CN=pc1," + corpDN, Attributes: map[string][]string{"cn": {"pc1"}, "objectClass": {"top", "computer"}, laps: {lapsVal}, "unicodePwd": {"x"}, "description": {" lead space"}}},
		{DN: "CN=grp," + corpDN, Attributes: map[string][]string{"cn": {"grp"}, "objectClass": {"top", "group"}, "member;range=0-1": {"CN=a," + baseDN, "CN=b," + baseDN}}},
	}
	e.conn.byDN["CN=grp,"+corpDN] = ldapx.Entry{DN: "CN=grp," + corpDN, Attributes: map[string][]string{"cn": {"grp"}, "objectClass": {"top", "group"}, "member": {"CN=a," + baseDN, "CN=b," + baseDN, "CN=c," + baseDN}}}
	var buf bytes.Buffer
	res, err := e.svc.ExportLDIF(context.Background(), local, ExportRequest{DomainID: "d1", BaseDN: corpDN, Scope: ScopeSub}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if res.Entries != 2 || strings.Contains(out, lapsVal) || strings.Contains(strings.ToLower(out), "unicodepwd:") || strings.Contains(out, "ms-Mcs-AdmPwd:") {
		t.Fatalf("敏感属性未被排除: %+v\n%s", res, out)
	}
	if len(res.ExcludedAttributes) == 0 {
		t.Fatal("应报告被排除的属性名")
	}
	if strings.Contains(out, ";range=") || strings.Count(out, "member: ") != 3 {
		t.Fatalf("范围属性应合并为基础名:\n%s", out)
	}
	if !strings.Contains(out, "description:: ") { // 以空格开头的值走 base64
		t.Fatalf("不安全值应 base64:\n%s", out)
	}
	if recs := e.auditFor(t, access.ActDirectoryExport); len(recs) != 2 {
		t.Fatalf("导出应有两段审计: %d", len(recs))
	}
	// 导出的文件可被自己的预览解析（往返）。
	e.withAlice("512")
	p := e.previewDigest(t, out)
	if p.Counts.Total != 2 || p.Counts.Add != 2 || p.Counts.Invalid != 0 {
		t.Fatalf("往返解析: %+v", p.Counts)
	}
}

func TestExportLDIFRejectsMCPAndBadFilter(t *testing.T) {
	e := ldifEnv(t)
	var buf bytes.Buffer
	if _, err := e.svc.ExportLDIF(context.Background(), access.MCP("t"), ExportRequest{DomainID: "d1"}, &buf); err == nil {
		t.Fatal("MCP 不得导出")
	}
	if _, err := e.svc.ExportLDIF(context.Background(), local, ExportRequest{DomainID: "d1", Filter: "(("}, &buf); err == nil || buf.Len() != 0 {
		t.Fatalf("坏过滤器应本地拦下: %v", err)
	}
}
