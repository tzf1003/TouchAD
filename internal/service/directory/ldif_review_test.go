package directory

import (
	"bytes"
	"context"
	"encoding/json"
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
	// 并且每条带自己的风险原因（中英），不只是 DN。
	checked := 0
	defer func() {
		if checked == 0 {
			t.Error("没有找到带 high_risk_records 的审计记录")
		}
	}()
	for _, r := range e.auditFor(t, access.ActDirectoryImport) {
		if r.Phase != store.PhaseDecision {
			continue
		}
		var wrap struct {
			Request struct {
				High []struct {
					DN      string   `json:"dn"`
					Risks   []string `json:"risks"`
					RisksEN []string `json:"risks_en"`
				} `json:"high_risk_records"`
			} `json:"request"`
		}
		if err := json.Unmarshal(r.Detail, &wrap); err != nil {
			t.Fatal(err)
		}
		d := wrap.Request
		if len(d.High) == 0 {
			continue // 同一动作的另一段审计（结果段）不带清单
		}
		if len(d.High) != 12 {
			t.Fatalf("high_risk_records = %d", len(d.High))
		}
		checked++
		for _, h := range d.High {
			if len(h.Risks) == 0 || len(h.Risks) != len(h.RisksEN) {
				t.Fatalf("%s 缺少风险原因: %+v", h.DN, h)
			}
		}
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
	if len(res.Failures) != 1 || res.Failures[0].Code != "access.write_expired" {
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

func TestIsPasswordAttributeCoversCredentialFamilies(t *testing.T) {
	for _, n := range []string{
		"unicodePwd", "UNICODEPWD;binary", "userPassword", "clearTextPassword", "msDS-ExecuteScriptPassword", "msDSExecuteScriptPassword",
		"msPKIAccountCredentials", "msPKI-AccountCredentials", "msPKIDPAPIMasterKeys", "msPKIRoamingTimeStamp", "msPKI-RoamingTimeStamp",
		"ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory", "msLAPS-EncryptedDSRMPassword", "msLAPS-FuturePassword",
		"supplementalCredentials", "dBCSPwd", "ntPwdHistory", "lmPwdHistory", "unixUserPassword", "msSFU30Password", "msDS-ManagedPassword",
		"1.2.840.113556.1.4.90", "OID.1.2.840.113556.1.4.090", "1.2.840.113556.1.4.90;binary", "2.5.4.35",
	} {
		if !IsPasswordAttribute(n) {
			t.Errorf("%q 应被视为口令类属性", n)
		}
	}
	for _, n := range []string{"cn", "description", "pwdLastSet", "lockoutTime", "msPKI-Template-Schema-Version", "mail", "userAccountControl"} {
		if IsPasswordAttribute(n) {
			t.Errorf("%q 不应被视为口令类属性", n)
		}
	}
}

// 执行时的风险原因必须是预览里列出（并被确认）的子集：级别相同、原因更多也要拒绝。
func TestRiskCoveredComparesReasonSetsNotJustLevel(t *testing.T) {
	var a, b WriteRisk
	a.add("原因甲", "A")
	b.add("原因甲", "A")
	b.add("原因乙", "B")
	cases := []struct {
		name     string
		previewH bool
		preview  []string
		exec     WriteRisk
		want     bool
	}{
		{"完全一致", true, []string{"原因甲"}, a, true},
		{"执行时原因更少", true, []string{"原因甲", "原因乙"}, a, true},
		{"同为高风险但多出一个原因", true, []string{"原因甲"}, b, false},
		{"预览非高风险、执行高风险", false, nil, a, false},
		{"执行非高风险", true, []string{"原因甲"}, WriteRisk{}, true},
		{"预览非高风险、执行非高风险", false, nil, WriteRisk{}, true},
	}
	for _, c := range cases {
		ctx := withRecordRisk(context.Background(), c.previewH, c.preview)
		if got := riskCovered(ctx, c.exec); got != c.want {
			t.Errorf("%s: riskCovered = %v，应为 %v", c.name, got, c.want)
		}
	}
	// 不在导入批次里（没有记录风险上下文）的普通写操作：高风险不被视为已覆盖，由 Guard 自己的确认流程处理。
	if riskCovered(context.Background(), a) {
		t.Error("没有预览上下文时高风险不应被视为已覆盖")
	}
}

// 数字 OID 写法的口令属性同样不能通过导入写入。
func TestImportLDIFRejectsPasswordAttributeByOID(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	for _, attr := range []string{"1.2.840.113556.1.4.90", "msPKI-AccountCredentials", "clearTextPassword"} {
		src := "dn: " + aliceDN + "\nchangetype: modify\nreplace: " + attr + "\n" + attr + ": x\n-\n\n"
		p := e.previewDigest(t, src)
		if p.Counts.Invalid != 1 || p.Counts.HighRisk != 0 {
			t.Fatalf("%s 应为无效记录: %+v", attr, p.Counts)
		}
	}
	if len(e.writes()) != 0 {
		t.Fatal("不得写入")
	}
}

// B3：带 newsuperior 的 modrdn（移动）预览与执行的风险原因必须一致——预览就是高风险并列出「移动会改变组策略…」，执行成功。
func TestImportLDIFMoveWithNewSuperiorSucceeds(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.conn.mu.Lock()
	e.conn.byDN[ouDN] = ldapx.Entry{DN: ouDN, Attributes: map[string][]string{"ou": {"Sub"}, "objectClass": {"top", "organizationalUnit"}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"9"}}}
	e.conn.mu.Unlock()
	e.writable(t)
	src := "dn: " + aliceDN + "\nchangetype: modrdn\nnewrdn: CN=alice\ndeleteoldrdn: 1\nnewsuperior: " + ouDN + "\n\n"
	p := e.previewDigest(t, src)
	if p.Counts.Invalid != 0 || p.Counts.HighRisk != 1 {
		t.Fatalf("移动在预览里应是高风险: %+v", p.Counts)
	}
	found := false
	for _, r := range p.Risks {
		found = found || r.Text == riskMoveChangesPolicyZH
	}
	if !found {
		t.Fatalf("预览应列出移动的风险原因: %+v", p.Risks)
	}
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil || res.Succeeded != 1 || res.Stopped || res.Failed != 0 {
		t.Fatalf("移动应成功: res=%+v err=%v", res, err)
	}
	if w := e.writes(); len(w) != 1 || !strings.HasSuffix(w[0], "|"+ouDN) {
		t.Fatalf("writes = %v", w)
	}
}

// 真正的风险升级（确认之后对象变成受 AdminSDHolder 保护）时，移动仍要中止。
func TestImportLDIFMoveStopsOnRealEscalation(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.conn.mu.Lock()
	e.conn.byDN[ouDN] = ldapx.Entry{DN: ouDN, Attributes: map[string][]string{"ou": {"Sub"}, "objectClass": {"top", "organizationalUnit"}}}
	e.conn.mu.Unlock()
	e.writable(t)
	src := "dn: " + aliceDN + "\nchangetype: modrdn\nnewrdn: CN=alice\ndeleteoldrdn: 1\nnewsuperior: " + ouDN + "\n\n"
	p := e.previewDigest(t, src)
	e.conf.during = func() {
		e.conn.mu.Lock()
		defer e.conn.mu.Unlock()
		ent := e.conn.byDN[aliceDN]
		ent.Attributes["adminCount"] = []string{"1"}
		e.conn.byDN[aliceDN] = ent
	}
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Stopped || res.Succeeded != 0 || len(e.writes()) != 0 {
		t.Fatalf("风险升级必须中止: res=%+v writes=%v", res, e.writes())
	}
}

// 约束：预览（PreviewLDIF）与执行（MoveEntry/RenameEntry；LDIF modrdn 与之走同一个 relocateOpt）对同一次改名/移动
// 给出同样的风险。期望值写死、不调用 relocateRisk：预览漏掉原因，或执行与预览不一致，都会让它失败。
func TestRelocateRiskIsSharedByPreviewAndExec(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		src       string
		wantRisks []string // 预览里的风险原因（写死）
		wantLevel string   // 执行结果的风险等级（写死）
		exec      func(e *env) (WriteResult, error)
	}{
		{
			name:      "移动到另一个 OU",
			src:       "dn: " + aliceDN + "\nchangetype: modrdn\nnewrdn: CN=alice\ndeleteoldrdn: 1\nnewsuperior: " + ouDN + "\n\n",
			wantRisks: []string{riskMoveChangesPolicyZH},
			wantLevel: "high",
			exec: func(e *env) (WriteResult, error) {
				return e.svc.MoveEntry(ctx, local, MoveRequest{DomainID: "d1", DN: aliceDN, NewParentDN: ouDN, ForceHigh: true})
			},
		},
		{
			name:      "原地改名",
			src:       "dn: " + aliceDN + "\nchangetype: modrdn\nnewrdn: CN=alice2\ndeleteoldrdn: 1\n\n",
			wantRisks: nil,
			wantLevel: "low",
			exec: func(e *env) (WriteResult, error) {
				return e.svc.RenameEntry(ctx, local, RenameRequest{DomainID: "d1", DN: aliceDN, NewRDN: "CN=alice2"})
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// 预览与导入：预览原因必须逐条等于期望；执行时的原因必须已被预览覆盖，否则按风险升级中止。
			e := ldifEnv(t)
			e.withAlice("512")
			e.put(ouDN, map[string][]string{"ou": {"Sub"}, "objectClass": {"top", "organizationalUnit"}, "uSNChanged": {"9"}})
			e.writable(t)
			p := e.previewDigest(t, c.src)
			if got := riskTexts(p.Risks); fmt.Sprint(got) != fmt.Sprint(c.wantRisks) {
				t.Fatalf("预览原因 = %q，期望 %q", got, c.wantRisks)
			}
			res, err := e.svc.ImportLDIF(ctx, local, "d1", ldifSrc(c.src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
			if err != nil || res.Stopped || res.Succeeded != 1 {
				t.Fatalf("执行原因应已被预览覆盖、导入应成功: err=%v res=%+v", err, res)
			}
			// 执行：经写入接口执行同一操作，风险等级必须与期望一致。
			x := ldifEnv(t)
			x.withAlice("512")
			x.put(ouDN, map[string][]string{"ou": {"Sub"}, "objectClass": {"top", "organizationalUnit"}, "uSNChanged": {"9"}})
			x.writable(t)
			wr, err := c.exec(x)
			if err != nil || wr.Risk != c.wantLevel {
				t.Fatalf("执行风险等级 = %q（err=%v），期望 %q", wr.Risk, err, c.wantLevel)
			}
		})
	}
}

// 预览必须报告「移动到 Configuration 命名上下文」的风险（location(newDN)）：此前预览只看源位置，漏掉了目标位置。
// 对照组：移动到同一个域内的 OU 不带这条原因。
func TestPreviewFlagsMoveIntoConfigurationNC(t *testing.T) {
	const locText = "位于 Configuration/Schema 命名上下文：改动会影响整个林"
	sites := "CN=Sites," + configNC
	cases := []struct {
		name    string
		dst     string
		wantLoc bool
	}{
		{"移入 Configuration 命名上下文", sites, true},
		{"对照：移入同一域内的 OU", ouDN, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := ldifEnv(t)
			e.conn.mu.Lock()
			e.conn.configNC = configNC
			e.conn.mu.Unlock()
			e.withAlice("512")
			e.put(sites, map[string][]string{"cn": {"Sites"}, "objectClass": {"top", "container"}, "uSNChanged": {"9"}})
			e.put(ouDN, map[string][]string{"ou": {"Sub"}, "objectClass": {"top", "organizationalUnit"}, "uSNChanged": {"9"}})
			e.writable(t)
			src := "dn: " + aliceDN + "\nchangetype: modrdn\nnewrdn: CN=alice\ndeleteoldrdn: 1\nnewsuperior: " + c.dst + "\n\n"
			p := e.previewDigest(t, src)
			if p.Counts.Invalid != 0 || p.Counts.HighRisk != 1 {
				t.Fatalf("移动应是可执行的高风险: %+v", p.Counts)
			}
			got := riskTexts(p.Risks)
			if !hasText(got, riskMoveChangesPolicyZH) || hasText(got, locText) != c.wantLoc {
				t.Fatalf("预览原因 = %q，期望位置原因=%t", got, c.wantLoc)
			}
		})
	}
}
