package directory

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
)

// pwdWire 把口令编成 AD 要求的 unicodePwd 线上取值（UTF-16LE 的带引号口令）。
func pwdWire(pw string) string {
	u := utf16.Encode([]rune(`"` + pw + `"`))
	out := make([]byte, 0, len(u)*2)
	for _, c := range u {
		out = append(out, byte(c), byte(c>>8))
	}
	return string(out)
}

func pwdB64(pw string) string { return base64.StdEncoding.EncodeToString([]byte(pwdWire(pw))) }

// 全文里不得出现口令明文、unicodePwd 的 base64 与 UTF-16LE 原文。
func noPwdLeak(t *testing.T, what, text string, pws ...string) {
	t.Helper()
	for _, pw := range pws {
		for _, bad := range []string{pw, pwdB64(pw), pwdWire(pw)} {
			if strings.Contains(text, bad) {
				t.Fatalf("%s 泄露了口令（%q）:\n%s", what, bad, text)
			}
		}
	}
}

const (
	pwdA = "Sup3r-Secret-Pw!"
	pwdB = "An0ther-Secret#9"
	pwdC = "Clear-Text-Pw-3"
)

func passwordLDIF() string {
	return "dn: " + aliceDN + "\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: " + pwdB64(pwdA) + "\n-\n\n" +
		"dn: " + aliceDN + "\nchangetype: modify\nreplace: userPassword\nuserPassword: " + pwdC + "\n-\n\n" +
		"dn: CN=newbie," + corpDN + "\nchangetype: add\nobjectClass: top\nobjectClass: person\nobjectClass: user\ncn: newbie\nunicodePwd:: " + pwdB64(pwdB) + "\n\n"
}

// #87：口令类属性不再被整体拒绝，而是每条这样的记录都判为高风险；预览逐行遮蔽值。
func TestImportLDIFPasswordRecordsAreHighRiskAndMasked(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	p := e.previewDigest(t, passwordLDIF())
	if p.Counts.Invalid != 0 || p.Counts.HighRisk != 3 {
		t.Fatalf("三条都应是高风险且有效: %+v items=%+v", p.Counts, p.Items)
	}
	for _, it := range p.Items {
		if !it.HighRisk || it.Status == ImportInvalid {
			t.Fatalf("应为高风险: %+v", it)
		}
		noPwdLeak(t, "预览行", strings.Join(it.Lines, "\n")+it.Reason, pwdA, pwdB, pwdC)
	}
	whole, _ := json.Marshal(p)
	noPwdLeak(t, "整份预览", string(whole), pwdA, pwdB, pwdC)
	if !strings.Contains(string(whole), "口令类属性") {
		t.Fatalf("风险原因应点出口令类属性: %s", whole)
	}
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("预览不得写入或弹框: %v %d", e.writes(), e.conf.n)
	}
}

// 含口令的批次走两级原生确认（#87 评审）：第一级列出对象与属性名，第二级再确认不可撤销；任何一级都不含值；审计无值；服务器收到的是真实口令值。
func TestImportLDIFPasswordImportTwoLevelConfirmAndNeverLeaks(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := passwordLDIF()
	p := e.previewDigest(t, src)
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil || res.Succeeded != 3 || res.Failed != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if e.conf.n != 2 || len(e.conf.all) != 2 {
		t.Fatalf("含口令的批次应弹两级确认框: %d %d", e.conf.n, len(e.conf.all))
	}
	for i, cr := range e.conf.all {
		if cr.Risk != access.RiskHigh || cr.Stage != i+1 || cr.Stages != 2 {
			t.Fatalf("第 %d 个确认框应是高风险的 %d/2 级: %+v", i+1, i+1, cr)
		}
		box := strings.Join(cr.Risks, "\n") + strings.Join(cr.RisksEN, "\n") + strings.Join(cr.Targets, "\n") + cr.Summary + cr.SummaryEN
		noPwdLeak(t, "确认框", box, pwdA, pwdB, pwdC)
		for _, want := range []string{aliceDN, "CN=newbie," + corpDN, "unicodePwd", "userPassword"} {
			if !strings.Contains(box, want) {
				t.Fatalf("第 %d 级确认框应列出 %q:\n%s", i+1, want, box)
			}
		}
	}
	if s2 := e.conf.all[1]; !strings.Contains(s2.Summary+strings.Join(s2.Risks, ""), "不可撤销") || !strings.Contains(s2.SummaryEN+strings.Join(s2.RisksEN, ""), "cannot be undone") {
		t.Fatalf("第二级应强调不可撤销: %+v", s2)
	}
	if !strings.Contains(e.auditText(t), `"confirm_levels":2`) {
		t.Fatalf("审计应记录两级确认:\n%s", e.auditText(t))
	}
	// 服务器收到的是真实值（发出时刻的深拷贝）。
	var gotA, gotB, gotC bool
	e.conn.mu.Lock()
	for _, m := range e.conn.sent {
		for _, v := range m["unicodepwd"] {
			gotA = gotA || v == pwdWire(pwdA)
			gotB = gotB || v == pwdWire(pwdB)
		}
		for _, v := range m["userpassword"] {
			gotC = gotC || v == pwdC
		}
	}
	e.conn.mu.Unlock()
	if !gotA || !gotB || !gotC {
		t.Fatalf("目录没有收到预期的口令值: %v %v %v", gotA, gotB, gotC)
	}
	// 审计：判定与结果两段齐全，且没有口令（含 base64 与 UTF-16LE）。
	text := e.auditText(t)
	noPwdLeak(t, "审计", text, pwdA, pwdB, pwdC)
	for _, act := range []string{access.ActDirectoryImport, access.ActDirectoryModify, access.ActDirectoryAdd} {
		if len(e.auditFor(t, act)) == 0 {
			t.Fatalf("缺少 %s 的审计记录", act)
		}
	}
	if !strings.Contains(text, "unicodePwd") {
		t.Fatalf("审计应记录属性名:\n%s", text)
	}
	// 解析出的口令字符串在使用后已被清零：请求副本里不再有明文。
	e.conn.mu.Lock()
	defer e.conn.mu.Unlock()
	for _, ch := range e.conn.changes {
		for _, c := range ch {
			if IsPasswordAttribute(c.Attr) {
				for _, v := range c.Vals {
					noPwdLeak(t, "写入后残留的请求值", v, pwdA, pwdC)
				}
			}
		}
	}
}

// 口令值不出现在任何错误信息里（服务器拒绝、值非法）。
func TestImportLDIFPasswordErrorsNeverContainValues(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := "dn: " + aliceDN + "\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: " + pwdB64(pwdA) + "\n-\n\n"
	p := e.previewDigest(t, src)
	e.conn.writeErr = errors.New("simulated server failure")
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, ContinueOnError: true}, nil)
	out := ""
	if err != nil {
		out += err.Error()
	}
	for _, f := range res.Failures {
		out += f.Message
	}
	noPwdLeak(t, "错误信息", out+e.auditText(t), pwdA)
}

// 只读模式（含写模式到期）一律拒绝；没有写模式时不弹框、不写。
func TestImportLDIFPasswordRefusedInReadOnlyMode(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	src := passwordLDIF()
	p := e.previewDigest(t, src) // 预览在只读下可用
	if p.Counts.HighRisk != 3 {
		t.Fatalf("预览应显示 3 条高风险: %+v", p.Counts)
	}
	_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	wantCode(t, err, "access.read_only")
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("writes=%v confirms=%d", e.writes(), e.conf.n)
	}
}

// 第二级被拒绝 → 整批不写，也不执行任何记录；批次里没有口令时仍只弹一级（见 ldif_review_test）。
func TestImportLDIFPasswordSecondLevelDeclinedWritesNothing(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := passwordLDIF()
	p := e.previewDigest(t, src)
	e.conf.during = func() {
		e.conf.answer = e.conf.n < 2 // 第一级通过，第二级拒绝
	}
	_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	wantCode(t, err, "access.confirm_declined")
	if e.conf.n != 2 || len(e.writes()) != 0 {
		t.Fatalf("应弹到第二级且不写入: confirms=%d writes=%v", e.conf.n, e.writes())
	}
}

// 账号原本带 PASSWD_NOTREQD：导入不隐式改 userAccountControl；确认框（两级）逐个列出该账号并提示；审计记录该提示。
func TestImportLDIFPasswordKeepsNotReqAndWarns(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("544") // NORMAL_ACCOUNT | PASSWD_NOTREQD
	e.writable(t)
	src := "dn: " + aliceDN + "\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: " + pwdB64(pwdA) + "\n-\n\n"
	p := e.previewDigest(t, src)
	if p.Counts.Invalid != 0 || p.Counts.HighRisk != 1 {
		t.Fatalf("应有效且高风险: %+v %+v", p.Counts, p.Items)
	}
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil || res.Succeeded != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	for i, cr := range e.conf.all {
		box := strings.Join(cr.Risks, "\n") + strings.Join(cr.Targets, "\n")
		if !strings.Contains(box, aliceDN) || !strings.Contains(box, "该账号允许空口令") || !strings.Contains(box, "重置后仍保留此标志") {
			t.Fatalf("第 %d 级确认框应逐个列出账号并提示 PASSWD_NOTREQD:\n%s", i+1, box)
		}
		if en := strings.Join(cr.RisksEN, "\n"); !strings.Contains(en, "PASSWD_NOTREQD") || !strings.Contains(en, aliceDN) {
			t.Fatalf("英文确认框缺提示:\n%s", en)
		}
	}
	if len(e.conf.all) != 2 {
		t.Fatalf("两级: %d", len(e.conf.all))
	}
	// 不隐式改 userAccountControl：发出的请求里没有这个属性。
	e.conn.mu.Lock()
	for _, m := range e.conn.sent {
		if _, ok := m["useraccountcontrol"]; ok {
			t.Fatalf("导入不应隐式改 userAccountControl: %v", m)
		}
	}
	e.conn.mu.Unlock()
	// 审计记录该提示（批次判定 + 单条判定）。
	if text := e.auditText(t); strings.Count(text, "重置后仍保留此标志") < 3 || !strings.Contains(text, "notreqd_warning") {
		t.Fatalf("审计应记录 PASSWD_NOTREQD 提示(%d):\n%s", strings.Count(text, "重置后仍保留此标志"), text)
	}
	noPwdLeak(t, "审计", e.auditText(t), pwdA)
}

// 账号没有 PASSWD_NOTREQD 时不出现该提示。
func TestImportLDIFPasswordNoNotReqWarningWhenFlagAbsent(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := "dn: " + aliceDN + "\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: " + pwdB64(pwdA) + "\n-\n\n"
	p := e.previewDigest(t, src)
	if _, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil); err != nil {
		t.Fatal(err)
	}
	for _, cr := range e.conf.all {
		if strings.Contains(strings.Join(cr.Risks, ""), "允许空口令") {
			t.Fatalf("不应有 NOTREQD 提示: %v", cr.Risks)
		}
	}
}

// userPassword 的清除（delete / 空 replace）同样是口令类属性写入：高风险，明文连接上无效。
func TestImportLDIFUserPasswordClearIsPasswordWrite(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	for _, src := range []string{
		"dn: " + aliceDN + "\nchangetype: modify\ndelete: userPassword\n-\n\n",
		"dn: " + aliceDN + "\nchangetype: modify\nreplace: userPassword\n-\n\n",
	} {
		p := e.previewDigest(t, src)
		if p.Counts.Invalid != 0 || p.Counts.HighRisk != 1 {
			t.Fatalf("清除 userPassword 应是高风险: %+v %+v", p.Counts, p.Items)
		}
		res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
		if err != nil || res.Succeeded != 1 {
			t.Fatalf("res=%+v err=%v", res, err)
		}
		if got := len(e.conf.all); got%2 != 0 || got == 0 {
			t.Fatalf("口令属性（含清除）应走两级确认: %d", got)
		}
	}
	e.conn.insecure.Store(true)
	p := e.previewDigest(t, "dn: "+aliceDN+"\nchangetype: modify\ndelete: userPassword\n-\n\n")
	if p.Counts.Invalid != 1 {
		t.Fatalf("明文连接上清除口令属性应无效: %+v", p.Counts)
	}
}

// 操作员在原生确认框里拒绝 → 整批不写。
func TestImportLDIFPasswordDeclinedWritesNothing(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := passwordLDIF()
	p := e.previewDigest(t, src)
	e.conf.answer = false
	_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	wantCode(t, err, "access.confirm_declined")
	if len(e.writes()) != 0 {
		t.Fatalf("拒绝后不得写入: %v", e.writes())
	}
}

// 明文连接上口令记录预览即判无效，执行也被拒绝，不弹框、不写。
func TestImportLDIFPasswordRefusedOnPlaintextConnection(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	e.conn.insecure.Store(true)
	src := passwordLDIF()
	p := e.previewDigest(t, src)
	if p.Secure || p.Counts.Invalid != 3 {
		t.Fatalf("明文连接上应全部无效: secure=%v %+v", p.Secure, p.Counts)
	}
	_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, SkipInvalid: true}, nil)
	if err == nil {
		t.Fatal("明文连接上不得导入")
	}
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("writes=%v confirms=%d", e.writes(), e.conf.n)
	}
}

// 派生口令材料仍然拒绝并说明原因；整批在检查阶段就失败。
func TestImportLDIFDerivedPasswordAttributesStayRefused(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	for _, attr := range []string{"supplementalCredentials", "dBCSPwd", "ntPwdHistory", "lmPwdHistory", "msDS-ManagedPassword", "trustAuthIncoming",
		"msDS-KeyCredentialLink", "msTPM-OwnerInformation", "msFVE-KeyPackage", "msDS-ManagedPasswordId", "msPKI-CredentialRoamingTokens",
		"msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory", "msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory"} {
		src := "dn: " + aliceDN + "\nchangetype: modify\nreplace: " + attr + "\n" + attr + ":: AAECAw==\n-\n\n"
		p := e.previewDigest(t, src)
		if p.Counts.Invalid != 1 || p.Counts.HighRisk != 0 {
			t.Fatalf("%s 应无效: %+v", attr, p.Counts)
		}
		r := p.Items[0].Reason
		if !strings.Contains(r, attr) || !(strings.Contains(r, "派生") || strings.Contains(r, "LAPS")) {
			t.Fatalf("%s 应说明原因: %q", attr, r)
		}
		if strings.HasPrefix(attr, "msLAPS-Encrypted") && !strings.Contains(r, "LAPS") {
			t.Fatalf("%s 应给出 LAPS 专门说明: %q", attr, r)
		}
		_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, SkipInvalid: true}, nil)
		wantCode(t, err, CodeWriteInvalid)
	}
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("writes=%v confirms=%d", e.writes(), e.conf.n)
	}
}

// msLAPS-Encrypted*：预览标无效并给出专门说明；跳过无效项也写不进去；通用编辑同样拒绝（#93）。
func TestImportLDIFLapsEncryptedRejectedByDefault(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	for _, attr := range []string{"msLAPS-EncryptedPassword", "msLAPS-EncryptedDSRMPasswordHistory", "mslaps-encryptedpassword;binary"} {
		src := "dn: " + aliceDN + "\nchangetype: modify\nreplace: " + attr + "\n" + attr + ":: AAECAw==\n-\n\n"
		p := e.previewDigest(t, src)
		if p.Counts.Invalid != 1 || p.Counts.HighRisk != 0 || p.Items[0].Reason == "" {
			t.Fatalf("%s 应无效: %+v", attr, p.Counts)
		}
		if !strings.Contains(p.Items[0].Reason, "Reset-LapsPassword") {
			t.Fatalf("%s 应提示改用 LAPS 客户端轮换: %q", attr, p.Items[0].Reason)
		}
		// 即便 SkipInvalid，也不写入、不弹框；确定性错误码由首个无效项给出。
		res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, SkipInvalid: true}, nil)
		if err == nil && res.Succeeded != 0 {
			t.Fatalf("不得写入: %+v", res)
		}
	}
	// add 记录带 msLAPS-Encrypted* 同样拒绝。
	src := "dn: CN=laps1," + corpDN + "\nchangetype: add\nobjectClass: top\nobjectClass: computer\ncn: laps1\nmsLAPS-EncryptedPassword:: AAECAw==\n\n"
	p := e.previewDigest(t, src)
	if p.Counts.Invalid != 1 {
		t.Fatalf("add 带 msLAPS-Encrypted* 应无效: %+v", p.Counts)
	}
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("writes=%v confirms=%d", e.writes(), e.conf.n)
	}
	// 明文 JSON 的 msLAPS-Password 与旧版 ms-Mcs-AdmPwd 不受此规则影响：仍按口令类属性处理，不是「派生」。
	for _, n := range []string{"msLAPS-Password", "ms-Mcs-AdmPwd", "msLAPS-PasswordExpirationTime"} {
		if isDerivedPasswordAttr(n) {
			t.Errorf("%q 不应被当作派生/加密材料", n)
		}
	}
	for _, n := range []string{"msLAPS-EncryptedPassword", "msLAPS-EncryptedDSRMPassword;range=0-1", "OID.msLAPS-EncryptedPasswordHistory"} {
		if !isLapsEncryptedAttr(n) {
			t.Errorf("%q 应判为 msLAPS-Encrypted*", n)
		}
	}
}

// 与 #18/#79 一致的值约束：格式、空值、账号类型、PASSWD_NOTREQD。
func TestImportLDIFPasswordValueRules(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	groupDN := "CN=g1," + corpDN
	e.conn.mu.Lock()
	e.conn.byDN[groupDN] = ldapx.Entry{DN: groupDN, Attributes: map[string][]string{"cn": {"g1"}, "objectClass": {"top", "group"}}}
	e.conn.mu.Unlock()
	cases := []struct{ name, src, want string }{
		{"未加引号", "dn: " + aliceDN + "\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: " + base64.StdEncoding.EncodeToString([]byte("P\x00w\x00")) + "\n-\n\n", "编码"},
		{"空口令", "dn: " + aliceDN + "\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: " + base64.StdEncoding.EncodeToString([]byte("\"\x00\"\x00")) + "\n-\n\n", "编码"},
		{"空值清除", "dn: " + aliceDN + "\nchangetype: modify\nreplace: unicodePwd\n-\n\n", "必须带"},
		{"两个值", "dn: " + aliceDN + "\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: " + pwdB64(pwdA) + "\nunicodePwd:: " + pwdB64(pwdB) + "\n-\n\n", "一个值"},
		{"不是账号", "dn: " + groupDN + "\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: " + pwdB64(pwdA) + "\n-\n\n", "账号"},
		{"同时带PASSWD_NOTREQD", "dn: " + aliceDN + "\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: " + pwdB64(pwdA) + "\n-\nreplace: userAccountControl\nuserAccountControl: 544\n-\n\n", "PASSWD_NOTREQD"},
		{"userPassword 空值", "dn: " + aliceDN + "\nchangetype: modify\nreplace: userPassword\nuserPassword: \n-\n\n", "不能为空"},
		{"新增非账号带口令", "dn: CN=o2," + corpDN + "\nchangetype: add\nobjectClass: top\nobjectClass: organizationalUnit\nou: o2\nunicodePwd:: " + pwdB64(pwdA) + "\n\n", "账号"},
	}
	for _, c := range cases {
		p := e.previewDigest(t, c.src)
		if p.Counts.Invalid != 1 {
			t.Errorf("%s：应无效: %+v items=%+v", c.name, p.Counts, p.Items)
			continue
		}
		if r := p.Items[0].Reason; !strings.Contains(r, c.want) {
			t.Errorf("%s：原因 %q 应含 %q", c.name, r, c.want)
		}
		noPwdLeak(t, c.name, p.Items[0].Reason+strings.Join(p.Items[0].Lines, "\n"), pwdA, pwdB)
	}
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("writes=%v confirms=%d", e.writes(), e.conf.n)
	}
}

// 通用属性编辑不受影响：放行只发生在 LDIF 批次授权里。
func TestGenericWritesStillRejectPasswordAttributes(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	_, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: []AttrChange{
		{Op: "replace", Attr: "unicodePwd", Values: []string{pwdB64(pwdA)}, Base64: true}}})
	wantCode(t, err, CodePasswordAttribute)
	if len(e.writes()) != 0 {
		t.Fatalf("writes=%v", e.writes())
	}
}

// 派生/凭据材料的判定先经 AttrBase 规范化：选项、oid. 前缀、OID 前导零、大小写都绕不过。
func TestIsDerivedPasswordAttrNormalizes(t *testing.T) {
	for _, n := range []string{"supplementalCredentials", "SUPPLEMENTALCREDENTIALS;binary", " dBCSPwd ", "ntPwdHistory;range=0-*", "oid.1.2.840.113556.1.4.125",
		"1.2.840.113556.1.4.0125", "msDS-KeyCredentialLink", "msds-keycredentiallink;binary", "MSDS-KEYCREDENTIALLINK", "msTPM-OwnerInformation", "msFVE-KeyPackage;binary"} {
		if !isDerivedPasswordAttr(n) {
			t.Errorf("%q 应判为派生/凭据材料", n)
		}
	}
	for _, n := range []string{"unicodePwd", "userPassword", "unicodePwd;binary", "ms-Mcs-AdmPwd", "description", "msDS-SupportedEncryptionTypes"} {
		if isDerivedPasswordAttr(n) {
			t.Errorf("%q 不应判为派生材料", n)
		}
	}
	if got := derivedNames([]string{"description", "msDS-KeyCredentialLink;binary", "MSDS-KEYCREDENTIALLINK"}); len(got) != 1 {
		t.Errorf("derivedNames 应去重: %v", got)
	}
}

func TestValidateUnicodePwdWire(t *testing.T) {
	long := strings.Repeat("a", maxPasswordRunes+1)
	ok := []string{pwdWire("x"), pwdWire(pwdA), pwdWire(strings.Repeat("a", maxPasswordRunes)), pwdWire("p😀w"), pwdWire("中文口令")}
	for _, v := range ok {
		if err := validateUnicodePwdWire(v); err != nil {
			t.Errorf("应合法 %q: %v", v, err)
		}
	}
	bad := []string{"", "\"\x00", "\"\x00\"\x00", pwdWire(long), "\"\x00a\x00", "a\x00b\x00\"\x00", "\"\x00a\x00\x00\x00\"\x00", "\"\x00\x00\xd8\"\x00", "\"\x00\x00\xdc\"\x00", "\"\x00a\x00b"}
	for _, v := range bad {
		err := validateUnicodePwdWire(v)
		if err == nil {
			t.Errorf("应非法 %q", v)
			continue
		}
		if strings.Contains(err.Error(), "a\x00") {
			t.Errorf("错误含口令: %v", err)
		}
	}
}
