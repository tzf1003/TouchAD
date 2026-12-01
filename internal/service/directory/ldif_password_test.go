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

// 整批导入只弹一次原生确认；确认框列出对象与属性名，不含值；审计无值；服务器收到的是真实口令值。
func TestImportLDIFPasswordImportConfirmsOnceAndNeverLeaks(t *testing.T) {
	e := ldifEnv(t)
	e.withAlice("512")
	e.writable(t)
	src := passwordLDIF()
	p := e.previewDigest(t, src)
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil || res.Succeeded != 3 || res.Failed != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if e.conf.n != 1 {
		t.Fatalf("整批只应弹一次确认框: %d", e.conf.n)
	}
	cr := e.conf.last
	if cr.Risk != access.RiskHigh {
		t.Fatalf("确认框应是高风险: %v", cr.Risk)
	}
	box := strings.Join(cr.Risks, "\n") + strings.Join(cr.RisksEN, "\n") + strings.Join(cr.Targets, "\n") + cr.Summary + cr.SummaryEN
	noPwdLeak(t, "确认框", box, pwdA, pwdB, pwdC)
	for _, want := range []string{aliceDN, "CN=newbie," + corpDN, "unicodePwd", "userPassword"} {
		if !strings.Contains(box, want) {
			t.Fatalf("确认框应列出 %q:\n%s", want, box)
		}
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
	for _, attr := range []string{"supplementalCredentials", "dBCSPwd", "ntPwdHistory", "lmPwdHistory", "msDS-ManagedPassword", "trustAuthIncoming"} {
		src := "dn: " + aliceDN + "\nchangetype: modify\nreplace: " + attr + "\n" + attr + ":: AAECAw==\n-\n\n"
		p := e.previewDigest(t, src)
		if p.Counts.Invalid != 1 || p.Counts.HighRisk != 0 {
			t.Fatalf("%s 应无效: %+v", attr, p.Counts)
		}
		if r := p.Items[0].Reason; !strings.Contains(r, "派生") || !strings.Contains(r, attr) {
			t.Fatalf("%s 应说明原因: %q", attr, r)
		}
		_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, SkipInvalid: true}, nil)
		wantCode(t, err, CodeWriteInvalid)
	}
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("writes=%v confirms=%d", e.writes(), e.conf.n)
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
