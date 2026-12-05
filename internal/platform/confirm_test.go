package platform

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
)

func TestSanitizeStripsControlAndBidi(t *testing.T) {
	in := "ok\n伪造一行\r\x1b[31m\u202e反转\u200b"
	got := sanitize(in, 100)
	for _, bad := range []string{"\n", "\r", "\x1b", "\u202e", "\u200b"} {
		if strings.Contains(got, bad) {
			t.Fatalf("%q 仍含 %q", got, bad)
		}
	}
	if got != "ok伪造一行[31m反转" {
		t.Fatalf("got %q", got)
	}
}

func TestSanitizeTruncatesByRune(t *testing.T) {
	got := sanitize(strings.Repeat("域", 300), 10)
	if got != strings.Repeat("域", 10)+"…" {
		t.Fatalf("got %q", got)
	}
}

func TestConfirmDetailListsFirstTargetsAndDigestPrefix(t *testing.T) {
	d := confirmDetail(access.ConfirmRequest{Actor: "local:op", Action: "directory.delete", Risk: access.RiskHigh,
		Targets: []string{"CN=a", "CN=b\nEVIL", "CN=c", "CN=d", "CN=e", "CN=f", "CN=g"}, Digest: "0123456789abcdef0123"}, LangZH)
	for _, want := range []string{"风险等级：高", "共 7 项", "另有 2 项", "内容摘要：0123456789ab…", "CN=bEVIL", "local:op"} {
		if !strings.Contains(d, want) {
			t.Errorf("缺少 %q:\n%s", want, d)
		}
	}
	if strings.Contains(d, "CN=f") || strings.Contains(d, "0123456789abcdef") {
		t.Errorf("不应列出第 6 项或完整摘要:\n%s", d)
	}
}

func TestConfirmDetailEnglish(t *testing.T) {
	d := confirmDetail(access.ConfirmRequest{Actor: "local:op", Action: "directory.delete", Risk: access.RiskHigh,
		Targets: []string{"CN=a", "CN=b", "CN=c", "CN=d", "CN=e", "CN=f", "CN=g"}, Digest: "0123456789abcdef0123"}, LangEN)
	for _, want := range []string{"Action: directory.delete", "Initiated by: local:op", "Risk level: High", "7 in total", "… and 2 more", "Content digest: 0123456789ab…", "recorded in the audit log", "CN=a"} {
		if !strings.Contains(d, want) {
			t.Errorf("missing %q:\n%s", want, d)
		}
	}
	for _, zh := range []string{"操作", "发起者", "风险", "审计日志"} {
		if strings.Contains(d, zh) {
			t.Errorf("英文确认框不应含中文 %q:\n%s", zh, d)
		}
	}
}

func TestTextForUnknownLangFallsBackToChinese(t *testing.T) {
	if textFor("fr").title != textFor(LangZH).title || textFor("").cancel != "取消" {
		t.Fatal("未知语言应回落到简体中文")
	}
}

func TestConfirmTextsCoverSameFields(t *testing.T) {
	for lang, tx := range confirmTexts {
		for name, v := range map[string]string{"title": tx.title, "cancel": tx.cancel, "confirm": tx.confirm, "action": tx.action,
			"actor": tx.actor, "risk": tx.risk, "targets": tx.targets, "digest": tx.digest, "count": tx.targetsCount, "more": tx.targetsMore,
			"audit": tx.auditNote, "low": tx.riskLow, "high": tx.riskHigh} {
			if v == "" {
				t.Errorf("%s 缺少 %s", lang, name)
			}
		}
	}
}

func TestSummaryForPicksLanguageWithFallback(t *testing.T) {
	r := access.ConfirmRequest{Summary: "删除域 a", SummaryEN: "Delete domain a"}
	if summaryFor(LangEN, r) != "Delete domain a" || summaryFor(LangZH, r) != "删除域 a" {
		t.Fatal("摘要应随语言选择")
	}
	if summaryFor(LangEN, access.ConfirmRequest{Summary: "仅中文"}) != "仅中文" {
		t.Fatal("没有 SummaryEN 时应回落到 Summary")
	}
}

func TestUIPrefsLanguageAndTheme(t *testing.T) {
	var u UIPrefs
	if u.Language() != LangZH {
		t.Fatal("默认应为简体中文")
	}
	u.SetLanguage("en")
	if u.Language() != LangEN {
		t.Fatal("应切到 en")
	}
	u.SetLanguage("xx")
	if u.Language() != LangEN {
		t.Fatal("未知语言应忽略")
	}
	for _, p := range []string{"system", "light", "dark"} {
		if _, ok := ThemeSource(p); !ok {
			t.Errorf("%s 应可映射", p)
		}
	}
	if _, ok := ThemeSource("sepia"); ok {
		t.Fatal("未知主题不应映射")
	}
}

// 回归（#63 评审）：英文降级句比中文长得多，曾因 Message 截断 200 字而看不到第二个降级项。
// 风险项现在逐条完整列在 Detail 里：无论中英文、多少项，每一条都必须原样出现。
func TestConfirmDetailListsEveryRiskItemInFullBothLanguages(t *testing.T) {
	zh := []string{
		"开启「跳过证书校验」（可被中间人冒充域控）",
		"开启「允许明文绑定」（口令明文经网络传输；Kerberos 在明文连接上只保护口令，不保护会话内容）",
		"「跳过证书校验」已开启，且服务器地址/凭据/CA 发生变化（已保存的凭据会发往未验证身份的目标）",
		"关闭该域的「只读」（之后允许对该域做写操作）",
	}
	en := []string{
		"Turn on “skip certificate verification” (a man-in-the-middle could impersonate the domain controller)",
		"Turn on “allow plaintext bind” (the password crosses the network in clear text; with Kerberos on a plaintext connection only the password is protected, not the session)",
		"“Skip certificate verification” is on and the servers/credential/CA changed (the saved credential will be sent to a target whose identity is not verified)",
		"Turn off “read-only” for this domain (write operations on it will then be allowed)",
	}
	req := access.ConfirmRequest{Actor: "local:op", Action: "domain.update", Risk: access.RiskHigh,
		Summary: "修改域 " + strings.Repeat("d", 64), SummaryEN: "Update domain " + strings.Repeat("d", 64), Risks: zh, RisksEN: en}
	for lang, want := range map[string][]string{LangZH: zh, LangEN: en} {
		d := confirmDetail(req, lang)
		for i, w := range want {
			if !strings.Contains(d, w) {
				t.Errorf("%s 第 %d 个风险项缺失或被截断: %q\n%s", lang, i+1, w, d)
			}
		}
		if !strings.Contains(d, textFor(lang).risks) {
			t.Errorf("%s 缺少风险项小节标题", lang)
		}
	}
}

func TestRisksForFallsBackToChineseRatherThanDropAnItem(t *testing.T) {
	zh := []string{"甲", "乙"}
	if got := risksFor(LangEN, access.ConfirmRequest{Risks: zh}); len(got) != 2 {
		t.Fatalf("没有英文版应回落中文: %v", got)
	}
	if got := risksFor(LangEN, access.ConfirmRequest{Risks: zh, RisksEN: []string{"a"}}); len(got) != 2 || got[0] != "甲" {
		t.Fatalf("条数不一致应回落中文而不是少一条: %v", got)
	}
	if got := risksFor(LangEN, access.ConfirmRequest{Risks: zh, RisksEN: []string{"a", "b"}}); got[0] != "a" {
		t.Fatalf("条数一致应用英文: %v", got)
	}
	if d := confirmDetail(access.ConfirmRequest{Risk: access.RiskLow}, LangEN); strings.Contains(d, textFor(LangEN).risks) {
		t.Fatalf("没有风险项不应出现小节标题:\n%s", d)
	}
}

func TestConfirmDetailSanitizesRiskItems(t *testing.T) {
	d := confirmDetail(access.ConfirmRequest{Risks: []string{"甲\n伪造一行‮"}}, LangZH)
	if strings.Contains(d, "‮") || strings.Contains(d, "甲\n伪造") {
		t.Fatalf("风险项应去掉控制字符:\n%s", d)
	}
}

// 批量动作只传部分 DN 时，确认框写明真实总数（TargetsTotal），而不是已传入的条数。
func TestConfirmDetailUsesTargetsTotal(t *testing.T) {
	d := confirmDetail(access.ConfirmRequest{Actor: "local:op", Action: "directory.import", Risk: access.RiskHigh,
		Targets: []string{"CN=a", "CN=b"}, TargetsTotal: 500}, LangZH)
	for _, want := range []string{"共 500 项", "另有 498 项"} {
		if !strings.Contains(d, want) {
			t.Errorf("缺少 %q:\n%s", want, d)
		}
	}
}

// 风险项不受目标列表的 5 条上限影响：每一条都完整列出。
func TestConfirmDetailListsEveryRiskItem(t *testing.T) {
	var rs []string
	for i := 0; i < 40; i++ {
		rs = append(rs, fmt.Sprintf("高风险 #%d CN=u%d,DC=x", i, i))
	}
	d := confirmDetail(access.ConfirmRequest{Actor: "local:op", Action: "directory.import", Risk: access.RiskHigh, Risks: rs}, LangZH)
	for i := 0; i < 40; i++ {
		if !strings.Contains(d, fmt.Sprintf("CN=u%d,DC=x", i)) {
			t.Fatalf("风险项 %d 被省略:\n%s", i, d)
		}
	}
}

func TestTitleForShowsStageOnlyForMultiLevel(t *testing.T) {
	if got := titleFor("T", access.ConfirmRequest{}); got != "T" {
		t.Fatalf("单级不加级数: %q", got)
	}
	if got := titleFor("T", access.ConfirmRequest{Stage: 1, Stages: 1}); got != "T" {
		t.Fatalf("单级不加级数: %q", got)
	}
	if got := titleFor("T", access.ConfirmRequest{Stage: 2, Stages: 2}); got != "T (2/2)" {
		t.Fatalf("两级应标明第几级: %q", got)
	}
}

// 终端外链上限 2048 字符，完整地址放进风险项时不得被截断，操作员必须能看到尾部路径与查询参数。
func TestConfirmDetailShowsMaxLengthExternalURLInFull(t *testing.T) {
	prefix := "https://example.com/"
	suffix := "/tail?check=ok"
	fullURL := prefix + strings.Repeat("a", 2048-len(prefix)-len(suffix)) + suffix
	req := access.ConfirmRequest{
		Actor:     "local:op",
		Action:    access.ActSystemOpenExternal,
		Risk:      access.RiskHigh,
		Summary:   "在系统浏览器中打开外部链接",
		SummaryEN: "Open external link in the system browser",
		Risks:     []string{"完整地址：" + fullURL},
		RisksEN:   []string{"Full URL: " + fullURL},
		Targets:   []string{"example.com"},
	}
	for _, lang := range []string{LangZH, LangEN} {
		d := confirmDetail(req, lang)
		if !strings.Contains(d, fullURL) {
			t.Errorf("%s 确认框截断了 2048 字节的完整链接:\n%s", lang, d)
		}
	}
}
