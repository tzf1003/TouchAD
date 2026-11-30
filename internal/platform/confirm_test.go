package platform

import (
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
			"audit": tx.auditNote, "low": tx.riskLow, "medium": tx.riskMedium, "high": tx.riskHigh} {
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
