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
		Targets: []string{"CN=a", "CN=b\nEVIL", "CN=c", "CN=d", "CN=e", "CN=f", "CN=g"}, Digest: "0123456789abcdef0123"})
	for _, want := range []string{"共 7 项", "另有 2 项", "内容摘要：0123456789ab…", "CN=bEVIL", "local:op"} {
		if !strings.Contains(d, want) {
			t.Errorf("缺少 %q:\n%s", want, d)
		}
	}
	if strings.Contains(d, "CN=f") || strings.Contains(d, "0123456789abcdef") {
		t.Errorf("不应列出第 6 项或完整摘要:\n%s", d)
	}
}
