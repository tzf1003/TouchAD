package platform

import (
	"testing"

	"github.com/egoist/mygo"
)

func TestAllowedNavigation(t *testing.T) {
	cases := []struct {
		url  string
		dev  bool
		want bool
	}{
		{"mygo://localhost/", false, true},
		{"mygo://localhost/#/domains", false, true},
		{"http://mygo.localhost/index.html", false, true},
		{"https://example.com/", false, false},
		{"http://localhost:5173/", false, false},
		{"http://localhost:5173/", true, true},
		{"http://localhost:5174/", true, false},
		{"http://mygo.localhost.evil.com/", false, false},
		{"mygo://localhost.evil.com/", false, false},
		{"file:///etc/passwd", true, false},
		{"javascript:alert(1)", true, false},
		{"about:blank", true, false},
		{"", true, false},
		{"::bad::", true, false},
		{"data:text/html,<script>alert(1)</script>", false, false},
		{"data:text/html,x", true, false},
		{"blob:mygo://localhost/abc", true, false},
		{"touchad://x", true, false},
		{"mygo://evil/", true, false},
		{"mygo://evil/", false, false},
		{"ws://localhost:5173/", true, false},
		// 来源比较：scheme 由 url.Parse 转小写（HTTP:// 等价 http://）；host 不转小写，大写 host 目前被拒绝（偏保守，钉住即可）。
		{"http://MYGO.localhost/", false, false},
		{"HTTP://mygo.localhost/", false, true},
	}
	for _, c := range cases {
		if got := AllowedNavigation(c.url, c.dev); got != c.want {
			t.Errorf("AllowedNavigation(%q, dev=%v) = %v, want %v", c.url, c.dev, got, c.want)
		}
	}
}

func TestExternalURLAllowed(t *testing.T) {
	for u, want := range map[string]bool{
		"https://github.com/x": true,
		"http://a.b/":          true,
		"file:///etc/passwd":   false,
		"javascript:alert(1)":  false,
		"smb://host/share":     false,
		"https://":             false,
	} {
		if got := ExternalURLAllowed(u); got != want {
			t.Errorf("ExternalURLAllowed(%q) = %v, want %v", u, got, want)
		}
	}
}

// 页面发起的新窗口（window.open、target=_blank）一律拒绝，不论 URL 是 http(s)、
// data: 还是自定义 scheme，也不论是否由用户手势触发。
func TestDenyWindowOpen(t *testing.T) {
	for _, u := range []string{
		"https://example.com/", "http://localhost:5173/", "mygo://localhost/",
		"data:text/html,x", "touchad://x", "javascript:alert(1)", "",
	} {
		for _, user := range []bool{true, false} {
			if got := DenyWindowOpen(mygo.WindowOpenRequest{URL: u, UserInitiated: user}); got != nil {
				t.Errorf("DenyWindowOpen(%q, user=%v) = %v, want nil", u, user, got)
			}
		}
	}
}
