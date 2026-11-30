package platform

import "testing"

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
