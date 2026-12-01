package winrm

import (
	"errors"
	"strings"
	"testing"
)

func TestPSQuote(t *testing.T) {
	cases := map[string]string{
		`abc`:         `'abc'`,
		`it's`:        `'it''s'`,
		`'; calc; '`:  `'''; calc; '''`,
		"$(whoami)`n": "'$(whoami)`n'",
		"a’b":         "'a’’b'",
		"‘x‛":         "'‘‘x‛‛'",
		"a\nb\r\n'c":  "'a\nb\r\n''c'",
		"\xff\xfe'":   "'��'''", // 非法 UTF-8 → U+FFFD，引号照常加倍
		"":            `''`,
	}
	for in, want := range cases {
		got, err := PSQuote(in)
		if err != nil || got != want {
			t.Errorf("PSQuote(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"\x00", "a\x00b", "'\x00'"} {
		if _, err := PSQuote(bad); !errors.Is(err, ErrInvalidPSString) {
			t.Errorf("PSQuote(%q) 应拒绝 NUL: %v", bad, err)
		}
	}
}

func isPSQuote(r rune) bool {
	return r == '\'' || r == '‘' || r == '’' || r == '‚' || r == '‛'
}

// 结构性质：输出是一对单引号包住的字面量；里面每个「引号类字符」都成对出现（成对才不会提前结束字面量）；
// 按成对规则还原后等于输入（非法 UTF-8 字节按 range 的规则各变成一个 U+FFFD）。
func FuzzPSQuote(f *testing.F) {
	for _, s := range []string{"", "a", "it's", "'; calc; '", "‘’‚‛", "\n\r", "$(x)`n", "\xff", "\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q, err := PSQuote(s)
		if strings.ContainsRune(s, 0) {
			if !errors.Is(err, ErrInvalidPSString) {
				t.Fatalf("含 NUL 应拒绝: %q", s)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(q) < 2 || q[0] != '\'' || q[len(q)-1] != '\'' {
			t.Fatalf("不是单引号字面量: %q", q)
		}
		inner := []rune(q[1 : len(q)-1])
		var back []rune
		for i := 0; i < len(inner); i++ {
			r := inner[i]
			if isPSQuote(r) {
				if i+1 >= len(inner) || inner[i+1] != r {
					t.Fatalf("引号类字符 %q 没有成对: %q (输入 %q)", r, q, s)
				}
				i++
			}
			back = append(back, r)
		}
		if got, want := string(back), string([]rune(s)); got != want {
			t.Fatalf("还原不一致: %q != %q", got, want)
		}
	})
}
