package ldif

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

func parseAll(t *testing.T, in string, lim Limits) ([]*Record, []error) {
	t.Helper()
	p := NewParser(strings.NewReader(in), lim)
	var recs []*Record
	var errs []error
	for {
		r, err := p.Next()
		if err == io.EOF {
			return recs, errs
		}
		if err != nil {
			if _, ok := IsSyntax(err); !ok {
				t.Fatalf("致命错误：%v", err)
			}
			errs = append(errs, err)
			continue
		}
		recs = append(recs, r)
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestParseRecords(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []Record // 忽略 Hash
	}{
		{"内容记录按 add", "dn: cn=a,dc=x\ncn: a\nsn: b\n", []Record{{Line: 1, DN: "cn=a,dc=x", Type: Add, Attrs: []Attr{{"cn", []string{"a"}}, {"sn", []string{"b"}}}}}},
		{"多值与大小写合并", "dn: cn=a,dc=x\nmember: A\nMember: B\nmember: C\n", []Record{{Line: 1, DN: "cn=a,dc=x", Type: Add, Attrs: []Attr{{"member", []string{"A", "B", "C"}}}}}},
		{"version 与注释", "# 头\nversion: 1\n\n# c\ndn: cn=a\n# 中间注释\ncn: a\n", []Record{{Line: 5, DN: "cn=a", Type: Add, Attrs: []Attr{{"cn", []string{"a"}}}}}},
		{"version 紧跟 dn", "version: 1\ndn: cn=a\ncn: a\n", []Record{{Line: 2, DN: "cn=a", Type: Add, Attrs: []Attr{{"cn", []string{"a"}}}}}},
		{"base64 值与 dn", "dn:: " + b64("cn=测试,dc=x") + "\ncn:: " + b64("测试") + "\ndescription:: " + b64(" 前导空格\x00含NUL") + "\n", []Record{{Line: 1, DN: "cn=测试,dc=x", Type: Add, Attrs: []Attr{{"cn", []string{"测试"}}, {"description", []string{" 前导空格\x00含NUL"}}}}}},
		{"折行", "dn: cn=a,\n dc=x\ndescription: 长\n 内容\n  带空格\n", []Record{{Line: 1, DN: "cn=a,dc=x", Type: Add, Attrs: []Attr{{"description", []string{"长内容 带空格"}}}}}},
		{"折行的 base64", "dn: cn=a\nphoto:: " + b64("0123456789")[:8] + "\n " + b64("0123456789")[8:] + "\n", []Record{{Line: 1, DN: "cn=a", Type: Add, Attrs: []Attr{{"photo", []string{"0123456789"}}}}}},
		{"CRLF 与末尾无换行", "dn: cn=a\r\ncn: a", []Record{{Line: 1, DN: "cn=a", Type: Add, Attrs: []Attr{{"cn", []string{"a"}}}}}},
		{"值尾部空格保留、前导空格被忽略", "dn: cn=a\ncn:   a  \n", []Record{{Line: 1, DN: "cn=a", Type: Add, Attrs: []Attr{{"cn", []string{"a  "}}}}}},
		{"空值", "dn: cn=a\ndescription:\n", []Record{{Line: 1, DN: "cn=a", Type: Add, Attrs: []Attr{{"description", []string{""}}}}}},
		{"属性选项保留", "dn: cn=a\nuserCertificate;binary:: " + b64("x") + "\n", []Record{{Line: 1, DN: "cn=a", Type: Add, Attrs: []Attr{{"userCertificate;binary", []string{"x"}}}}}},
		{"delete", "dn: cn=a\nchangetype: delete\n\ndn: cn=b\nchangetype: DELETE\n", []Record{{Line: 1, DN: "cn=a", Type: Delete}, {Line: 4, DN: "cn=b", Type: Delete}}},
		{"changetype add", "dn: cn=a\nchangetype: add\ncn: a\n", []Record{{Line: 1, DN: "cn=a", Type: Add, Attrs: []Attr{{"cn", []string{"a"}}}}}},
		{"modify 三种操作", "dn: cn=a\nchangetype: modify\nadd: mail\nmail: a@x\nmail: b@x\n-\nreplace: description\ndescription: d\n-\ndelete: sn\n-\nreplace: info\n-\n", []Record{{Line: 1, DN: "cn=a", Type: Modify, Mods: []Mod{{OpAdd, "mail", []string{"a@x", "b@x"}}, {OpReplace, "description", []string{"d"}}, {OpDelete, "sn", nil}, {OpReplace, "info", nil}}}}},
		{"modrdn", "dn: cn=a,dc=x\nchangetype: modrdn\nnewrdn: cn=b\ndeleteoldrdn: 1\nnewsuperior: ou=y,dc=x\n", []Record{{Line: 1, DN: "cn=a,dc=x", Type: ModRDN, NewRDN: "cn=b", DeleteOldRDN: true, NewSuperior: "ou=y,dc=x", HasNewSuperior: true}}},
		{"moddn 只改名", "dn: cn=a\nchangetype: moddn\nnewrdn: cn=b\ndeleteoldrdn: 0\n", []Record{{Line: 1, DN: "cn=a", Type: ModRDN, NewRDN: "cn=b"}}},
		{"多余空行", "\n\ndn: cn=a\ncn: a\n\n\n\ndn: cn=b\ncn: b\n\n", []Record{{Line: 3, DN: "cn=a", Type: Add, Attrs: []Attr{{"cn", []string{"a"}}}}, {Line: 8, DN: "cn=b", Type: Add, Attrs: []Attr{{"cn", []string{"b"}}}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			recs, errs := parseAll(t, c.in, Limits{})
			if len(errs) > 0 {
				t.Fatalf("意外错误：%v", errs)
			}
			if len(recs) != len(c.want) {
				t.Fatalf("记录数 %d，期望 %d", len(recs), len(c.want))
			}
			for i, r := range recs {
				r.Hash = [32]byte{}
				if !reflect.DeepEqual(*r, c.want[i]) {
					t.Errorf("记录 %d：\n得 %+v\n要 %+v", i, *r, c.want[i])
				}
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	long := strings.Repeat("a", 300)
	cases := []struct {
		name string
		in   string
		line int
		msg  string
		lim  Limits
	}{
		{"缺少冒号", "dn: cn=a\ncn a\n", 2, "缺少冒号", Limits{}},
		{"首行不是 dn", "cn: a\n", 1, "dn:", Limits{}},
		{"空 DN", "dn:\ncn: a\n", 1, "DN 为空", Limits{}},
		{"URL 取值", "dn: cn=a\njpegPhoto:< file:///etc/passwd\n", 2, "URL", Limits{}},
		{"冒号后有空格的 < 值", "dn: cn=a\njpegPhoto:  < file:///etc/passwd\n", 2, "URL", Limits{}},
		{"control 行", "dn: cn=a\ncontrol: 1.2.840.113556.1.4.805 true\nchangetype: delete\n", 2, "control", Limits{}},
		{"裸控制字符", "dn: cn=a\ndescription: a\x01b\n", 2, "控制字符", Limits{}},
		{"裸 NUL", "dn: cn=a\ndescription: a\x00b\n", 2, "控制字符", Limits{}},
		{"裸 CR", "dn: cn=a\ndescription: a\rb\n", 2, "控制字符", Limits{}},
		{"非法 UTF-8", "dn: cn=a\ndescription: \xff\xfe\n", 2, "UTF-8", Limits{}},
		{"非法 base64", "dn: cn=a\ndescription:: ***\n", 2, "base64", Limits{}},
		{"未知 changetype", "dn: cn=a\nchangetype: frob\n", 2, "changetype", Limits{}},
		{"add 无属性", "dn: cn=a\nchangetype: add\n", 1, "没有任何属性", Limits{}},
		{"delete 带多余行", "dn: cn=a\nchangetype: delete\ncn: a\n", 3, "delete", Limits{}},
		{"modify 缺少 -", "dn: cn=a\nchangetype: modify\nreplace: sn\nsn: x\n", 4, "「-」", Limits{}},
		{"modify 段内串属性", "dn: cn=a\nchangetype: modify\nreplace: sn\ncn: x\n-\n", 4, "其他属性", Limits{}},
		{"modify 未知操作", "dn: cn=a\nchangetype: modify\nfrob: sn\nsn: x\n-\n", 3, "add:/delete:/replace:", Limits{}},
		{"modify add 无值", "dn: cn=a\nchangetype: modify\nadd: mail\n-\n", 3, "没有任何值", Limits{}},
		{"modrdn 缺 newrdn", "dn: cn=a\nchangetype: modrdn\ndeleteoldrdn: 1\n", 1, "newrdn", Limits{}},
		{"modrdn 缺 deleteoldrdn", "dn: cn=a\nchangetype: modrdn\nnewrdn: cn=b\n", 1, "deleteoldrdn", Limits{}},
		{"deleteoldrdn 取值", "dn: cn=a\nchangetype: modrdn\nnewrdn: cn=b\ndeleteoldrdn: 2\n", 4, "0 或 1", Limits{}},
		{"属性名非法", "dn: cn=a\nc n: x\n", 2, "非法字符", Limits{}},
		{"version 不是 1", "version: 2\ndn: cn=a\ncn: a\n", 1, "version", Limits{}},
		{"version 在记录之后", "dn: cn=a\ncn: a\n\nversion: 1\n\ndn: cn=b\ncn: b\n", 4, "文件开头", Limits{}},
		{"单行过长", "dn: cn=a\ndescription: " + long + "\n", 2, "过长", Limits{MaxLineBytes: 200, MaxRecordLines: 100, MaxRecordBytes: 1 << 20}},
		{"折行后过长", "dn: cn=a\ndescription: " + long[:150] + "\n " + long[:150] + "\n", 2, "过长", Limits{MaxLineBytes: 200, MaxRecordLines: 100, MaxRecordBytes: 1 << 20}},
		{"记录行数过多", "dn: cn=a\nm: 1\nm: 2\nm: 3\nm: 4\n", 4, "记录过大", Limits{MaxLineBytes: 100, MaxRecordLines: 3, MaxRecordBytes: 1 << 20}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			recs, errs := parseAll(t, c.in, c.lim)
			if len(errs) == 0 {
				t.Fatalf("期望语法错误，得到 %d 条记录", len(recs))
			}
			se, _ := IsSyntax(errs[0])
			if se.Line != c.line || !strings.Contains(se.Msg, c.msg) {
				t.Fatalf("得到 %v，期望第 %d 行含 %q", se, c.line, c.msg)
			}
		})
	}
}

func TestParseResyncAfterError(t *testing.T) {
	in := "dn: cn=a\nbad line\n\ndn: cn=b\ncn: b\n\ndn: cn=c\nchangetype: nope\n\ndn: cn=d\nchangetype: delete\n"
	recs, errs := parseAll(t, in, Limits{})
	if len(errs) != 2 || len(recs) != 2 || recs[0].DN != "cn=b" || recs[1].DN != "cn=d" {
		t.Fatalf("recs=%v errs=%v", recs, errs)
	}
}

func TestParseHashStability(t *testing.T) {
	a, _ := parseAll(t, "dn: cn=a\n# 注释\ndescription: x\n y\n", Limits{})
	b, _ := parseAll(t, "dn: cn=a\r\ndescription: xy\r\n", Limits{})
	if a[0].Hash != b[0].Hash {
		t.Fatal("折行/注释/换行风格不应改变记录哈希")
	}
	c, _ := parseAll(t, "dn: cn=a\ndescription: xz\n", Limits{})
	if a[0].Hash == c[0].Hash {
		t.Fatal("内容变化应改变哈希")
	}
}

func TestWriterRoundTrip(t *testing.T) {
	long := strings.Repeat("长内容abc ", 40)
	attrs := []Attr{
		{"objectClass", []string{"top", "person"}},
		{"cn", []string{"测试"}},
		{"description", []string{long, " 前导空格", "尾部空格 ", ":冒号开头", "<尖括号开头", "含\n换行", "含\x00NUL", "含\ttab", "bidi‮evil", "\xff\xfe二进制", ""}},
		{"jpegPhoto", []string{string(bytes.Repeat([]byte{0, 1, 2, 250, 251}, 100))}},
		{"member", []string{"CN=a,DC=x", "CN=b,DC=x"}},
	}
	var buf bytes.Buffer
	w := NewWriter(&buf)
	w.Comment("导出\n第二行")
	w.Version()
	w.Entry("CN=测试,DC=x", attrs)
	w.Entry("CN=第二个,DC=x", []Attr{{"cn", []string{"第二个"}}})
	if w.Err() != nil {
		t.Fatal(w.Err())
	}
	out := buf.String()
	for i, ln := range strings.Split(out, "\n") {
		if len(ln) > foldWidth {
			t.Fatalf("第 %d 行 %d 字节，超过折行宽度", i+1, len(ln))
		}
		if strings.ContainsAny(ln, "\x00\r\t") || strings.ContainsRune(ln, '‮') {
			t.Fatalf("输出含不安全字符：%q", ln)
		}
	}
	recs, errs := parseAll(t, out, Limits{})
	if len(errs) != 0 || len(recs) != 2 {
		t.Fatalf("回读失败：%v %d", errs, len(recs))
	}
	if recs[0].DN != "CN=测试,DC=x" || !reflect.DeepEqual(recs[0].Attrs, attrs) {
		t.Fatalf("往返不一致：\n%+v\n%+v", recs[0].Attrs, attrs)
	}
}

func TestWriterFoldKeepsRunes(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	w.Entry("cn=a", []Attr{{"description", []string{strings.Repeat("汉", 100)}}})
	for _, ln := range strings.Split(buf.String(), "\n") {
		if ln != "" && !isUTF8(ln) {
			t.Fatalf("折行把多字节字符切开：%q", ln)
		}
	}
}

func isUTF8(s string) bool { return strings.ToValidUTF8(s, "") == s }

// foldBomb 是 dn 行加 n 行单字节续行（B1 的回归输入：旧实现每个续行都复制整条逻辑行，耗时 O(n²)）。
func foldBomb(n int) string {
	return "dn: cn=a\ndescription: x\n" + strings.Repeat(" y\n", n)
}

func TestFoldBombIsLinearAndRejected(t *testing.T) {
	start := time.Now()
	// 20 万行续行（约 600 KB）：展开后 200 KB，未超单行上限，应如实解析且很快。
	if recs, errs := parseAll(t, foldBomb(200000), Limits{}); len(errs) != 0 || len(recs) != 1 {
		t.Fatalf("recs=%d errs=%v", len(recs), errs)
	}
	// 30 万行续行：展开后超过 256 KiB，应报「行过长」。
	_, errs := parseAll(t, foldBomb(300000), Limits{})
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("大量续行的展开耗时 %v，应为线性（亚秒级）", d)
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "过长") {
		t.Fatalf("应报「行过长」，得到 %v", errs)
	}
}

func TestFoldManyShortLinesWithinLimitIsKept(t *testing.T) {
	// 单行上限内的大量续行要如实展开。
	recs, errs := parseAll(t, foldBomb(50000), Limits{})
	if len(errs) != 0 || len(recs) != 1 {
		t.Fatalf("recs=%d errs=%v", len(recs), errs)
	}
	if got := recs[0].Attrs[0].Values[0]; got != "x"+strings.Repeat("y", 50000) {
		t.Fatalf("展开结果长度 %d", len(got))
	}
}

func TestParserHonorsContextInsideALine(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := NewParser(strings.NewReader(foldBomb(100000)), Limits{}).WithContext(ctx)
	if _, err := p.Next(); !errors.Is(err, context.Canceled) {
		t.Fatalf("应在读取中途响应取消，得到 %v", err)
	}
	if _, ok := IsSyntax(context.Canceled); ok {
		t.Fatal("取消不是语法错误")
	}
}

func TestParserTotalBytesLimit(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxTotalBytes = 1000
	p := NewParser(strings.NewReader(strings.Repeat("# 注释\n", 1000)+"dn: cn=a\ncn: a\n"), lim)
	if _, err := p.Next(); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("应返回 ErrTooLarge，得到 %v", err)
	}
}

func BenchmarkParseFolded(b *testing.B) {
	in := foldBomb(100000)
	b.SetBytes(int64(len(in)))
	for i := 0; i < b.N; i++ {
		p := NewParser(strings.NewReader(in), Limits{})
		for {
			if _, err := p.Next(); err == io.EOF {
				break
			}
		}
	}
}

// FuzzParse：任意输入都不能 panic，且除读取失败外只返回 *SyntaxError。
func FuzzParse(f *testing.F) {
	f.Add("dn: cn=a\ncn: a\n")
	f.Add("dn: cn=a\nchangetype: modify\nreplace: sn\nsn: x\n-\n")
	f.Add("dn: cn=a,\n dc=x\ndescription:: eA==\n\n# c\ndn: cn=b\nchangetype: delete\n")
	f.Fuzz(func(t *testing.T, in string) {
		p := NewParser(strings.NewReader(in), Limits{})
		for i := 0; i < 10000; i++ {
			_, err := p.Next()
			if err == io.EOF {
				return
			}
			if err != nil {
				if _, ok := IsSyntax(err); !ok {
					t.Fatalf("非语法错误：%v", err)
				}
			}
		}
	})
}
