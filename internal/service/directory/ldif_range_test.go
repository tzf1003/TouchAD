package directory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/protocol/ldapx"
)

// adRangeHook 模拟 AD 对大组 member 的范围检索（每段最多 step 个值）。
// 普通查询（`*` 或 `member`）回第一段 `member;range=0-(step-1)`；`member;range=lo-*` 续取下一段，
// 最后一段写成 `member;range=lo-*`；值数不超过 step 时回普通属性名（与真实 AD 一致）。
// gone：首次查询返回空（模拟列出之后、续取之前条目被删除）；stop：续取时不再返回范围属性（模拟服务器不再分段）。
func adRangeHook(dn string, members []string, step int, gone, stop bool) func(ldapx.SearchRequest) ([]ldapx.Entry, bool) {
	return func(r ldapx.SearchRequest) ([]ldapx.Entry, bool) {
		if !ldapx.SameDN(r.BaseDN, dn) || r.Scope != ldapx.ScopeBase {
			return nil, false
		}
		if gone {
			return nil, true
		}
		lo, cont := 0, false
		for _, a := range r.Attributes {
			var from int
			if n, _ := fmt.Sscanf(a, "member;range=%d-*", &from); n == 1 {
				lo, cont = from, true
			}
		}
		if cont && stop {
			return []ldapx.Entry{{DN: dn, Attributes: map[string][]string{"cn": {"big"}}}}, true
		}
		end := lo + step
		if end > len(members) {
			end = len(members)
		}
		name := fmt.Sprintf("member;range=%d-%d", lo, end-1)
		if end == len(members) {
			name = fmt.Sprintf("member;range=%d-*", lo)
			if lo == 0 {
				name = "member"
			}
		}
		return []ldapx.Entry{{DN: dn, Attributes: map[string][]string{
			"cn": {"big"}, "objectClass": {"top", "group"}, name: members[lo:end]}}}, true
	}
}

// adGroupPage 是分页列表里看到的大组：与 AD 对 `*` 查询一样，只带第一段 `member;range=0-(step-1)`。
func adGroupPage(dn string, members []string, step int) ldapx.Entry {
	return ldapx.Entry{DN: dn, Attributes: map[string][]string{
		"cn": {"big"}, "objectClass": {"top", "group"}, fmt.Sprintf("member;range=0-%d", step-1): members[:step]}}
}

func rangeMembers(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("CN=m%05d,%s", i, corpDN)
	}
	return out
}

// exportBigGroup 导出只含一个大组的目录，返回导出结果、输出文本与错误。
func exportBigGroup(t *testing.T, members []string, step int, gone, stop bool) (ExportResult, string, error) {
	t.Helper()
	e := ldifEnv(t)
	dn := "CN=big," + corpDN
	e.conn.users = []ldapx.Entry{adGroupPage(dn, members, step)}
	e.conn.rangeHook = adRangeHook(dn, members, step, gone, stop)
	var buf bytes.Buffer
	res, err := e.svc.ExportLDIF(context.Background(), local, ExportRequest{DomainID: "d1", BaseDN: corpDN, Scope: ScopeSub}, &buf)
	return res, buf.String(), err
}

// requireCode 断言错误带有指定的结构化错误码（前端靠它选本地化文案，不能落到通用 internal）。
func requireCode(t *testing.T, err error, code string) {
	t.Helper()
	var coded interface{ ErrorCode() string }
	if err == nil || !errors.As(err, &coded) || coded.ErrorCode() != code {
		t.Fatalf("应返回错误码 %s，实际: %v", code, err)
	}
}

// 6000 个成员（约为单次范围上限 1500 的 4 倍）：续取合并后必须逐值、按序完整导出，不能停在某一段。
func TestExportLDIFLargeGroupIsCompleteAcrossRangeSegments(t *testing.T) {
	members := rangeMembers(6000)
	res, out, err := exportBigGroup(t, members, 1500, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Entries != 1 || res.Truncated {
		t.Fatalf("大组导出不应标记截断: %+v", res)
	}
	if strings.Contains(out, ";range=") {
		t.Fatal("导出的属性名不能带 range")
	}
	var got []string
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "member: "); ok {
			got = append(got, v)
		}
	}
	if !slices.Equal(got, members) {
		t.Fatalf("成员应逐值完整且保持顺序: 导出 %d 个，期望 %d 个", len(got), len(members))
	}
}

// 服务器每段只回 1 个值，续取超过轮数上限：必须报 ldap.range.too_many_rounds 中止，不写出只有一部分成员的记录。
func TestExportLDIFRangeRoundsOverflowAbortsWithCode(t *testing.T) {
	_, out, err := exportBigGroup(t, rangeMembers(200), 1, false, false)
	requireCode(t, err, "ldap.range.too_many_rounds")
	if strings.Contains(out, "\ndn: ") {
		t.Fatalf("中止的记录不能写出任何部分内容:\n%.300s", out)
	}
}

// 续取中途服务器停止分段：不得把只取到第一段的结果当成完整结果导出。
func TestExportLDIFRangeIncompleteAbortsWithCode(t *testing.T) {
	_, out, err := exportBigGroup(t, rangeMembers(3000), 1500, false, true)
	requireCode(t, err, "ldap.range.incomplete")
	if strings.Contains(out, "\ndn: ") {
		t.Fatalf("中止的记录不能写出任何部分内容:\n%.300s", out)
	}
}

// 列出之后条目被删除：导出中止并报错，而不是原样写出带 range 名字的记录或悄悄跳过这个条目。
func TestExportLDIFVanishedEntryAbortsExport(t *testing.T) {
	_, _, err := exportBigGroup(t, rangeMembers(3000), 1500, true, false)
	requireCode(t, err, CodeReadFailed)
}
