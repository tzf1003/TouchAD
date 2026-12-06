package ldapx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// rangeConn 模拟 Windows 域控的范围检索：默认请求只回前 step 个值，之后按 `attr;range=N-*` 续取。
// Samba 不会分段（见 deploy/samba-ad/README.md），所以续取逻辑靠这里的 fake 覆盖；真实 Windows DC 的覆盖记在 #82。
type rangeConn struct {
	Conn
	vals     []string
	step     int
	requests []string // 每次 Search 请求的属性，便于断言续取序列
	// failAt>0：第 failAt 次 Search 返回 errFake（模拟续取中途出错）。
	failAt int
	// brokenAfter>0：第 N 次续取起不再返回范围属性（模拟异常服务器，防死循环）。
	brokenAfter int
	// vanishAfter>0：第 N 次续取起条目已不存在（模拟续取途中被删除或移走）。
	vanishAfter int
}

func (c *rangeConn) Search(_ context.Context, req SearchRequest) ([]Entry, error) {
	c.requests = append(c.requests, strings.Join(req.Attributes, ","))
	// 保险：防死循环类退化立刻失败而不是挂到 go test 超时。
	if len(c.requests) > 300 {
		return nil, errRunaway
	}
	if c.failAt > 0 && len(c.requests) == c.failAt {
		return nil, errFake
	}
	lo := 0
	for _, a := range req.Attributes {
		if _, l, _, ok := parseRange(a); ok {
			lo = l
		}
	}
	if c.brokenAfter > 0 && len(c.requests) > c.brokenAfter {
		return []Entry{{DN: req.BaseDN, Attributes: map[string][]string{"cn": {"x"}}}}, nil
	}
	if c.vanishAfter > 0 && len(c.requests) > c.vanishAfter {
		return nil, nil
	}
	hi := lo + c.step
	name := fmt.Sprintf("member;range=%d-%d", lo, hi-1)
	if hi >= len(c.vals) {
		hi = len(c.vals)
		name = fmt.Sprintf("member;range=%d-*", lo)
	}
	return []Entry{{DN: req.BaseDN, Attributes: map[string][]string{"cn": {"g"}, name: c.vals[lo:hi]}}}, nil
}

var (
	errFake    = errors.New("fake: 续取失败")
	errRunaway = errors.New("fake: 请求次数失控")
)

func members(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("CN=m%05d,DC=x", i)
	}
	return out
}

func TestReadEntryFollowsRangeSegments(t *testing.T) {
	c := &rangeConn{vals: members(1600), step: 1500}
	res, ok, err := ReadEntry(context.Background(), c, "CN=g,DC=x", []string{"member"}, 0)
	if err != nil || !ok {
		t.Fatal(err, ok)
	}
	got := res.Entry.Attributes["member"]
	if len(got) != 1600 || got[0] != "CN=m00000,DC=x" || got[1599] != "CN=m01599,DC=x" || len(res.Truncated) != 0 {
		t.Fatalf("合并结果不对：%d 个，truncated=%v", len(got), res.Truncated)
	}
	if len(c.requests) != 2 || c.requests[1] != "member;range=1500-*" {
		t.Fatalf("应续取一次 range=1500-*: %v", c.requests)
	}
	if _, has := res.Entry.Attributes["member;range=0-1499"]; has {
		t.Fatal("合并后不应保留带 range 的属性名")
	}
}

func TestReadEntryRangeManySegmentsAndCap(t *testing.T) {
	c := &rangeConn{vals: members(2500), step: 1000}
	res, _, err := ReadEntry(context.Background(), c, "CN=g,DC=x", []string{"member"}, 0)
	if err != nil || len(res.Entry.Attributes["member"]) != 2500 || len(c.requests) != 3 {
		t.Fatalf("三段合并: %v n=%d req=%v", err, len(res.Entry.Attributes["member"]), c.requests)
	}
	// 上限：maxValues=1200 时取到上限后停止续取，并标记截断。
	c = &rangeConn{vals: members(2500), step: 1000}
	res, _, err = ReadEntry(context.Background(), c, "CN=g,DC=x", []string{"member"}, 1200)
	if err != nil || len(res.Entry.Attributes["member"]) != 1200 || res.Truncated["member"] != 1200 {
		t.Fatalf("上限截断: %v n=%d trunc=%v", err, len(res.Entry.Attributes["member"]), res.Truncated)
	}
	// 取到上限（1000<1200 → 续取第二段=2000>=1200）后必须停止：只有首次 + 一次续取，不再取第三段。
	if len(c.requests) != 2 {
		t.Fatalf("达到上限应停止续取: %v", c.requests)
	}
}

// 续取中途服务器不再分段、或条目已消失：剩下的值取不到，必须报 ErrRangeIncomplete，不能把只取到一部分的结果当成完整结果返回
// （导出时那就是静默截断）。
func TestReadEntryRangeIncompleteIsError(t *testing.T) {
	cases := []struct {
		name string
		c    *rangeConn
	}{
		{"服务器不再返回范围属性", &rangeConn{vals: members(3000), step: 1000, brokenAfter: 1}},
		{"续取时条目已消失", &rangeConn{vals: members(3000), step: 1000, vanishAfter: 1}},
	}
	for _, tc := range cases {
		res, _, err := ReadEntry(context.Background(), tc.c, "CN=g,DC=x", []string{"member"}, 0)
		if !errors.Is(err, ErrRangeIncomplete) {
			t.Fatalf("%s：应返回 ErrRangeIncomplete: %v", tc.name, err)
		}
		if len(res.Entry.Attributes) != 0 || len(tc.c.requests) != 2 {
			t.Fatalf("%s：出错时不应返回部分结果（req=%d）: %+v", tc.name, len(tc.c.requests), res.Entry)
		}
	}
}

func TestReadEntryRangeContinuationErrorIsReturned(t *testing.T) {
	c := &rangeConn{vals: members(3000), step: 1000, failAt: 2}
	res, _, err := ReadEntry(context.Background(), c, "CN=g,DC=x", []string{"member"}, 0)
	if !errors.Is(err, errFake) {
		t.Fatalf("续取出错必须返回该错误，而不是吞掉返回部分结果: %v", err)
	}
	if len(res.Entry.Attributes) != 0 {
		t.Fatalf("出错时不应返回部分结果: %+v", res.Entry)
	}
	// 第三段出错同样返回。
	c = &rangeConn{vals: members(3000), step: 1000, failAt: 3}
	if _, _, err := ReadEntry(context.Background(), c, "CN=g,DC=x", []string{"member"}, 0); !errors.Is(err, errFake) {
		t.Fatalf("第三段出错应返回错误: %v", err)
	}
}

// 服务器每段只回 1 个值：续取次数必须被 maxRangeRounds 截住并报错，而不是循环到取完 5000 个值。
func TestReadEntryRangeRoundsCapped(t *testing.T) {
	c := &rangeConn{vals: members(5000), step: 1}
	_, _, err := ReadEntry(context.Background(), c, "CN=g,DC=x", []string{"member"}, 0)
	if !errors.Is(err, ErrRangeRounds) {
		t.Fatalf("续取次数超限应返回 ErrRangeRounds: %v", err)
	}
	// 错误必须带结构化错误码穿过 ldapx 返回给调用方，否则前端只会落到通用 internal 错误。
	var coded interface{ ErrorCode() string }
	if !errors.As(err, &coded) || coded.ErrorCode() != "ldap.range.too_many_rounds" {
		t.Fatalf("续取超限错误应带错误码 ldap.range.too_many_rounds: %v", err)
	}
	// 首次 Search + maxRangeRounds 次续取。
	if len(c.requests) != maxRangeRounds+1 {
		t.Fatalf("请求次数 = %d，期望 %d", len(c.requests), maxRangeRounds+1)
	}
}

func TestParseRange(t *testing.T) {
	for _, c := range []struct {
		in     string
		base   string
		lo, hi int
		ok     bool
	}{{"member;range=0-1499", "member", 0, 1499, true}, {"member;range=1500-*", "member", 1500, -1, true}, {"Member;RANGE=5-9", "Member", 5, 9, true}, {"member", "", 0, 0, false}, {"member;range=a-*", "", 0, 0, false}, {"member;range=5", "", 0, 0, false}} {
		b, lo, hi, ok := parseRange(c.in)
		if b != c.base || lo != c.lo || hi != c.hi || ok != c.ok {
			t.Errorf("%q → %q %d %d %v", c.in, b, lo, hi, ok)
		}
	}
}
