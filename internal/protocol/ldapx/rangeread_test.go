package ldapx

import (
	"context"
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
	// brokenAfter>0：第 N 次续取起不再返回范围属性（模拟异常服务器，防死循环）。
	brokenAfter int
}

func (c *rangeConn) Search(_ context.Context, req SearchRequest) ([]Entry, error) {
	c.requests = append(c.requests, strings.Join(req.Attributes, ","))
	lo := 0
	for _, a := range req.Attributes {
		if _, l, _, ok := parseRange(a); ok {
			lo = l
		}
	}
	if c.brokenAfter > 0 && len(c.requests) > c.brokenAfter {
		return []Entry{{DN: req.BaseDN, Attributes: map[string][]string{"cn": {"x"}}}}, nil
	}
	hi := lo + c.step
	name := fmt.Sprintf("member;range=%d-%d", lo, hi-1)
	if hi >= len(c.vals) {
		hi = len(c.vals)
		name = fmt.Sprintf("member;range=%d-*", lo)
	}
	return []Entry{{DN: req.BaseDN, Attributes: map[string][]string{"cn": {"g"}, name: c.vals[lo:hi]}}}, nil
}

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
}

func TestReadEntryRangeStopsWhenServerStopsSegmenting(t *testing.T) {
	c := &rangeConn{vals: members(3000), step: 1000, brokenAfter: 1}
	res, _, err := ReadEntry(context.Background(), c, "CN=g,DC=x", []string{"member"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.requests) != 2 || len(res.Entry.Attributes["member"]) != 1000 {
		t.Fatalf("服务器不再返回范围属性时应停止而不是死循环: req=%d n=%d", len(c.requests), len(res.Entry.Attributes["member"]))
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
