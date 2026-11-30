package ldapx

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// maxRangeRounds 是范围检索续取次数的上限：正常的 AD 每段 1500 个值、值数上限 5000，几轮就够；
// 超过说明服务器行为异常（每段只回很少的值或反复回同一段），报错而不是无限续取。
const maxRangeRounds = 100

// ErrRangeRounds 表示范围检索续取次数超过 maxRangeRounds。
var ErrRangeRounds = errors.New("ldap.range.too_many_rounds: 范围检索续取次数超限，服务器返回的分段异常")

// ReadResult 是 ReadEntry 的结果：多值属性已按范围检索合并。
type ReadResult struct {
	Entry     Entry
	Truncated map[string]int // 因 maxValues 上限被截断的属性 → 实际已取到的值数
}

// ReadEntry 读取单个条目的全部（或指定）属性，并对 AD 的范围检索（`member;range=0-1499`）逐段取回合并，
// 每个属性最多取 maxValues 个值（<=0 取 5000）。条目不存在返回 (ReadResult{}, nil 条目 DN 为空)。
func ReadEntry(ctx context.Context, c Conn, dn string, attrs []string, maxValues int) (ReadResult, bool, error) {
	if maxValues <= 0 {
		maxValues = 5000
	}
	if len(attrs) == 0 {
		attrs = []string{"*"}
	}
	ents, err := c.Search(ctx, SearchRequest{BaseDN: dn, Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: attrs})
	if err != nil {
		return ReadResult{}, false, err
	}
	if len(ents) == 0 {
		return ReadResult{}, false, nil
	}
	res := ReadResult{Entry: Entry{DN: ents[0].DN, Attributes: map[string][]string{}}, Truncated: map[string]int{}}
	// pending：还要继续取的范围属性 → 下一段起点
	pending := map[string]int{}
	merge := func(e Entry) {
		for k, v := range e.Attributes {
			base, _, hi, ok := parseRange(k)
			if !ok {
				res.Entry.Attributes[k] = v
				continue
			}
			res.Entry.Attributes[base] = append(res.Entry.Attributes[base], v...)
			if hi >= 0 { // hi=-1 表示 "*"，已取完
				pending[base] = hi + 1
			} else {
				delete(pending, base)
			}
		}
	}
	merge(ents[0])
	for rounds := 0; len(pending) > 0; rounds++ {
		var req []string
		for base, from := range pending {
			if len(res.Entry.Attributes[base]) >= maxValues {
				res.Truncated[base] = len(res.Entry.Attributes[base])
				delete(pending, base)
				continue
			}
			req = append(req, fmt.Sprintf("%s;range=%d-*", base, from))
		}
		if len(req) == 0 {
			break
		}
		if rounds >= maxRangeRounds {
			return ReadResult{}, true, ErrRangeRounds
		}
		more, err := c.Search(ctx, SearchRequest{BaseDN: dn, Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: req})
		if err != nil {
			return ReadResult{}, true, err
		}
		if len(more) == 0 {
			break
		}
		// 本轮没有任何范围属性回来则停止，避免死循环。
		seen := false
		for k := range more[0].Attributes {
			if _, _, _, ok := parseRange(k); ok {
				seen = true
			}
		}
		if !seen {
			break
		}
		merge(more[0])
	}
	for k, v := range res.Entry.Attributes {
		if len(v) > maxValues {
			res.Entry.Attributes[k] = v[:maxValues]
			res.Truncated[k] = maxValues
		}
	}
	return res, true, nil
}

// parseRange 解析 "member;range=0-1499" / "member;range=1500-*"。
func parseRange(name string) (base string, lo, hi int, ok bool) {
	i := strings.Index(strings.ToLower(name), ";range=")
	if i < 0 {
		return "", 0, 0, false
	}
	base = name[:i]
	spec := name[i+len(";range="):]
	l, h, found := strings.Cut(spec, "-")
	if !found {
		return "", 0, 0, false
	}
	lo, err := strconv.Atoi(l)
	if err != nil {
		return "", 0, 0, false
	}
	if h == "*" {
		return base, lo, -1, true
	}
	hi, err = strconv.Atoi(h)
	if err != nil {
		return "", 0, 0, false
	}
	return base, lo, hi, true
}

// Supports 报告服务器是否声明支持某个控件（依据 RootDSE.supportedControl）。
func (r RootDSE) Supports(oid string) bool {
	for _, c := range r.SupportedControl {
		if c == oid {
			return true
		}
	}
	return false
}
