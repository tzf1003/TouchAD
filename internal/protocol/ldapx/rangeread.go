package ldapx

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// maxRangeRounds 是范围检索续取次数的上限。AD 默认每段 1500 个值（MaxValRange），续取轮数约为值数除以段长，
// 几百个值的组一两轮就够；超过上限说明服务器行为异常（每段只回很少的值或反复回同一段），报错而不是无限续取。
const maxRangeRounds = 100

// ErrRangeRounds 表示范围检索续取次数超过 maxRangeRounds：已取到的值不是完整结果，调用方必须中止，不能截断后继续。
var ErrRangeRounds = diag.New("", "ldap.range.too_many_rounds", "范围检索续取次数超限",
	"服务器返回的分段异常，或该属性的值多到超出续取上限。导出时可在「只导出这些属性」里去掉它后重试", false, nil)

// ErrRangeIncomplete 表示续取中途服务器不再返回该属性的后续分段（或条目在读取中途消失）：剩下的值取不到，
// 宁可报错也不把残缺的值当成完整结果返回。
var ErrRangeIncomplete = diag.New("", "ldap.range.incomplete", "范围检索返回的分段不完整",
	"服务器在续取过程中停止返回后续的值，多半是对象正在被修改；请稍后重试", true, nil)

// ReadResult 是 ReadEntry 的结果：多值属性已按范围检索合并。
type ReadResult struct {
	Entry     Entry
	Truncated map[string]int // 因 maxValues 上限被截断的属性 → 实际已取到的值数
}

// ReadEntry 读取单个条目的全部（或指定）属性，并对 AD 的范围检索（`member;range=0-1499`）逐段取回合并，
// 每个属性最多取 maxValues 个值（<=0 取 5000，超出的部分截断并记入 Truncated）。第二个返回值为 false 表示条目不存在。
// 续取中途失败不返回部分结果：服务器停止分段或条目消失返回 ErrRangeIncomplete，续取超过 maxRangeRounds 次返回 ErrRangeRounds。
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
		// 续取没有回任何条目，或本轮没有任何范围属性回来：服务器不再分段（或条目在读取中途消失），剩下的值取不到。
		// 这里必须报错而不是 break：break 会把残缺的值当成完整结果返回，导出时就成了静默截断。
		if len(more) == 0 {
			return ReadResult{}, true, ErrRangeIncomplete
		}
		seen := false
		for k := range more[0].Attributes {
			if _, _, _, ok := parseRange(k); ok {
				seen = true
			}
		}
		if !seen {
			return ReadResult{}, true, ErrRangeIncomplete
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
