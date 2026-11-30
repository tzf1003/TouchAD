package directory

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// trustedDomain 的 trustAttributes 位（MS-ADTS §6.1.6.7.9）。
const (
	trustNonTransitive    = 0x1
	trustQuarantined      = 0x4 // SID 筛选
	trustForestTransitive = 0x8
	trustCrossOrg         = 0x10 // 选择性身份验证
	trustWithinForest     = 0x20
	trustTreatAsExternal  = 0x40   // 林信任按外部信任处理（SID 筛选按外部信任规则）
	trustNoAuthTargetVal  = 0x1000 // DISABLE_AUTH_TARGET_VALIDATION：不校验认证目标
)

var trustAttrFlags = []adattr.Flag{
	{Name: "NON_TRANSITIVE", Mask: 0x1}, {Name: "UPLEVEL_ONLY", Mask: 0x2}, {Name: "QUARANTINED_DOMAIN", Mask: 0x4},
	{Name: "FOREST_TRANSITIVE", Mask: 0x8}, {Name: "CROSS_ORGANIZATION", Mask: 0x10}, {Name: "WITHIN_FOREST", Mask: 0x20},
	{Name: "TREAT_AS_EXTERNAL", Mask: 0x40}, {Name: "USES_RC4_ENCRYPTION", Mask: 0x80}, {Name: "CROSS_ORGANIZATION_NO_TGT_DELEGATION", Mask: 0x200},
	{Name: "PIM_TRUST", Mask: 0x400}, {Name: "CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION", Mask: 0x800},
	{Name: "DISABLE_AUTH_TARGET_VALIDATION", Mask: 0x1000},
}

// SID 筛选状态。
const (
	sidFilterOn  = "on"
	sidFilterOff = "off"
	sidFilterNA  = "n/a"
)

// trustReadAttrs 是读取信任关系时请求的属性。刻意不含 trustAuthIncoming/trustAuthOutgoing（信任口令）与 initialAuth*：
// 它们在 internal/redact 的敏感清单里，本视图不需要。
var trustReadAttrs = []string{"name", "trustPartner", "flatName", "trustDirection", "trustType", "trustAttributes", "securityIdentifier", "whenCreated", "whenChanged"}

// Trusts 列出本域的信任关系（CN=System 下的 trustedDomain 对象）。只读，动作 directory.read。
func (s *Service) Trusts(ctx context.Context, actor access.Actor, domainID string) (TrustResult, error) {
	if domainID == "" {
		return TrustResult{}, errs.New(errs.CodeInvalidArgument, "缺少域")
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActDirectoryRead, domainID, "读取信任关系", "Read domain trusts", "", nil))
	if err != nil {
		return TrustResult{}, err
	}
	var out TrustResult
	err = s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		base := s.rootOf(domainID).DefaultNamingContext
		if base == "" {
			return errs.New(errs.CodeInvalidArgument, "无法确定域的默认命名上下文")
		}
		out = TrustResult{Domain: base, Trusts: []Trust{}}
		ents, e := searchAll(ctx, c, ldapx.SearchRequest{BaseDN: "CN=System," + base, Scope: ldapx.ScopeOne,
			Filter: "(objectClass=trustedDomain)", Attributes: trustReadAttrs, TimeLimit: searchTimeLimit}, 1000)
		if e != nil {
			return e
		}
		for _, ent := range ents {
			out.Trusts = append(out.Trusts, shapeTrust(ent))
		}
		sort.Slice(out.Trusts, func(i, j int) bool {
			return strings.ToLower(out.Trusts[i].Partner) < strings.ToLower(out.Trusts[j].Partner)
		})
		return nil
	})
	return out, gr.Finish(ctx, err, map[string]any{"count": len(out.Trusts)})
}

func atoi(s string) int {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return int(n)
}

func shapeTrust(e ldapx.Entry) Trust {
	t := Trust{DN: e.DN, Partner: first(e, "trustPartner"), FlatName: first(e, "flatName"), Direction: atoi(first(e, "trustDirection")), Type: atoi(first(e, "trustType"))}
	if t.Partner == "" {
		t.Partner = first(e, "name")
	}
	attrs := uint32(atoi(first(e, "trustAttributes")))
	t.Attributes = attrs
	t.AttributeFlags = []string{}
	fl, _ := adattr.Flags(trustAttrFlags, attrs)
	for _, f := range fl {
		t.AttributeFlags = append(t.AttributeFlags, f.Name)
	}
	if v := e.Get("securityIdentifier"); len(v) > 0 {
		if sid, err := adattr.SIDString([]byte(v[0])); err == nil {
			t.SID = sid
		}
	}
	switch t.Direction {
	case 0:
		t.DirectionName = "disabled"
	case 1:
		t.DirectionName = "inbound"
	case 2:
		t.DirectionName = "outbound"
	case 3:
		t.DirectionName = "bidirectional"
	default:
		t.DirectionName = "unknown"
	}
	switch t.Type {
	case 1:
		t.TypeName = "downlevel"
	case 2:
		t.TypeName = "uplevel"
	case 3:
		t.TypeName = "mit"
	case 4:
		t.TypeName = "dce"
	case 5:
		t.TypeName = "aad" // Microsoft Entra ID（Azure AD）信任
	default:
		t.TypeName = "unknown"
	}
	switch {
	case t.Type == 3:
		t.Kind = "realm"
	case t.Type == 5:
		t.Kind = "aad"
	case attrs&trustWithinForest != 0:
		t.Kind = "within_forest"
	case attrs&trustForestTransitive != 0:
		t.Kind = "forest"
	case t.Type == 1 || t.Type == 2:
		t.Kind = "external"
	default:
		t.Kind = "unknown"
	}
	// 可传递性按信任范围判定：林内与林信任本质上可传递；Kerberos 领域看 NON_TRANSITIVE 位；外部（NT4/Uplevel 外部）与 AAD 信任不可传递
	// ——外部信任即使没有置 NON_TRANSITIVE 位也不能当作可传递。
	switch t.Kind {
	case "within_forest", "forest":
		t.Transitive = true
	case "realm":
		t.Transitive = attrs&trustNonTransitive == 0
	}
	// SID 筛选：QUARANTINED_DOMAIN 位只对外部信任有意义；林信任在林边界默认就做 SID 筛选（除非 TREAT_AS_EXTERNAL 让它按外部信任处理）；
	// 林内、Kerberos 领域、AAD 信任不适用。「关闭」只在外部（含 TREAT_AS_EXTERNAL 的林信任）缺少该位时才给出，界面据此告警。
	switch {
	case t.Kind == "external" || (t.Kind == "forest" && attrs&trustTreatAsExternal != 0):
		t.SIDFilter = sidFilterOff
		if attrs&trustQuarantined != 0 {
			t.SIDFilter = sidFilterOn
		}
	case t.Kind == "forest":
		t.SIDFilter = sidFilterOn
	default:
		t.SIDFilter = sidFilterNA
	}
	t.AuthTargetValidationOff = attrs&trustNoAuthTargetVal != 0
	t.SelectiveAuth = attrs&trustCrossOrg != 0
	t.Created, t.Changed = genTime(first(e, "whenCreated")), genTime(first(e, "whenChanged"))
	return t
}

func genTime(s string) string {
	if s == "" {
		return ""
	}
	t, err := adattr.GeneralizedTime(s)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
