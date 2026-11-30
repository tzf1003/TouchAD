package directory

import (
	"context"
	"strings"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/protocol/secdesc"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// MaxACEsShown 是一次 ACL 读取最多返回的 ACE 条数（AD 的描述符上限 64 KiB 约 3000 条以内；留余量）。
const MaxACEsShown = 5000

// CodeACLDenied：目录没有返回安全描述符（账号没有 READ_CONTROL）。
const CodeACLDenied = "directory.acl_denied"

// ACL 读取对象的安全描述符：所有者、主组、DACL（不含 SACL，不要求 SeSecurityPrivilege），解析 ACE 并解析 SID 与权限 GUID 的名称。
// 属于敏感读取（动作 directory.read_acl，允许时写审计，只记 DN 与 ACE 数）。MCP 来源的调用方暂不开放（由 ipc/mcpserver 层不暴露）。
func (s *Service) ACL(ctx context.Context, actor access.Actor, domainID, dn string) (ACLResult, error) {
	dn = strings.TrimSpace(dn)
	if domainID == "" || dn == "" {
		return ACLResult{}, errs.New(errs.CodeInvalidArgument, "缺少域或 DN")
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActDirectoryReadACL, domainID, "读取对象的访问控制列表", "Read an object's access control list", dn, map[string]any{"dn": dn}))
	if err != nil {
		return ACLResult{}, err
	}
	var out ACLResult
	err = s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		ents, e := c.Search(ctx, ldapx.SearchRequest{BaseDN: dn, Scope: ldapx.ScopeBase, Filter: "(objectClass=*)",
			Attributes: []string{"nTSecurityDescriptor"}, SDFlags: ldapx.SDFlagsReadACL})
		if e != nil {
			return e
		}
		if len(ents) == 0 {
			return errs.New(errs.CodeNotFound, "对象不存在，或当前账号看不到它")
		}
		raw := ents[0].Get("nTSecurityDescriptor")
		if len(raw) == 0 {
			return errs.New(CodeACLDenied, "目录没有返回安全描述符：当前账号可能没有读取该对象权限（READ_CONTROL）的权限").WithHint("需要对该对象有「读取权限」")
		}
		sd, e := secdesc.Parse([]byte(raw[0]))
		if e != nil {
			return errs.Wrap(CodeReadFailed, "安全描述符无法解析", e)
		}
		r, e := s.buildACL(ctx, c, domainID, ents[0].DN, sd)
		if e != nil {
			return e
		}
		out = r
		return nil
	})
	return out, gr.Finish(ctx, err, map[string]any{"dn": dn, "ace_count": out.ACETotal, "unresolved": out.Unresolved})
}

func (s *Service) buildACL(ctx context.Context, c ldapx.Conn, domainID, dn string, sd *secdesc.SD) (ACLResult, error) {
	shown := sd.ACEs
	truncated := sd.ACETotal > len(shown)
	if len(shown) > MaxACEsShown {
		shown, truncated = shown[:MaxACEsShown], true
	}
	// 收集要解析的 SID 与 GUID。
	var sids, guids []string
	add := func(sid string) {
		if sid != "" {
			sids = append(sids, sid)
		}
	}
	add(sd.Owner)
	add(sd.Group)
	for _, a := range shown {
		add(a.SID)
		if a.ObjectType != "" {
			if _, _, ok := secdesc.LookupRight(a.ObjectType, a.Mask); !ok {
				guids = append(guids, a.ObjectType)
			}
		}
		if a.InheritedObjectType != "" {
			guids = append(guids, a.InheritedObjectType)
		}
	}
	var warns []string
	names, w, err := s.resolveSIDs(ctx, c, domainID, sids)
	if err != nil {
		return ACLResult{}, err
	}
	if w != "" {
		warns = append(warns, w)
	}
	gnames, w, err := s.resolveGUIDs(ctx, c, domainID, guids)
	if err != nil {
		return ACLResult{}, err
	}
	if w != "" {
		warns = append(warns, w)
	}
	domSID := s.domainSID(ctx, c, domainID)

	res := ACLResult{DN: dn, DACLPresent: sd.DACLPresent, NullDACL: sd.NullDACL, Protected: sd.DACLProtected(), AutoInherited: sd.DACLAutoInherited(),
		ACETotal: sd.ACETotal, Truncated: truncated, SDDL: sd.SDDLFor(domSID), ACEs: make([]ACEInfo, 0, len(shown))}
	if sd.Owner != "" {
		p := names[sd.Owner]
		res.Owner = &p
	}
	if sd.Group != "" {
		p := names[sd.Group]
		res.Group = &p
	}
	unresolved := map[string]bool{}
	for _, p := range names {
		if p.Kind == "unresolved" {
			unresolved[p.SID] = true
		}
	}
	res.Unresolved = len(unresolved)
	ref := func(guid string, mask uint32, class bool) *GUIDRef {
		if guid == "" {
			return nil
		}
		g := strings.ToLower(guid)
		if !class {
			if n, k, ok := secdesc.LookupRight(g, mask); ok {
				return &GUIDRef{GUID: g, Name: n, Kind: string(k)}
			}
		}
		if r, ok := gnames[g]; ok {
			return &r
		}
		return &GUIDRef{GUID: g, Kind: "unknown"}
	}
	for i, a := range shown {
		info := ACEInfo{Index: i, Type: a.TypeName, Allow: a.Allow, Principal: names[a.SID], Mask: a.Mask, Flags: secdesc.ACEFlagNames(a.Flags),
			AppliesTo: appliesTo(a), NoPropagate: a.Flags&secdesc.FlagNoPropagateInherit != 0, Inherited: a.Inherited(), InheritOnly: a.InheritOnly(),
			Callback: a.Callback, SDDL: a.SDDL(), Rights: []RightBit{}}
		for _, r := range secdesc.Rights(a.Mask) {
			info.Rights = append(info.Rights, RightBit{Name: r.Name, Code: r.Code})
		}
		info.ObjectType = ref(a.ObjectType, a.Mask, false)
		info.InheritedObjectType = ref(a.InheritedObjectType, a.Mask, true)
		res.ACEs = append(res.ACEs, info)
	}
	res.Warnings = warns
	return res, nil
}

// appliesTo 把继承标志归为「作用范围」枚举（界面翻译）。
func appliesTo(a secdesc.ACE) string {
	ci, oi := a.Flags&secdesc.FlagContainerInherit != 0, a.Flags&secdesc.FlagObjectInherit != 0
	io := a.InheritOnly()
	switch {
	case ci && oi && io:
		return "children_all"
	case ci && oi:
		return "this_all"
	case ci && io:
		return "children_containers"
	case ci:
		return "this_containers"
	case oi && io:
		return "children_objects"
	case oi:
		return "this_objects"
	}
	return "this_only"
}
