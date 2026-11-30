//go:build integration

package directory

// 信任关系 / ACL / GPO 只读视图对 deploy/samba-ad 靶场的端到端测试：真实 LDAPS、真实 nTSecurityDescriptor、
// 与 `samba-tool dsacl get` / `gpo listall` / `gpo getlink` 对照。
//
// 靶场的限制（在 PR 里同样说明）：
//   - Samba 的 `samba-tool gpo create` 在容器里依赖 CLDAP finddc，跑不起来；GPO 对象由测试经管理员 LDAPS 直接写入
//     CN=Policies,CN=System（真实对象、真实 gPLink），结束后清理；SYSVOL 不涉及（本功能不读 SYSVOL）。
//   - Samba 无法与另一个域建立真实信任；信任关系测试读真实的 CN=System（本靶场没有信任时必须为空），
//     并由测试直接创建一个 trustedDomain 目录对象来验证属性解析——它是目录里的真实对象，不是建立好的信任，不能用于认证。

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/store"
)

func adminLDAP(t *testing.T, ca string) *goldap.Conn {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca))
	l, err := goldap.DialURL("ldaps://127.0.0.1:10636", goldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: "dc1.lab.touchad.test", MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	l.SetTimeout(60 * time.Second)
	if err := l.Bind(labAdmin, adminPass); err != nil {
		t.Fatal(err)
	}
	return l
}

// daclOnly 取 SDDL 里 DACL 部分（samba-tool 的输出还带 SACL）。
func daclOnly(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, ")S:"); i >= 0 {
		return s[:i+1]
	}
	return s
}

func TestLabACLMatchesSambaTool(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	op := access.Local("lab")
	ctx := context.Background()
	for _, dn := range []string{labBase, "OU=Corp," + labBase, "CN=Administrator,CN=Users," + labBase, "CN=Domain Admins,CN=Users," + labBase, "CN=Policies,CN=System," + labBase} {
		res, err := lb.svc.ACL(ctx, op, lb.domID, dn)
		if err != nil {
			t.Fatalf("%s: %v", dn, err)
		}
		want := daclOnly(sambaTool(t, "dsacl", "get", "--objectdn="+dn))
		want = want[strings.Index(want, "O:"):]
		if res.SDDL != want {
			i := 0
			for i < len(res.SDDL) && i < len(want) && res.SDDL[i] == want[i] {
				i++
			}
			t.Errorf("%s: SDDL 与 samba-tool 不一致，首个差异位置 %d：\n  got  …%s\n  want …%s", dn, i, clipAt(res.SDDL, i), clipAt(want, i))
		}
		if res.Owner == nil || res.Owner.Name == "" || res.Owner.Kind == "unresolved" || res.Group == nil {
			t.Errorf("%s: 所有者/主组应已解析名称: %+v %+v", dn, res.Owner, res.Group)
		}
		if res.Truncated || len(res.ACEs) != res.ACETotal || res.ACETotal == 0 {
			t.Errorf("%s: ACE 数异常 shown=%d total=%d", dn, len(res.ACEs), res.ACETotal)
		}
		for _, a := range res.ACEs {
			if a.Principal.Name == "" {
				t.Errorf("%s: ACE %d 的主体没有名称/SID: %+v", dn, a.Index, a.Principal)
			}
			for _, g := range []*GUIDRef{a.ObjectType, a.InheritedObjectType} {
				if g != nil && g.Kind == "unknown" {
					t.Errorf("%s: GUID %s 应能由内建表或架构解析", dn, g.GUID)
				}
			}
		}
	}

	// 域根上应有「复制目录更改」这类扩展权限（Samba 默认 ACL 里就有），名称来自内建表。
	res, err := lb.svc.ACL(ctx, op, lb.domID, labBase)
	if err != nil {
		t.Fatal(err)
	}
	var named bool
	for _, a := range res.ACEs {
		if a.ObjectType != nil && a.ObjectType.Kind == "extended-right" && a.ObjectType.Name != "" {
			named = true
		}
	}
	if !named {
		t.Error("域根 ACL 应含已命名的扩展权限")
	}
	// 继承标记：OU=Corp 上应同时有显式与继承的 ACE。
	corp, _ := lb.svc.ACL(ctx, op, lb.domID, "OU=Corp,"+labBase)
	var inh, exp int
	for _, a := range corp.ACEs {
		if a.Inherited {
			inh++
		} else {
			exp++
		}
	}
	if inh == 0 || exp == 0 {
		t.Errorf("OU=Corp 应同时有继承(%d)与显式(%d) ACE", inh, exp)
	}

	// 不存在的对象：明确的未找到，而不是空 ACL。
	if _, err := lb.svc.ACL(ctx, op, lb.domID, "CN=no-such-object-p26,"+labBase); err == nil {
		t.Error("不存在的对象应报错")
	}

	// 审计：每次读取都有 directory.read_acl，且不含描述符内容。
	var n int
	recs, _, err := lb.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range recs {
		if a.Action == string(access.ActDirectoryReadACL) {
			n++
			if strings.Contains(string(a.Detail), "O:DA") {
				t.Errorf("审计含描述符内容: %s", a.Detail)
			}
		}
	}
	if n < 6 {
		t.Errorf("读 ACL 的审计条数 %d，期望 ≥ 6", n)
	}
}

func clipAt(s string, i int) string {
	from := max(0, i-30)
	to := min(len(s), i+60)
	return s[from:to]
}

var reGPOBlock = regexp.MustCompile(`(?s)GPO\s+:\s+(\{[0-9A-F-]+\})\s+display name\s+:\s+(.*?)\n.*?version\s+:\s+(\d+)`)

func TestLabGPOsMatchSambaTool(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	op := access.Local("lab")
	ctx := context.Background()
	l := adminLDAP(t, lb.ca)

	id := "{7A1B2C3D-0026-4A26-9A26-0000000000A1}"
	id2 := "{7A1B2C3D-0026-4A26-9A26-0000000000A2}"
	pol := "CN=Policies,CN=System," + labBase
	corp := "OU=Corp," + labBase
	cleanup := func() {
		for _, g := range []string{id, id2} {
			_ = l.Del(goldap.NewDelRequest("CN=Machine,CN="+g+","+pol, nil))
			_ = l.Del(goldap.NewDelRequest("CN=User,CN="+g+","+pol, nil))
			_ = l.Del(goldap.NewDelRequest("CN="+g+","+pol, nil))
		}
		m := goldap.NewModifyRequest(corp, nil)
		m.Replace("gPLink", nil)
		m.Replace("gPOptions", nil)
		_ = l.Modify(m)
	}
	cleanup()
	t.Cleanup(cleanup)
	mk := func(g, name, flags, version string) {
		a := goldap.NewAddRequest("CN="+g+","+pol, nil)
		a.Attribute("objectClass", []string{"top", "container", "groupPolicyContainer"})
		a.Attribute("displayName", []string{name})
		a.Attribute("flags", []string{flags})
		a.Attribute("versionNumber", []string{version})
		a.Attribute("gPCFunctionalityVersion", []string{"2"})
		a.Attribute("gPCFileSysPath", []string{`\\lab.touchad.test\sysvol\lab.touchad.test\Policies\` + g})
		if err := l.Add(a); err != nil {
			t.Fatalf("创建 GPO 对象 %s: %v", g, err)
		}
	}
	mk(id, "TouchAD P26 Test A", "0", "196612") // 用户 3 / 计算机 4
	mk(id2, "TouchAD P26 Test B", "3", "65537")
	link := func(g, opt string) string { return "[LDAP://CN=" + g + "," + pol + ";" + opt + "]" }
	m := goldap.NewModifyRequest(corp, nil)
	m.Replace("gPLink", []string{link(id, "0") + link(id2, "2")})
	m.Replace("gPOptions", []string{"1"})
	if err := l.Modify(m); err != nil {
		t.Fatalf("设置 gPLink: %v", err)
	}

	res, err := lb.svc.GPOs(ctx, op, lb.domID)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]GPO{}
	for _, g := range res.GPOs {
		byID[g.ID] = g
	}
	// 与 samba-tool gpo listall 对照：同一批 GPO、显示名与版本号一致。
	out := sambaTool(t, "gpo", "listall", "-H", "ldap://localhost", "-U", "Administrator%"+adminPass)
	ms := reGPOBlock.FindAllStringSubmatch(out, -1)
	if len(ms) != len(res.GPOs) || len(ms) < 4 {
		t.Fatalf("GPO 数量：服务 %d，samba-tool %d\n%s", len(res.GPOs), len(ms), out)
	}
	for _, m := range ms {
		g, ok := byID[m[1]]
		if !ok {
			t.Errorf("samba-tool 列出的 %s 不在结果里", m[1])
			continue
		}
		if g.DisplayName != strings.TrimSpace(m[2]) || fmt.Sprint(g.VersionNumber) != m[3] {
			t.Errorf("%s: 显示名/版本 服务=%q/%d samba-tool=%q/%s", m[1], g.DisplayName, g.VersionNumber, strings.TrimSpace(m[2]), m[3])
		}
	}
	a, b := byID[id], byID[id2]
	if a.UserVersion != 3 || a.ComputerVersion != 4 || !a.UserEnabled || !a.ComputerEnabled {
		t.Errorf("A 版本/状态异常: %+v", a)
	}
	if b.UserEnabled || b.ComputerEnabled || b.UserVersion != 1 || b.ComputerVersion != 1 {
		t.Errorf("B 版本/状态异常: %+v", b)
	}
	// 链接与 samba-tool gpo getlink 对照。
	var tg GPOTarget
	for _, x := range res.Targets {
		if x.DN == corp {
			tg = x
		}
	}
	if !tg.BlockInheritance || len(tg.Links) != 2 || tg.Kind != "ou" {
		t.Fatalf("Corp 链接目标异常: %+v", tg)
	}
	if tg.Links[0].GPOID != id || tg.Links[1].GPOID != id2 || !tg.Links[1].Enforced || tg.Links[0].Enforced {
		t.Errorf("链接顺序/强制异常: %+v", tg.Links)
	}
	gl := sambaTool(t, "gpo", "getlink", corp, "-H", "ldap://localhost", "-U", "Administrator%"+adminPass)
	for _, g := range []string{id, id2} {
		if !strings.Contains(strings.ToUpper(gl), g) {
			t.Errorf("samba-tool getlink 里没有 %s:\n%s", g, gl)
		}
	}
	if len(a.Links) != 1 || a.Links[0].TargetDN != corp {
		t.Errorf("A 的反向链接异常: %+v", a.Links)
	}
	// 默认域策略应链接到域根（Samba 默认 gPLink）。
	if d := byID["{31B2F340-016D-11D2-945F-00C04FB984F9}"]; d.DisplayName != "Default Domain Policy" || len(d.Links) == 0 {
		t.Errorf("Default Domain Policy 应链接到域根: %+v", d)
	}
}

func TestLabTrusts(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	op := access.Local("lab")
	ctx := context.Background()
	l := adminLDAP(t, lb.ca)
	dn := "CN=trust-p26.example.test,CN=System," + labBase
	_ = l.Del(goldap.NewDelRequest(dn, nil))
	t.Cleanup(func() { _ = l.Del(goldap.NewDelRequest(dn, nil)) })

	// 1) 靶场没有真实信任：读取真实的 CN=System，结果必须为空，不得凭空造数据。
	before, err := lb.svc.Trusts(ctx, op, lb.domID)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Trusts) != 0 || before.Domain == "" {
		t.Fatalf("靶场不应有信任: %+v", before)
	}

	// 2) 直接创建一个 trustedDomain 目录对象（不是建立好的信任），验证真实目录属性的解析。
	a := goldap.NewAddRequest(dn, nil)
	a.Attribute("objectClass", []string{"top", "leaf", "trustedDomain"})
	a.Attribute("trustPartner", []string{"trust-p26.example.test"})
	a.Attribute("flatName", []string{"P26EXAMPLE"})
	a.Attribute("trustDirection", []string{"3"})
	a.Attribute("trustType", []string{"2"})
	a.Attribute("trustAttributes", []string{"8"})
	if err := l.Add(a); err != nil {
		// Samba 拒绝经 LDAP 创建 LSA 类对象（trustedDomain）：信任属性解析只由单元测试与 winlab 覆盖，PR 里如实说明。
		t.Logf("Samba 不允许直接创建 trustedDomain 对象，跳过属性解析部分：%v", err)
		return
	}
	res, err := lb.svc.Trusts(ctx, op, lb.domID)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Trusts) != 1 {
		t.Fatalf("trusts = %+v", res.Trusts)
	}
	tr := res.Trusts[0]
	if tr.Partner != "trust-p26.example.test" || tr.FlatName != "P26EXAMPLE" || tr.DirectionName != "bidirectional" || tr.TypeName != "uplevel" ||
		tr.Kind != "forest" || !tr.Transitive || tr.Created == "" {
		t.Errorf("信任解析异常: %+v", tr)
	}
}
