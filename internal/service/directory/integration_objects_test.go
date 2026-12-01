//go:build integration

package directory

// 类型化对象管理（#18）对 Samba AD 靶场的端到端测试：真实 LDAPS 上的 用户/组/OU/计算机 列表、详情、
// 新建、启用禁用、成员增删、移动、重命名、删除；管理员重置口令与用户自行改密后用新口令真实绑定；
// 明文连接上的重置口令被拒绝。写入全部发生在各测试自建的临时 OU 下，用完删除。

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/domain"
	"github.com/tzf1003/touchad/internal/store"
)

// bindAs 在真实 LDAPS 上用 upn/口令绑定，返回绑定错误（nil=成功）。
func bindAs(t *testing.T, ca, upn, pw string) error {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca))
	l, err := goldap.DialURL("ldaps://127.0.0.1:10636", goldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: "dc1.lab.touchad.test", MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.SetTimeout(30 * time.Second)
	return l.Bind(upn, pw)
}

// lastConfirms 返回最近 n 个确认框请求（按先后顺序）。
func (lb *lab) lastConfirms(n int) []access.ConfirmRequest {
	lb.conf.mu.Lock()
	defer lb.conf.mu.Unlock()
	return append([]access.ConfirmRequest(nil), lb.conf.reqs[len(lb.conf.reqs)-n:]...)
}

// wantInvalidCredentials52e 断言绑定因凭据错误被拒（AD 子错误 52e：用户名或口令不对）。
// 判据用 go-ldap 的 InvalidCredentials 结果码 49 并要求消息带 data 52e，避免把网络/策略类失败误认成口令失效。
func wantInvalidCredentials52e(t *testing.T, err error, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s：应绑定失败（52e），实际成功", what)
	}
	if !goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials) || !strings.Contains(err.Error(), "52e") {
		t.Fatalf("%s：应是 InvalidCredentials/52e，实际: %v", what, err)
	}
}

func (lb *lab) mustObjects(t *testing.T, req ListRequest) ObjectPage {
	t.Helper()
	req.DomainID = lb.domID
	pg, err := lb.svc.ListObjects(context.Background(), access.Local("lab"), req)
	if err != nil {
		t.Fatalf("ListObjects(%+v): %v", req, err)
	}
	return pg
}

func TestLabObjectsListAndDetail(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	ctx := context.Background()
	op := access.Local("lab")

	users := lb.mustObjects(t, ListRequest{Kind: KindUser, BaseDN: "OU=Corp," + labBase, Max: 1000})
	names := map[string]DirObject{}
	for _, o := range users.Objects {
		if o.Kind != KindUser {
			t.Fatalf("用户列表里混入了 %s: %+v", o.Kind, o)
		}
		names[strings.ToLower(o.SAM)] = o
	}
	if _, ok := names["alice"]; !ok {
		t.Fatalf("用户列表应含 alice，实际 %d 个", len(users.Objects))
	}
	// 与 samba-tool 对账：Corp 下的用户集合一致。
	out := sambaTool(t, "user", "list")
	for sam := range names {
		if !strings.Contains(strings.ToLower(out), sam) {
			t.Errorf("samba-tool user list 里没有 %s", sam)
		}
	}
	a := names["alice"]
	if !a.Enabled || a.Name == "" || a.PwdLastSet == "" || a.Parent == "" {
		t.Fatalf("alice 字段解码不全: %+v", a)
	}

	// 计算机：区分目录对象，不是在线主机；WS01/SRV01 是靶场里的计算机账户。
	comps := lb.mustObjects(t, ListRequest{Kind: KindComputer, Max: 1000})
	seen := map[string]bool{}
	for _, c := range comps.Objects {
		if c.Kind != KindComputer {
			t.Fatalf("计算机列表混入 %s", c.Kind)
		}
		seen[strings.ToUpper(strings.TrimSuffix(c.SAM, "$"))] = true
	}
	if !seen["WS01"] || !seen["SRV01"] {
		t.Fatalf("计算机列表应含 WS01/SRV01: %v", seen)
	}
	if !seen["DC1"] {
		t.Logf("提示：列表未含域控 DC1：%v", seen)
	}
	dcs := 0
	for _, c := range comps.Objects {
		if c.IsDC {
			dcs++
		}
	}
	if dcs == 0 {
		t.Error("应识别出至少一个域控计算机账户（UAC SERVER_TRUST_ACCOUNT）")
	}

	// 组 + 筛选 + 详情（成员）。
	groups := lb.mustObjects(t, ListRequest{Kind: KindGroup, Query: "IT-Admins"})
	if len(groups.Objects) != 1 || groups.Objects[0].GroupScope == "" {
		t.Fatalf("按名搜索组: %+v", groups.Objects)
	}
	d, err := lb.svc.GetObject(ctx, op, lb.domID, groups.Objects[0].DN, KindGroup)
	if err != nil {
		t.Fatal(err)
	}
	memberOut := sambaTool(t, "group", "listmembers", "IT-Admins")
	if got, want := len(d.Members), len(strings.Fields(memberOut)); got != want {
		t.Errorf("IT-Admins 成员数 页面=%d samba-tool=%d", got, want)
	}
	// 反向：成员的 memberOf 里有该组。
	if len(d.Members) > 0 {
		um, err := lb.svc.GetObject(ctx, op, lb.domID, d.Members[0], KindUser)
		if err == nil {
			found := false
			for _, g := range um.MemberOf {
				found = found || strings.EqualFold(g, groups.Objects[0].DN)
			}
			if !found {
				t.Errorf("%s 的 memberOf 缺 IT-Admins: %v", d.Members[0], um.MemberOf)
			}
		}
	}
	// 类型不符。
	if _, err := lb.svc.GetObject(ctx, op, lb.domID, groups.Objects[0].DN, KindUser); codeOf(err) != CodeKindMismatch {
		t.Errorf("以用户身份读组应 kind_mismatch: %v", err)
	}

	// OU 列表带子对象数。
	ous := lb.mustObjects(t, ListRequest{Kind: KindOU, BaseDN: labBase, Max: 100})
	var corp *DirObject
	for i := range ous.Objects {
		if strings.EqualFold(ous.Objects[i].Name, "Corp") {
			corp = &ous.Objects[i]
		}
	}
	if corp == nil {
		t.Fatalf("OU 列表应含 Corp: %d 项", len(ous.Objects))
	}
	od, err := lb.svc.GetObject(ctx, op, lb.domID, corp.DN, KindOU)
	if err != nil || od.ChildCount < 4 {
		t.Fatalf("Corp 子对象数 = %d, %v（至少 Users/Servers/Workstations/Groups）", od.ChildCount, err)
	}

	// 状态筛选：禁用账户（Guest 默认禁用）。
	dis := lb.mustObjects(t, ListRequest{Kind: KindUser, Status: StatusDisabled, Max: 100})
	var guest bool
	for _, o := range dis.Objects {
		if o.Enabled {
			t.Errorf("禁用筛选里出现启用账户 %s", o.SAM)
		}
		guest = guest || strings.EqualFold(o.SAM, "Guest")
	}
	if !guest {
		t.Error("禁用筛选应含 Guest")
	}
}

func TestLabObjectsLifecycle(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	sam := fmt.Sprintf("t18u%d", time.Now().UnixNano()%1e9)

	// 新建用户（带口令、启用）。口令是高风险动作，要确认。
	before := lb.conf.count()
	pw := "TouchAD-Lab-First1!"
	res, err := lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: "t18 user", SAM: sam, UPN: sam + "@lab.touchad.test",
		GivenName: "T", Surname: "Eighteen", DisplayName: "T Eighteen", Password: secret.FromString(pw), Enabled: true})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if lb.conf.count() != before+2 { // 带初始口令的新建是一次 Add，两级原生确认（#94）
		t.Errorf("新建并启用用户应恰好两级确认: %d→%d", before, lb.conf.count())
	}
	u, err := lb.svc.GetObject(ctx, op, lb.domID, res.DN, KindUser)
	if err != nil || !u.Enabled || u.DisplayName != "T Eighteen" {
		t.Fatalf("新建后读回: %+v %v", u.DirObject, err)
	}
	if err := bindAs(t, lb.ca, sam+"@lab.touchad.test", pw); err != nil {
		t.Fatalf("新建用户用初始口令应能绑定: %v", err)
	}

	// 编辑常用属性。
	if _, err := lb.svc.UpdateObject(ctx, op, UpdateObjectRequest{DomainID: lb.domID, DN: res.DN, Kind: KindUser, Set: map[string]string{"title": "Engineer", "department": "R&D"}}); err != nil {
		t.Fatalf("UpdateObject: %v", err)
	}
	if v, _ := lb.entryAttr(t, res.DN, "title"); len(v) != 1 || v[0] != "Engineer" {
		t.Fatalf("title = %v", v)
	}

	// 禁用 → 绑定失败 → 启用 → 绑定成功。
	if _, err := lb.svc.SetEnabled(ctx, op, lb.domID, res.DN, false, Expect{}); err != nil {
		t.Fatalf("禁用: %v", err)
	}
	if err := bindAs(t, lb.ca, sam+"@lab.touchad.test", pw); err == nil {
		t.Fatal("禁用账户不应能绑定")
	}
	if _, err := lb.svc.SetEnabled(ctx, op, lb.domID, res.DN, true, Expect{}); err != nil {
		t.Fatalf("启用: %v", err)
	}
	if err := bindAs(t, lb.ca, sam+"@lab.touchad.test", pw); err != nil {
		t.Fatalf("启用后应能绑定: %v", err)
	}
	// 解锁（lockoutTime=0）在目录上可执行。
	if _, err := lb.svc.UnlockAccount(ctx, op, lb.domID, res.DN, Expect{}); err != nil {
		t.Fatalf("解锁: %v", err)
	}

	// 新建组并加/移成员。
	grp, err := lb.svc.CreateGroup(ctx, op, CreateGroupRequest{DomainID: lb.domID, ParentDN: ou, Name: "t18grp", Scope: "global", Security: true, Description: "t18"})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	g, err := lb.svc.GetObject(ctx, op, lb.domID, grp.DN, KindGroup)
	if err != nil || g.GroupScope != "global" || !g.Security {
		t.Fatalf("组读回: %+v %v", g.DirObject, err)
	}
	if _, err := lb.svc.AddMembers(ctx, op, MembersRequest{DomainID: lb.domID, GroupDN: grp.DN, Members: []string{res.DN}}); err != nil {
		t.Fatalf("AddMembers: %v", err)
	}
	if _, err := lb.svc.AddMembers(ctx, op, MembersRequest{DomainID: lb.domID, GroupDN: grp.DN, Members: []string{res.DN}}); codeOf(err) != CodeMemberExists {
		t.Fatalf("重复加入应 member_exists: %v", err)
	}
	if g, _ = lb.svc.GetObject(ctx, op, lb.domID, grp.DN, KindGroup); len(g.Members) != 1 {
		t.Fatalf("成员 = %v", g.Members)
	}
	if out := sambaTool(t, "group", "listmembers", "t18grp"); !strings.Contains(out, "t18 user") && !strings.Contains(strings.ToLower(out), sam) {
		t.Errorf("samba-tool 未见成员: %s", out)
	}
	if u, _ = lb.svc.GetObject(ctx, op, lb.domID, res.DN, KindUser); len(u.MemberOf) == 0 {
		t.Errorf("用户 memberOf 应含新组: %v", u.MemberOf)
	}
	if _, err := lb.svc.RemoveMembers(ctx, op, MembersRequest{DomainID: lb.domID, GroupDN: grp.DN, Members: []string{res.DN}}); err != nil {
		t.Fatalf("RemoveMembers: %v", err)
	}
	if _, err := lb.svc.RemoveMembers(ctx, op, MembersRequest{DomainID: lb.domID, GroupDN: grp.DN, Members: []string{res.DN}}); codeOf(err) != CodeMemberMissing {
		t.Fatalf("重复移出应 member_missing: %v", err)
	}

	// 新建 OU、计算机，移动（高风险确认）、重命名、删除。
	sub, err := lb.svc.CreateOU(ctx, op, CreateOURequest{DomainID: lb.domID, ParentDN: ou, Name: "t18sub", Description: "x"})
	if err != nil {
		t.Fatalf("CreateOU: %v", err)
	}
	comp, err := lb.svc.CreateComputer(ctx, op, CreateComputerRequest{DomainID: lb.domID, ParentDN: ou, Name: fmt.Sprintf("T18PC%d", time.Now().UnixNano()%1e6)})
	if err != nil {
		t.Fatalf("CreateComputer: %v", err)
	}
	c, err := lb.svc.GetObject(ctx, op, lb.domID, comp.DN, KindComputer)
	if err != nil || c.Enabled || !strings.HasSuffix(c.SAM, "$") {
		t.Fatalf("新建计算机应为禁用的计算机账户: %+v %v", c.DirObject, err)
	}
	before = lb.conf.count()
	mv, err := lb.svc.MoveObject(ctx, op, lb.domID, comp.DN, sub.DN, KindComputer, Expect{})
	if err != nil || mv.Risk != "high" || lb.conf.count() != before+1 {
		t.Fatalf("移动: %+v %v 确认 %d→%d", mv, err, before, lb.conf.count())
	}
	rn, err := lb.svc.RenameObject(ctx, op, lb.domID, sub.DN, "t18sub2", KindOU, Expect{})
	if err != nil {
		t.Fatalf("RenameObject: %v", err)
	}
	// 非空 OU 不递归删除 → 被目录拒绝（not_leaf），不丢数据。
	if _, err := lb.svc.DeleteObject(ctx, op, lb.domID, rn.DN, KindOU, false, Expect{}); err == nil {
		t.Fatal("非空 OU 非递归删除应被拒绝")
	}
	if _, ok := lb.entryAttr(t, rn.DN, "ou"); !ok {
		t.Fatal("被拒绝后 OU 仍应存在")
	}
	if _, err := lb.svc.DeleteObject(ctx, op, lb.domID, rn.DN, KindOU, true, Expect{}); err != nil {
		t.Fatalf("递归删除 OU: %v", err)
	}
	if _, err := lb.svc.DeleteObject(ctx, op, lb.domID, res.DN, KindUser, false, Expect{}); err != nil {
		t.Fatalf("删除用户: %v", err)
	}
	if _, ok := lb.entryAttr(t, res.DN, "cn"); ok {
		t.Fatal("用户应已删除")
	}

	// 审计：带初始口令的新建是一次 Add（两级确认，判定记 confirm_levels=2），成对记录且不含口令。
	rs := lb.auditRecs(t, access.ActDirectoryAdd)
	if len(rs) < 2 {
		t.Fatalf("应有新建（含初始口令）的判定+结果记录: %d", len(rs))
	}
	two := false
	for _, r := range rs {
		two = two || strings.Contains(string(r.Detail), `"confirm_levels":2`)
	}
	if !two {
		t.Fatal("新建带初始口令的判定审计应记 confirm_levels=2")
	}
	all, _, _ := lb.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 1000})
	for _, r := range all {
		if strings.Contains(string(r.Detail), pw) {
			t.Fatalf("审计详情里出现了口令: %s", r.Action)
		}
	}
}

func TestLabPasswordResetAndSelfChange(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	// 靶场默认最短口令年龄 1 天，自行改密会被 constraint 拒绝；放开后还原。
	sambaTool(t, "domain", "passwordsettings", "set", "--min-pwd-age=0")
	t.Cleanup(func() { sambaTool(t, "domain", "passwordsettings", "set", "--min-pwd-age=1") })

	sam := fmt.Sprintf("t18p%d", time.Now().UnixNano()%1e9)
	upn := sam + "@lab.touchad.test"
	first, second, third := "TouchAD-Lab-First1!", "TouchAD-Lab-Second2!", "TouchAD-Lab-Third3!"
	u, err := lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: sam, SAM: sam, UPN: upn, Password: secret.FromString(first), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}

	// 管理员重置（Replace unicodePwd）：旧口令失效，新口令可绑定。
	if _, err := lb.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: lb.domID, DN: u.DN, Password: secret.FromString(second)}); err != nil {
		t.Fatalf("重置口令: %v", err)
	}
	// 注：AD/Samba 对刚被替换的上一个口令有短暂宽限（上一代口令仍被接受），所以单次重置后不断言旧口令立即失效，
	// 只断言新口令生效；失效断言放在下面「连续重置两次」之后，对最早的口令断言（#93）。
	if err := bindAs(t, lb.ca, upn, second); err != nil {
		t.Fatalf("重置后新口令应能绑定: %v", err)
	}
	// 每次重置都是两级原生确认（#94）：第一级 1/2、第二级 2/2，第二级强调不可撤销，两级都同意才写；审计判定记 confirm_levels=2。
	if lvls := lb.lastConfirms(2); lvls[0].Stage != 1 || lvls[0].Stages != 2 || lvls[1].Stage != 2 || lvls[1].Stages != 2 || !strings.Contains(lvls[1].Summary, "不可撤销") {
		t.Fatalf("重置口令应弹两级确认: %+v", lvls)
	}
	// 再连续重置一次：最早的口令（first）此时已落出「上一代宽限」，必须以 52e 失败；上一代（second）可能仍在宽限内，不断言。
	fourth := "TouchAD-Lab-Fourth4!"
	if _, err := lb.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: lb.domID, DN: u.DN, Password: secret.FromString(fourth)}); err != nil {
		t.Fatalf("第二次重置口令: %v", err)
	}
	if err := bindAs(t, lb.ca, upn, fourth); err != nil {
		t.Fatalf("第二次重置后新口令应能绑定: %v", err)
	}
	wantInvalidCredentials52e(t, bindAs(t, lb.ca, upn, first), "连续重置两次后最早的口令")
	// 第二级取消：零写入，口令保持不变（fourth 仍可绑定），错误码是 confirm_declined。
	lb.conf.mu.Lock()
	n0 := len(lb.conf.reqs)
	lb.conf.during = func() { // 第一级通过时挂上第二级的钩子：第二级拒绝
		lb.conf.mu.Lock()
		lb.conf.during = func() { lb.conf.set(false) }
		lb.conf.mu.Unlock()
	}
	lb.conf.mu.Unlock()
	_, err = lb.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: lb.domID, DN: u.DN, Password: secret.FromString("TouchAD-Lab-Never5!")})
	lb.conf.set(true)
	time.Sleep(access.DeclineCooldown + 500*time.Millisecond) // 取消后同一动作有真实时间的冷却
	if codeOf(err) != "access.confirm_declined" {
		t.Fatalf("第二级取消应 confirm_declined: %v", err)
	}
	if got := lb.conf.count() - n0; got != 2 {
		t.Fatalf("应弹到第二级为止: %d", got)
	}
	if err := bindAs(t, lb.ca, upn, fourth); err != nil {
		t.Fatalf("第二级取消后口令应保持不变: %v", err)
	}
	if err := bindAs(t, lb.ca, upn, "TouchAD-Lab-Never5!"); err == nil {
		t.Fatal("第二级取消后被取消的口令不得生效")
	}
	for _, r := range lb.auditRecs(t, access.ActDirectoryResetPassword) {
		if r.Phase == store.PhaseDecision && r.Result == store.ResultAllowed && !strings.Contains(string(r.Detail), `"confirm_levels":2`) {
			t.Fatalf("放行判定应记录两级确认: %s", r.Detail)
		}
	}
	second = fourth // 后续自行改密的旧口令
	// 不满足复杂度 → 结构化的策略错误，口令不出现在错误里。
	_, err = lb.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: lb.domID, DN: u.DN, Password: secret.FromString("weak")})
	if codeOf(err) != CodePasswordPolicy || strings.Contains(err.Error(), "weak") {
		t.Fatalf("弱口令应 password_policy 且不回显: %v", err)
	}
	// 用户自行改密：以该用户身份连接，Delete(旧)+Add(新)。
	self := newLabAsUser(t, lb, upn, second)
	if _, err := self.svc.ChangePassword(ctx, op, ChangePasswordRequest{DomainID: self.domID, DN: u.DN, OldPassword: secret.FromString("TouchAD-Wrong-Old9!"), NewPassword: secret.FromString(third)}); codeOf(err) != CodePasswordWrongOld {
		t.Fatalf("旧口令错误应 password_wrong_old: %v", err)
	}
	nSelf := self.conf.count()
	if _, err := self.svc.ChangePassword(ctx, op, ChangePasswordRequest{DomainID: self.domID, DN: u.DN, OldPassword: secret.FromString(second), NewPassword: secret.FromString(third)}); err != nil {
		t.Fatalf("自行改密: %v", err)
	}
	if got := self.conf.count() - nSelf; got != 2 {
		t.Fatalf("改密同样两级确认: %d", got)
	}
	if err := bindAs(t, lb.ca, upn, third); err != nil {
		t.Fatalf("改密后新口令应能绑定: %v", err)
	}
	// 审计与日志里没有任何口令。
	all, _, _ := lb.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 1000})
	for _, r := range all {
		for _, p := range []string{first, second, third} {
			if strings.Contains(string(r.Detail), p) {
				t.Fatalf("审计里出现了口令 (%s)", r.Action)
			}
		}
	}
}

// newLabAsUser 以普通用户身份建一个指向同一靶场的服务（用于自行改密）。
func newLabAsUser(t *testing.T, admin *lab, upn, pw string) *lab {
	t.Helper()
	self := newLab(t, upn, pw, 10636, "")
	self.setDomainReadOnly(t, false)
	return self
}

// 评审阻塞项（#94）：带初始口令的 CreateUser 是一次 Add，两级确认都通过才发出；任一级取消目录里没有这个账号；
// 通过后 unicodePwd 与最终 UAC 同次写入，口令能直接绑定，UAC 正确（启用 512 / 禁用 514，无 PASSWD_NOTREQD）。
func TestLabCreateUserWithPasswordIsSingleAddAndCancelLeavesNothing(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	pw := "TouchAD-Lab-First1!"
	uacOf := func(dn string) uint32 {
		t.Helper()
		v, ok := lb.entryAttr(t, dn, "userAccountControl")
		if !ok || len(v) != 1 {
			t.Fatalf("读不到 userAccountControl: %v", v)
		}
		n, err := strconv.ParseUint(v[0], 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		return uint32(n)
	}
	mk := func(name, sam string, enabled, must bool) (WriteResult, error) {
		return lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: name, SAM: sam, UPN: sam + "@lab.touchad.test",
			Password: secret.FromString(pw), Enabled: enabled, MustChange: must})
	}
	suffix := time.Now().UnixNano() % 1e9

	// 任一级取消：账号不存在（零写入），错误码 confirm_declined。
	for _, declineAt := range []int{1, 2} {
		name := fmt.Sprintf("t94c%d_%d", declineAt, suffix)
		dn := "CN=" + name + "," + ou
		lb.conf.mu.Lock()
		n0 := len(lb.conf.reqs)
		lb.conf.mu.Unlock()
		if declineAt == 1 {
			lb.conf.set(false)
		} else {
			lb.conf.mu.Lock()
			lb.conf.during = func() {
				lb.conf.mu.Lock()
				lb.conf.during = func() { lb.conf.set(false) }
				lb.conf.mu.Unlock()
			}
			lb.conf.mu.Unlock()
		}
		_, err := mk(name, name, true, false)
		lb.conf.set(true)
		time.Sleep(access.DeclineCooldown + 500*time.Millisecond)
		if codeOf(err) != "access.confirm_declined" {
			t.Fatalf("第 %d 级取消应 confirm_declined: %v", declineAt, err)
		}
		if got := lb.conf.count() - n0; got != declineAt {
			t.Fatalf("第 %d 级取消：弹框数 %d", declineAt, got)
		}
		if _, exists := lb.entryAttr(t, dn, "cn"); exists {
			t.Fatalf("第 %d 级取消后目录里不应有账号 %s", declineAt, dn)
		}
	}

	// 通过：启用 → 512、能绑定；不启用 → 514；要求改密 + 启用 → 512 且 pwdLastSet=0；都不带 PASSWD_NOTREQD。
	for _, tc := range []struct {
		tag           string
		enabled, must bool
		wantUAC       uint32
	}{{"en", true, false, 512}, {"dis", false, false, 514}, {"must", true, true, 512}} {
		sam := fmt.Sprintf("t94%s%d", tc.tag, suffix)
		n0 := lb.conf.count()
		res, err := mk(sam, sam, tc.enabled, tc.must)
		if err != nil {
			t.Fatalf("%s: CreateUser: %v", tc.tag, err)
		}
		if got := lb.conf.count() - n0; got != 2 {
			t.Fatalf("%s: 应恰好两级确认: %d", tc.tag, got)
		}
		if got := uacOf(res.DN); got != tc.wantUAC {
			t.Fatalf("%s: UAC 期望 %d，实际 %d", tc.tag, tc.wantUAC, got)
		}
		if tc.must {
			if v, _ := lb.entryAttr(t, res.DN, "pwdLastSet"); len(v) != 1 || v[0] != "0" {
				t.Fatalf("%s: pwdLastSet 应为 0: %v", tc.tag, v)
			}
		}
		if tc.enabled && !tc.must {
			if err := bindAs(t, lb.ca, sam+"@lab.touchad.test", pw); err != nil {
				t.Fatalf("%s: 初始口令应能直接绑定: %v", tc.tag, err)
			}
		}
	}
}

// 明文 389 连接上：即使域放开了明文简单绑定，重置口令也必须被拒绝，口令不上线。
func TestLabResetPasswordRejectedOnPlaintext(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	sam := fmt.Sprintf("t18x%d", time.Now().UnixNano()%1e9)
	u, err := lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: sam, SAM: sam, Password: secret.FromString("TouchAD-Lab-First1!"), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// 同一靶场另建一个域：明文 LDAP（lenient 的 11389）+ 允许明文简单绑定。
	pl, err := lb.dom.Create(ctx, op, domain.Input{Name: "lab-plain", Servers: []domain.Server{{Host: "dc1.lab.touchad.test", Addr: "127.0.0.1"}}, Port: 11389,
		Transport: domain.TransportLDAP, AuthType: domain.AuthSimple, CredentialID: lb.admin, AllowPlaintextBind: true})
	if err != nil {
		t.Fatalf("建明文域: %v", err)
	}
	_, err = lb.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: pl.ID, DN: u.DN, Password: secret.FromString("TouchAD-Lab-Plain9!")})
	if err == nil {
		t.Fatal("明文连接上重置口令必须被拒绝")
	}
	t.Logf("明文连接重置口令被拒绝：%v", err)
	// 口令没变：原口令仍可绑定。
	if err := bindAs(t, lb.ca, sam+"@lab.touchad.test", "TouchAD-Lab-First1!"); err != nil {
		t.Fatalf("口令不应被改动: %v", err)
	}
}

// 评审阻塞项：无口令的新用户不能被「启用」成可空口令登录的账户；有口令时 PASSWD_NOTREQD 一并清除。
func TestLabEnableRequiresPassword(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	uacOf := func(dn string) uint32 {
		t.Helper()
		v, ok := lb.entryAttr(t, dn, "userAccountControl")
		if !ok || len(v) != 1 {
			t.Fatalf("读不到 userAccountControl: %v", v)
		}
		n, err := strconv.ParseUint(v[0], 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		return uint32(n)
	}
	sam := fmt.Sprintf("t18n%d", time.Now().UnixNano()%1e9)
	upn := sam + "@lab.touchad.test"

	// 不设口令新建：保持禁用，直接启用被拒绝，userAccountControl 不变。
	res, err := lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: "t18 nopw", SAM: sam, UPN: upn})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	before := uacOf(res.DN)
	if before&uacDisabled == 0 {
		t.Fatalf("无口令的新用户应为禁用: UAC=%d", before)
	}
	n := lb.conf.count()
	if _, err := lb.svc.SetEnabled(ctx, op, lb.domID, res.DN, true, Expect{}); codeOf(err) != CodePasswordRequired {
		t.Fatalf("无口令启用应 password_required: %v", err)
	}
	if got := uacOf(res.DN); got != before || lb.conf.count() != n {
		t.Fatalf("被拒绝的启用不得改 UAC、不得弹确认: %d→%d confirms %d→%d", before, got, n, lb.conf.count())
	}

	// 先重置口令（不要求改密）再启用：成功，且 PASSWD_NOTREQD 与 ACCOUNTDISABLE 都已清除；设置的口令能绑定。
	pw := "TouchAD-Lab-First1!"
	if _, err := lb.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: lb.domID, DN: res.DN, Password: secret.FromString(pw)}); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if _, err := lb.svc.SetEnabled(ctx, op, lb.domID, res.DN, true, Expect{}); err != nil {
		t.Fatalf("有口令后启用: %v", err)
	}
	if got := uacOf(res.DN); got&(uacDisabled|uacPasswdNotReq) != 0 {
		t.Fatalf("启用后应清除 ACCOUNTDISABLE 与 PASSWD_NOTREQD: UAC=%d", got)
	}
	if err := bindAs(t, lb.ca, upn, pw); err != nil {
		t.Fatalf("设置的口令应能绑定: %v", err)
	}

	// 新建时带口令但不启用：UAC 里不应留下 PASSWD_NOTREQD，仍是禁用。
	sam2 := sam + "b"
	res2, err := lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: "t18 pwdis", SAM: sam2, UPN: sam2 + "@lab.touchad.test", Password: secret.FromString(pw)})
	if err != nil {
		t.Fatalf("CreateUser(带口令、不启用): %v", err)
	}
	if got := uacOf(res2.DN); got&uacDisabled == 0 || got&uacPasswdNotReq != 0 {
		t.Fatalf("带口令不启用：应禁用且无 PASSWD_NOTREQD: UAC=%d", got)
	}
	// 新建时要求下次登录改密并启用（pwdLastSet=0）：UAC 同样被清理。
	sam3 := sam + "c"
	res3, err := lb.svc.CreateUser(ctx, op, CreateUserRequest{DomainID: lb.domID, ParentDN: ou, Name: "t18 must", SAM: sam3, UPN: sam3 + "@lab.touchad.test", Password: secret.FromString(pw), Enabled: true, MustChange: true})
	if err != nil {
		t.Fatalf("CreateUser(要求改密): %v", err)
	}
	if got := uacOf(res3.DN); got&(uacDisabled|uacPasswdNotReq) != 0 {
		t.Fatalf("要求改密并启用：UAC=%d", got)
	}
}

// 计算机账户：新建（禁用）→ 重置口令 → 启用；启用后 UAC 不带 ACCOUNTDISABLE 与 PASSWD_NOTREQD。
func TestLabEnableComputerAfterPassword(t *testing.T) {
	lb, ou := newWriteLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	comp, err := lb.svc.CreateComputer(ctx, op, CreateComputerRequest{DomainID: lb.domID, ParentDN: ou, Name: fmt.Sprintf("T18EN%d", time.Now().UnixNano()%1e6)})
	if err != nil {
		t.Fatalf("CreateComputer: %v", err)
	}
	if _, err := lb.svc.ResetPassword(ctx, op, PasswordRequest{DomainID: lb.domID, DN: comp.DN, Password: secret.FromString("TouchAD-Lab-Machine1!Machine1!")}); err != nil {
		t.Fatalf("ResetPassword(计算机): %v", err)
	}
	if _, err := lb.svc.SetEnabled(ctx, op, lb.domID, comp.DN, true, Expect{}); err != nil {
		t.Fatalf("启用计算机: %v", err)
	}
	v, _ := lb.entryAttr(t, comp.DN, "userAccountControl")
	n, _ := strconv.ParseUint(strings.Join(v, ""), 10, 32)
	if uint32(n)&(uacDisabled|uacPasswdNotReq) != 0 {
		t.Fatalf("启用后 UAC=%v 不应含 ACCOUNTDISABLE/PASSWD_NOTREQD", v)
	}
}
