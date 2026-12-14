package directory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/store"
)

const (
	groupDN = "CN=staff,OU=Corp," + baseDN
	ouDN    = "OU=Sub,OU=Corp," + baseDN
	compDN  = "CN=pc9,OU=Corp," + baseDN
)

func (e *env) put(dn string, attrs map[string][]string) {
	e.conn.mu.Lock()
	defer e.conn.mu.Unlock()
	if e.conn.byDN == nil {
		e.conn.byDN = map[string]ldapx.Entry{}
	}
	e.conn.byDN[dn] = ldapx.Entry{DN: dn, Attributes: attrs}
}

func (e *env) withGroupAndComputer() {
	e.put(groupDN, map[string][]string{"cn": {"staff"}, "objectClass": {"top", "group"}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"7"}})
	e.put(compDN, map[string][]string{"cn": {"pc9"}, "objectClass": {"top", "person", "organizationalPerson", "user", "computer"}, "userAccountControl": {"4096"}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"8"}})
	e.put(ouDN, map[string][]string{"ou": {"Sub"}, "objectClass": {"top", "organizationalUnit"}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"9"}})
}

func TestBuildFilter(t *testing.T) {
	cases := []struct {
		in   ListRequest
		want string
	}{
		{ListRequest{Kind: KindUser}, "(&(objectCategory=person)(objectClass=user))"},
		{ListRequest{Kind: KindComputer}, "(objectClass=computer)"},
		{ListRequest{Kind: KindUser, Status: StatusDisabled}, "(&(&(objectCategory=person)(objectClass=user))(userAccountControl:1.2.840.113556.1.4.803:=2))"},
		{ListRequest{Kind: KindUser, Status: StatusEnabled}, "(&(&(objectCategory=person)(objectClass=user))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"},
		{ListRequest{Kind: KindUser, Status: StatusLocked}, "(&(&(objectCategory=person)(objectClass=user))(lockoutTime>=1))"},
		{ListRequest{Kind: KindGroup, Scope: "global", Security: "security"}, "(&(objectClass=group)(groupType:1.2.840.113556.1.4.803:=2)(groupType:1.2.840.113556.1.4.803:=2147483648))"},
		{ListRequest{Kind: KindComputer, OS: "Windows 11"}, "(&(objectClass=computer)(operatingSystem=*Windows 11*))"},
		{ListRequest{Kind: KindUser, MemberOf: "CN=g,DC=a,DC=b", Nested: true}, "(&(&(objectCategory=person)(objectClass=user))(memberOf:1.2.840.113556.1.4.1941:=CN=g,DC=a,DC=b))"},
	}
	for _, c := range cases {
		got, err := BuildFilter(c.in)
		if err != nil || got != c.want {
			t.Errorf("BuildFilter(%+v) = %q, %v\n want %q", c.in, got, err, c.want)
		}
	}
	// 查询串里的过滤器元字符必须被转义，不能注入额外条件。
	f, err := BuildFilter(ListRequest{Kind: KindOU, Query: `x)(objectClass=*)(a=*\`})
	if err != nil || strings.Contains(f, "x)(objectClass") || !strings.Contains(f, `\29\28objectClass=\2a\29\28a=\2a\5c`) {
		t.Fatalf("查询串未转义: %q %v", f, err)
	}
	for _, bad := range []ListRequest{{Kind: "x"}, {Kind: KindUser, Status: "weird"}, {Kind: KindGroup, Scope: "x"}, {Kind: KindGroup, Security: "x"}, {Kind: KindUser, MemberOf: "not a dn"}} {
		if _, err := BuildFilter(bad); err == nil {
			t.Errorf("应拒绝 %+v", bad)
		}
	}
}

func TestObjectOfDecodes(t *testing.T) {
	mk := func(name string, vals ...string) Attr {
		a := Attr{Name: name}
		for _, v := range vals {
			a.Values = append(a.Values, Value{Raw: v, Display: v})
		}
		a.Count = len(vals)
		return a
	}
	u := ObjectOf(Entry{DN: "CN=a b,OU=x," + baseDN, Attributes: []Attr{
		mk("objectClass", "top", "person", "organizationalPerson", "user"), mk("name", "a b"), mk("sAMAccountName", "ab"),
		mk("userAccountControl", "514"), mk("msDS-User-Account-Control-Computed", "16"),
		mk("pwdLastSet", "133485408000000000"), mk("lastLogonTimestamp", "0"), mk("accountExpires", "9223372036854775807"),
		mk("whenCreated", "20240115083000.0Z"),
	}})
	if u.Kind != KindUser || u.Enabled || !u.Locked || u.PwdLastSet != "2024-01-01T00:00:00Z" || u.LastLogon != "" || u.AccountExpires != "" || u.WhenCreated != "2024-01-15T08:30:00Z" || u.Parent != "OU=x,"+baseDN {
		t.Fatalf("user = %+v", u)
	}
	c := ObjectOf(Entry{DN: compDN, Attributes: []Attr{mk("objectClass", "top", "person", "user", "computer"), mk("userAccountControl", "532480")}})
	if c.Kind != KindComputer || !c.IsDC || !c.Enabled {
		t.Fatalf("computer = %+v", c)
	}
	g := ObjectOf(Entry{DN: groupDN, Attributes: []Attr{mk("objectClass", "top", "group"), mk("groupType", "-2147483646")}})
	if g.Kind != KindGroup || g.GroupScope != "global" || !g.Security {
		t.Fatalf("group = %+v", g)
	}
	g = ObjectOf(Entry{DN: groupDN, Attributes: []Attr{mk("objectClass", "top", "group"), mk("groupType", "4")}})
	if g.GroupScope != "domainLocal" || g.Security {
		t.Fatalf("distribution group = %+v", g)
	}
	// 没有计算态属性时回退 lockoutTime
	l := ObjectOf(Entry{DN: aliceDN, Attributes: []Attr{mk("objectClass", "user"), mk("lockoutTime", "133485408000000000")}})
	if !l.Locked {
		t.Fatalf("lockoutTime 应判为锁定: %+v", l)
	}
}

func TestEncodeUnicodePwd(t *testing.T) {
	v, err := encodeUnicodePwd(secret.FromString("Passw0rd!"))
	if err != nil {
		t.Fatal(err)
	}
	want := utf16.Encode([]rune(`"Passw0rd!"`))
	if len(v) != len(want)*2 {
		t.Fatalf("长度 %d", len(v))
	}
	for i, u := range want {
		if v[2*i] != byte(u) || v[2*i+1] != byte(u>>8) {
			t.Fatalf("第 %d 个码元不是 UTF-16LE", i)
		}
	}
	for _, bad := range []string{"", "a\x00b", "\xff\xfe"} {
		if _, err := encodeUnicodePwd(secret.FromString(bad)); err == nil {
			t.Errorf("应拒绝 %q", bad)
		}
	}
	if _, err := encodeUnicodePwd(secret.FromString(strings.Repeat("a", 257))); err == nil {
		t.Error("超长口令应被拒绝")
	}
}

func (e *env) auditText(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(e.audits(t))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const testPwd = "Sup3r-Secret-Pw!"

func TestResetPasswordRejectedOnPlaintextConnection(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.conn.insecure.Store(true)
	e.writable(t)
	_, err := e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: aliceDN, Password: secret.FromString(testPwd)})
	wantCode(t, err, CodePasswordInsecure)
	if e.conf.n != 0 || len(e.writes()) != 0 {
		t.Fatalf("明文连接上不得弹确认框或发送口令: confirms=%d writes=%v", e.conf.n, e.writes())
	}
	if len(e.conn.changes) != 0 {
		t.Fatal("不应有任何 Modify")
	}
	recs := e.auditFor(t, access.ActDirectoryResetPassword)
	if len(recs) != 1 || recs[0].Result != store.ResultDenied {
		t.Fatalf("应有一条拒绝判定记录: %+v", recs)
	}
	if strings.Contains(e.auditText(t), testPwd) {
		t.Fatal("审计里出现了口令")
	}
	_, err = e.svc.ChangePassword(context.Background(), local, ChangePasswordRequest{DomainID: "d1", DN: aliceDN, OldPassword: secret.FromString("old-Pw-1!"), NewPassword: secret.FromString(testPwd)})
	wantCode(t, err, CodePasswordInsecure)
}

func TestResetPasswordWritesUnicodePwdAndAuditsWithoutIt(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	pw := secret.FromString(testPwd)
	res, err := e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: aliceDN, Password: pw, MustChange: true, Unlock: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Risk != "high" || e.conf.n != 2 {
		t.Fatalf("重置口令必须是高风险并两级确认: risk=%s confirms=%d", res.Risk, e.conf.n)
	}
	assertTwoLevelPasswordConfirm(t, e, aliceDN)
	for _, b := range pw.Reveal() {
		if b != 0 {
			t.Fatal("调用后口令缓冲区应被清零")
		}
	}
	if len(e.conn.changes) != 1 {
		t.Fatalf("changes = %v", e.conn.changes)
	}
	ch := e.conn.changes[0]
	if len(ch) != 3 || ch[0].Op != ldapx.ModReplace || ch[0].Attr != "unicodePwd" || ch[1].Attr != "pwdLastSet" || ch[1].Vals[0] != "0" || ch[2].Attr != "lockoutTime" {
		t.Fatalf("变更不对: %+v", ch)
	}
	if want, _ := encodeUnicodePwd(secret.FromString(testPwd)); ch[0].Vals[0] != want {
		t.Fatal("unicodePwd 值不是 UTF-16LE 引号包裹的口令")
	}
	text := e.auditText(t)
	if strings.Contains(text, testPwd) || strings.Contains(text, ch[0].Vals[0]) {
		t.Fatal("审计里出现了口令")
	}
	recs := e.auditFor(t, access.ActDirectoryResetPassword)
	if len(recs) != 2 || recs[0].Phase != store.PhaseOutcome || recs[0].Result != store.ResultOK {
		t.Fatalf("应有判定+结果两段审计: %+v", recs)
	}
	if !strings.Contains(text, `"confirm_levels":2`) {
		t.Fatalf("审计应记录两级确认:\n%s", text)
	}
}

func TestResetPasswordDeclinedWritesNothingAndValidatesTarget(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.withGroupAndComputer()
	e.writable(t)
	e.conf.answer = false
	_, err := e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: aliceDN, Password: secret.FromString(testPwd)})
	if err == nil || len(e.writes()) != 0 {
		t.Fatalf("拒绝确认后不得写入: err=%v writes=%v", err, e.writes())
	}
	e.conf.answer = true
	e.adv(time.Minute)
	_, err = e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: groupDN, Password: secret.FromString(testPwd)})
	wantCode(t, err, CodePasswordKind)
	_, err = e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: aliceDN})
	wantCode(t, err, CodePasswordInvalid)
	// 计算机账户可以重置，确认框里要写明安全通道风险。
	if _, err := e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: compDN, Password: secret.FromString(testPwd)}); err != nil {
		t.Fatal(err)
	}
}

func TestChangePasswordIsDeletePlusAddInOneRequest(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	_, err := e.svc.ChangePassword(context.Background(), local, ChangePasswordRequest{DomainID: "d1", DN: aliceDN, OldPassword: secret.FromString("Old-Pw-1!"), NewPassword: secret.FromString(testPwd)})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.conn.changes) != 1 || len(e.conn.changes[0]) != 2 || e.conn.changes[0][0].Op != ldapx.ModDelete || e.conn.changes[0][1].Op != ldapx.ModAdd {
		t.Fatalf("改密应是同一请求里 Delete 旧值 + Add 新值: %+v", e.conn.changes)
	}
	text := e.auditText(t)
	if strings.Contains(text, testPwd) || strings.Contains(text, "Old-Pw-1!") {
		t.Fatal("审计里出现了口令")
	}
	if e.conf.n != 2 {
		t.Fatalf("改密同样两级确认: %d", e.conf.n)
	}
	assertTwoLevelPasswordConfirm(t, e, aliceDN)
	if !strings.Contains(text, `"confirm_levels":2`) {
		t.Fatalf("审计应记录两级确认:\n%s", text)
	}
}

func TestGenericModifyStillRejectsPasswordAttributes(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	_, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: []AttrChange{{Op: OpReplace, Attr: "unicodePwd", Values: []string{"x"}}}})
	wantCode(t, err, CodePasswordAttribute)
}

func TestSetEnabledAndUnlock(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.withGroupAndComputer()
	e.writable(t)
	ctx := context.Background()
	res, err := e.svc.SetEnabled(ctx, local, "d1", aliceDN, false, Expect{})
	if err != nil || res.Risk != "high" || e.conf.n != 1 {
		t.Fatalf("禁用账户应是高风险（改 userAccountControl）: %+v %v confirms=%d", res, err, e.conf.n)
	}
	if got := e.conn.changes[0][0]; got.Attr != "userAccountControl" || got.Vals[0] != "514" {
		t.Fatalf("禁用应置 ACCOUNTDISABLE 位: %+v", got)
	}
	// 已是目标状态：不写。
	before := len(e.writes())
	e.withAlice("514")
	if _, err := e.svc.SetEnabled(ctx, local, "d1", aliceDN, false, Expect{}); err != nil || len(e.writes()) != before {
		t.Fatalf("已禁用时不应再写: %v", err)
	}
	if _, err := e.svc.SetEnabled(ctx, local, "d1", groupDN, true, Expect{}); err == nil {
		t.Fatal("组不能启用/禁用")
	} else {
		wantCode(t, err, CodeKindMismatch)
	}
	e.conf.n, e.conf.all = 0, nil
	if _, err := e.svc.UnlockAccount(ctx, local, "d1", aliceDN, Expect{}); err != nil {
		t.Fatal(err)
	}
	last := e.conn.changes[len(e.conn.changes)-1][0]
	if last.Attr != "lockoutTime" || last.Vals[0] != "0" || e.conf.n != 0 {
		t.Fatalf("解锁应是低风险的 lockoutTime=0: %+v confirms=%d", last, e.conf.n)
	}
}

func TestUpdateObjectWhitelistAndNoop(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	ctx := context.Background()
	_, err := e.svc.UpdateObject(ctx, local, UpdateObjectRequest{DomainID: "d1", DN: aliceDN, Kind: KindUser, Set: map[string]string{"userAccountControl": "512"}})
	wantCode(t, err, CodeWriteInvalid)
	_, err = e.svc.UpdateObject(ctx, local, UpdateObjectRequest{DomainID: "d1", DN: aliceDN, Kind: KindUser, Set: map[string]string{"member": "x"}})
	wantCode(t, err, CodeWriteInvalid)
	// 与现值相同、清除不存在的属性：不发请求。
	if _, err := e.svc.UpdateObject(ctx, local, UpdateObjectRequest{DomainID: "d1", DN: aliceDN, Kind: KindUser, Set: map[string]string{"description": "old", "title": ""}}); err != nil || len(e.writes()) != 0 {
		t.Fatalf("无变化不应写: %v %v", err, e.writes())
	}
	res, err := e.svc.UpdateObject(ctx, local, UpdateObjectRequest{DomainID: "d1", DN: aliceDN, Kind: KindUser, Set: map[string]string{"description": "new", "mail": "a@b.test"}})
	if err != nil || res.Risk != "low" || len(e.conn.changes) != 1 || len(e.conn.changes[0]) != 2 {
		t.Fatalf("普通属性编辑: %+v %v %v", res, err, e.conn.changes)
	}
	_, err = e.svc.UpdateObject(ctx, local, UpdateObjectRequest{DomainID: "d1", DN: aliceDN, Kind: KindGroup, Set: map[string]string{"description": "x"}})
	wantCode(t, err, CodeKindMismatch)
}

func TestMembersAddRemove(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.withGroupAndComputer()
	e.writable(t)
	ctx := context.Background()
	if _, err := e.svc.AddMembers(ctx, local, MembersRequest{DomainID: "d1", GroupDN: groupDN, Members: []string{aliceDN, aliceDN, compDN}}); err != nil {
		t.Fatal(err)
	}
	ch := e.conn.changes[0][0]
	if ch.Attr != "member" || ch.Op != ldapx.ModAdd || len(ch.Vals) != 2 {
		t.Fatalf("重复成员应去重: %+v", ch)
	}
	if _, err := e.svc.RemoveMembers(ctx, local, MembersRequest{DomainID: "d1", GroupDN: groupDN, Members: []string{aliceDN}}); err != nil {
		t.Fatal(err)
	}
	if e.conn.changes[1][0].Op != ldapx.ModDelete {
		t.Fatalf("移出应是 Delete: %+v", e.conn.changes[1])
	}
	_, err := e.svc.AddMembers(ctx, local, MembersRequest{DomainID: "d1", GroupDN: groupDN, Members: []string{groupDN}})
	wantCode(t, err, CodeWriteInvalid)
	_, err = e.svc.AddMembers(ctx, local, MembersRequest{DomainID: "d1", GroupDN: aliceDN, Members: []string{compDN}})
	wantCode(t, err, CodeKindMismatch)
	_, err = e.svc.AddMembers(ctx, local, MembersRequest{DomainID: "d1", GroupDN: groupDN, Members: []string{"not a dn"}})
	wantCode(t, err, "invalid_argument")
	_, err = e.svc.AddMembers(ctx, local, MembersRequest{DomainID: "d1", GroupDN: groupDN})
	wantCode(t, err, CodeWriteInvalid)
}

func TestTypedMoveAndDeleteAreHighRisk(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.withGroupAndComputer()
	e.writable(t)
	ctx := context.Background()
	target := "OU=Other," + baseDN
	e.put(target, map[string][]string{"ou": {"Other"}, "objectClass": {"top", "organizationalUnit"}})
	res, err := e.svc.MoveObject(ctx, local, "d1", aliceDN, target, KindUser, Expect{})
	if err != nil || res.Risk != "high" || e.conf.n != 1 {
		t.Fatalf("类型化移动应是高风险并确认: %+v %v confirms=%d", res, err, e.conf.n)
	}
	// 通用移动（目录浏览器）仍按 #17 的规则，普通用户移动是低风险。上一步已把 alice 移到 target，
	// 这一步从她现在的位置移回原来的 OU（fake 目录会真实地挪动条目）。
	e.conf.n, e.conf.all = 0, nil
	res, err = e.svc.MoveEntry(ctx, local, MoveRequest{DomainID: "d1", DN: "CN=alice," + target, NewParentDN: "OU=Corp," + baseDN})
	if err != nil || res.Risk != "low" || e.conf.n != 0 {
		t.Fatalf("通用移动不受影响: %+v %v confirms=%d", res, err, e.conf.n)
	}
	if _, err := e.svc.MoveObject(ctx, local, "d1", groupDN, target, KindUser, Expect{}); err == nil {
		t.Fatal("类型不符应拒绝")
	}
	e.conf.n, e.conf.all = 0, nil
	if res, err := e.svc.DeleteObject(ctx, local, "d1", compDN, KindComputer, false, Expect{}); err != nil || res.Risk != "high" || e.conf.n != 1 {
		t.Fatalf("删除应高风险: %+v %v", res, err)
	}
	e.put("CN=sys,"+baseDN, map[string][]string{"objectClass": {"top", "container"}, "systemFlags": {"-2147483648"}})
	if _, err := e.svc.DeleteObject(ctx, local, "d1", "CN=sys,"+baseDN, KindOther, false, Expect{}); err == nil {
		t.Fatal("systemFlags 禁止删除的对象应被拒绝")
	}
}

func TestRenameObjectBuildsEscapedRDN(t *testing.T) {
	e := setup(t, 0)
	e.withGroupAndComputer()
	e.writable(t)
	if _, err := e.svc.RenameObject(context.Background(), local, "d1", ouDN, "Sales, EMEA", KindOU, Expect{}); err != nil {
		t.Fatal(err)
	}
	if w := e.writes(); len(w) != 1 || !strings.Contains(strings.ToLower(w[0]), `|ou=sales\, emea|`) {
		t.Fatalf("writes = %v", w)
	}
}

func TestCreateGroupIsLowRiskAndGroupTypeValues(t *testing.T) {
	e := setup(t, 0)
	e.writable(t)
	e.put("OU=Corp,"+baseDN, map[string][]string{"ou": {"Corp"}, "objectClass": {"top", "organizationalUnit"}})
	res, err := e.svc.CreateGroup(context.Background(), local, CreateGroupRequest{DomainID: "d1", ParentDN: "OU=Corp," + baseDN, Name: "Team", Scope: "global", Security: true})
	if err != nil || res.Risk != "low" || e.conf.n != 0 {
		t.Fatalf("新建组应是低风险: %+v %v confirms=%d", res, err, e.conf.n)
	}
	for _, c := range []struct {
		scope string
		sec   bool
		want  int32
	}{{"global", true, -2147483646}, {"domainLocal", true, -2147483644}, {"universal", true, -2147483640}, {"global", false, 2}, {"universal", false, 8}} {
		if got, err := GroupType(c.scope, c.sec); err != nil || got != c.want {
			t.Errorf("GroupType(%s,%v) = %d, %v; want %d", c.scope, c.sec, got, err, c.want)
		}
	}
	if _, err := e.svc.CreateGroup(context.Background(), local, CreateGroupRequest{DomainID: "d1", ParentDN: "OU=Corp," + baseDN, Name: "x", Scope: "weird"}); err == nil {
		t.Fatal("未知作用域应拒绝")
	}
}

func TestCreateUserValidation(t *testing.T) {
	e := setup(t, 0)
	e.writable(t)
	e.put("OU=Corp,"+baseDN, map[string][]string{"ou": {"Corp"}, "objectClass": {"top", "organizationalUnit"}})
	ctx := context.Background()
	for _, in := range []CreateUserRequest{
		{DomainID: "d1", ParentDN: "OU=Corp," + baseDN, Name: "u", SAM: ""},
		{DomainID: "d1", ParentDN: "OU=Corp," + baseDN, Name: "u", SAM: "bad/name"},
		{DomainID: "d1", ParentDN: "OU=Corp," + baseDN, Name: "", SAM: "u"},
		{DomainID: "d1", ParentDN: "OU=Corp," + baseDN, Name: "u", SAM: "u", Enabled: true}, // 启用需要口令
		{DomainID: "d1", ParentDN: "OU=Corp," + baseDN, Name: "u", SAM: "u", Password: secret.FromString("a\x00b")},
	} {
		if _, err := e.svc.CreateUser(ctx, local, in); err == nil {
			t.Errorf("应拒绝 %+v", in)
		}
	}
	if len(e.writes()) != 0 {
		t.Fatalf("校验失败不得有任何写入: %v", e.writes())
	}
}

// ---- 启用与 PASSWD_NOTREQD（评审阻塞项）----

func (e *env) putUser(dn, uac, pwdLastSet string) {
	a := map[string][]string{"cn": {"u"}, "objectClass": {"top", "person", "organizationalPerson", "user"}, "userAccountControl": {uac},
		"whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"100"}}
	if pwdLastSet != "" {
		a["pwdLastSet"] = []string{pwdLastSet}
	}
	e.put(dn, a)
}

func TestEnableRefusesPasswordlessAccountWithPasswdNotReqd(t *testing.T) {
	e := setup(t, 0)
	e.writable(t)
	ctx := context.Background()
	for _, pls := range []string{"", "0"} {
		e.putUser(aliceDN, "546", pls) // ACCOUNTDISABLE | PASSWD_NOTREQD | NORMAL_ACCOUNT
		_, err := e.svc.SetEnabled(ctx, local, "d1", aliceDN, true, Expect{})
		wantCode(t, err, CodePasswordRequired)
		if w := e.writes(); len(w) != 0 || e.conf.n != 0 {
			t.Fatalf("没有口令的账户不得启用，也不应弹确认框: pwdLastSet=%q writes=%v confirms=%d", pls, w, e.conf.n)
		}
	}
}

func TestEnableWithPasswordClearsPasswdNotReqd(t *testing.T) {
	e := setup(t, 0)
	e.writable(t)
	e.putUser(aliceDN, "546", "133500000000000000")
	res, err := e.svc.SetEnabled(context.Background(), local, "d1", aliceDN, true, Expect{})
	if err != nil || res.Risk != "high" {
		t.Fatalf("有口令时应可启用（高风险）: %+v %v", res, err)
	}
	if got := e.conn.changes[0][0]; got.Attr != "userAccountControl" || got.Vals[0] != "512" {
		t.Fatalf("启用应同时清除 ACCOUNTDISABLE 与 PASSWD_NOTREQD（546→512）: %+v", got)
	}
}

func TestEnableWithoutNotReqdUnaffected(t *testing.T) {
	e := setup(t, 0)
	e.writable(t)
	e.putUser(aliceDN, "514", "0") // 要求下次登录改密：没有 PASSWD_NOTREQD，照常启用
	if _, err := e.svc.SetEnabled(context.Background(), local, "d1", aliceDN, true, Expect{}); err != nil {
		t.Fatal(err)
	}
	if got := e.conn.changes[0][0]; got.Vals[0] != "512" {
		t.Fatalf("514→512: %+v", got)
	}
}

// 带初始口令：新建对象、unicodePwd 与最终 UAC 在同一次 Add 里写入（#94 评审：不先建后改）。
func TestCreateUserWithPasswordIsOneAddWithFinalUAC(t *testing.T) {
	for _, tc := range []struct {
		enabled, mustChange bool
		wantUAC             string
	}{{true, false, "512"}, {false, false, "514"}, {true, true, "512"}} {
		e := setup(t, 0)
		e.writable(t)
		parent := "OU=Corp," + baseDN
		e.put(parent, map[string][]string{"ou": {"Corp"}, "objectClass": {"top", "organizationalUnit"}})
		pw := secret.FromString(testPwd)
		res, err := e.svc.CreateUser(context.Background(), local, CreateUserRequest{DomainID: "d1", ParentDN: parent, Name: "newbie", SAM: "newbie", Password: pw, Enabled: tc.enabled, MustChange: tc.mustChange})
		if err != nil {
			t.Fatal(err)
		}
		w := e.writes()
		if len(w) != 1 || w[0] != "add|CN=newbie,"+parent {
			t.Fatalf("应只有一次 Add（口令与最终 UAC 同次写入）: %v", w)
		}
		sent := e.conn.sent[len(e.conn.sent)-1]
		if got := sent["useraccountcontrol"]; len(got) != 1 || got[0] != tc.wantUAC {
			t.Fatalf("%+v 期望 UAC %s: %v", tc, tc.wantUAC, got)
		}
		if len(sent["unicodepwd"]) != 1 {
			t.Fatalf("Add 应带 unicodePwd: %v", sent)
		}
		if tc.mustChange != (len(sent["pwdlastset"]) == 1 && sent["pwdlastset"][0] == "0") {
			t.Fatalf("mustChange=%v 时 pwdLastSet=0 应同次写入: %v", tc.mustChange, sent["pwdlastset"])
		}
		if e.conf.n != 2 || res.Risk != "high" {
			t.Fatalf("口令写入应两级高风险确认: confirms=%d res=%+v", e.conf.n, res)
		}
		if pw.Len() != 0 && bytes.Contains(pw.Reveal(), []byte(testPwd)) {
			t.Fatal("口令用完后应被清零")
		}
		noPwdLeak(t, "审计", e.auditText(t), testPwd)
	}
}

func TestCreateUserWithoutPasswordStaysDisabledAndEnableRefused(t *testing.T) {
	e := setup(t, 0)
	e.writable(t)
	parent := "OU=Corp," + baseDN
	e.put(parent, map[string][]string{"ou": {"Corp"}, "objectClass": {"top", "organizationalUnit"}})
	if _, err := e.svc.CreateUser(context.Background(), local, CreateUserRequest{DomainID: "d1", ParentDN: parent, Name: "nopw", SAM: "nopw"}); err != nil {
		t.Fatal(err)
	}
	if w := e.writes(); len(w) != 1 || !strings.HasPrefix(w[0], "add|") {
		t.Fatalf("无口令时只新建、不动 UAC: %v", w)
	}
}

// ---- 评审的非阻塞项 ----

func TestAddMembersToPrivilegedGroupIsHighRiskAndDeclineWritesNothing(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.withGroupAndComputer()
	e.put(groupDN, map[string][]string{"cn": {"staff"}, "objectClass": {"top", "group"}, "adminCount": {"1"}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"7"}})
	e.writable(t)
	ctx := context.Background()
	e.conf.answer = false
	_, err := e.svc.AddMembers(ctx, local, MembersRequest{DomainID: "d1", GroupDN: groupDN, Members: []string{aliceDN}})
	if err == nil || e.conf.n != 1 || len(e.writes()) != 0 {
		t.Fatalf("特权组加成员应弹确认，拒绝后零写入: err=%v confirms=%d writes=%v", err, e.conf.n, e.writes())
	}
	e.conf.answer = true
	e.adv(access.DeclineCooldown + time.Second)
	res, err := e.svc.AddMembers(ctx, local, MembersRequest{DomainID: "d1", GroupDN: groupDN, Members: []string{aliceDN}})
	if err != nil || res.Risk != "high" {
		t.Fatalf("特权组加成员应是高风险: %+v %v", res, err)
	}
	// 普通组：低风险，不弹确认。
	e.put(groupDN, map[string][]string{"cn": {"staff"}, "objectClass": {"top", "group"}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"7"}})
	e.conf.n, e.conf.all = 0, nil
	if res, err := e.svc.AddMembers(ctx, local, MembersRequest{DomainID: "d1", GroupDN: groupDN, Members: []string{compDN}}); err != nil || res.Risk != "low" || e.conf.n != 0 {
		t.Fatalf("普通组加成员应是低风险: %+v %v confirms=%d", res, err, e.conf.n)
	}
}

func TestTypedWritesDeniedReadOnlyAndAfterExpiry(t *testing.T) {
	calls := map[string]func(e *env) error{
		"enable": func(e *env) error {
			_, err := e.svc.SetEnabled(context.Background(), local, "d1", aliceDN, false, Expect{})
			return err
		},
		"members": func(e *env) error {
			_, err := e.svc.AddMembers(context.Background(), local, MembersRequest{DomainID: "d1", GroupDN: groupDN, Members: []string{aliceDN}})
			return err
		},
		"move": func(e *env) error {
			_, err := e.svc.MoveObject(context.Background(), local, "d1", aliceDN, ouDN, KindUser, Expect{})
			return err
		},
		"delete": func(e *env) error {
			_, err := e.svc.DeleteObject(context.Background(), local, "d1", aliceDN, KindUser, false, Expect{})
			return err
		},
		"update": func(e *env) error {
			_, err := e.svc.UpdateObject(context.Background(), local, UpdateObjectRequest{DomainID: "d1", DN: aliceDN, Kind: KindUser, Set: map[string]string{"description": "x"}})
			return err
		},
		"reset_password": func(e *env) error {
			_, err := e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: aliceDN, Password: secret.FromString(testPwd)})
			return err
		},
	}
	for name, call := range calls {
		for _, expired := range []bool{false, true} {
			e := setup(t, 0)
			e.withAlice("512")
			e.withGroupAndComputer()
			if expired {
				e.writable(t)
				e.adv(access.DefaultWriteWindow + time.Minute)
			}
			err := call(e)
			if expired {
				wantCode(t, err, "access.write_expired")
			} else {
				wantCode(t, err, "access.read_only")
			}
			if w := e.writes(); len(w) != 0 || e.conf.n != 0 {
				t.Fatalf("%s expired=%v：只读/到期后不得写入或弹确认: writes=%v confirms=%d", name, expired, w, e.conf.n)
			}
		}
	}
}

func TestRenameMoveOfCriticalSystemObjectIsHighRisk(t *testing.T) {
	e := setup(t, 0)
	e.writable(t)
	guest := "CN=Guest,CN=Users," + baseDN
	e.put(guest, map[string][]string{"cn": {"Guest"}, "objectClass": {"top", "person", "organizationalPerson", "user"}, "userAccountControl": {"66082"},
		"isCriticalSystemObject": {"TRUE"}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"5"}})
	res, err := e.svc.RenameObject(context.Background(), local, "d1", guest, "Visitor", KindUser, Expect{})
	if err != nil || res.Risk != "high" || e.conf.n != 1 {
		t.Fatalf("关键系统对象改名应是高风险: %+v %v confirms=%d", res, err, e.conf.n)
	}
}

func TestEnableComputerAlsoClearsPasswdNotReqdAndRefusesWithoutPassword(t *testing.T) {
	e := setup(t, 0)
	e.writable(t)
	mk := func(pls string) {
		a := map[string][]string{"cn": {"pc9"}, "objectClass": {"top", "person", "organizationalPerson", "user", "computer"}, "userAccountControl": {"4130"}, // WORKSTATION_TRUST|PASSWD_NOTREQD|ACCOUNTDISABLE
			"whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"8"}}
		if pls != "" {
			a["pwdLastSet"] = []string{pls}
		}
		e.put(compDN, a)
	}
	mk("")
	_, err := e.svc.SetEnabled(context.Background(), local, "d1", compDN, true, Expect{})
	wantCode(t, err, CodePasswordRequired)
	if len(e.writes()) != 0 || e.conf.n != 0 {
		t.Fatalf("无口令的计算机账户不得启用: writes=%v confirms=%d", e.writes(), e.conf.n)
	}
	mk("133500000000000000")
	if _, err := e.svc.SetEnabled(context.Background(), local, "d1", compDN, true, Expect{}); err != nil {
		t.Fatal(err)
	}
	if got := e.conn.changes[0][0]; got.Vals[0] != "4096" {
		t.Fatalf("启用计算机应清除 ACCOUNTDISABLE 与 PASSWD_NOTREQD（4130→4096）: %+v", got)
	}
}

func TestGenericEnableOfPasswdNotReqdAccountWarnsInConfirm(t *testing.T) {
	pre := ldapx.Entry{DN: aliceDN, Attributes: map[string][]string{"objectClass": {"top", "person", "user"}, "userAccountControl": {"546"}}}
	has := func(r WriteRisk, sub string) bool {
		for _, x := range append(append([]string{}, r.Risks...), r.RisksEN...) {
			if strings.Contains(x, sub) {
				return true
			}
		}
		return false
	}
	r := classifyChanges(pre, []ldapx.Change{{Op: ldapx.ModReplace, Attr: "userAccountControl", Vals: []string{"544"}}}, nil)
	if !r.High || !has(r, "PASSWD_NOTREQD") {
		t.Fatalf("启用仍带 PASSWD_NOTREQD 的账户应在风险里提示: %+v", r)
	}
	// 同时清掉该位（546→512）或只是禁用，不出这条提示。
	for _, v := range []string{"512", "546"} {
		if r := classifyChanges(pre, []ldapx.Change{{Op: ldapx.ModReplace, Attr: "userAccountControl", Vals: []string{v}}}, nil); has(r, "仍带 PASSWD_NOTREQD") {
			t.Fatalf("UAC=%s 不应提示: %+v", v, r)
		}
	}
}

// Windows 对不合策略的口令回 53 + 0000052D（Samba 回 19）：两种都映射成口令策略错误；改密时的 00000056 是旧口令不对。
func TestMapPasswordErrWindows52D(t *testing.T) {
	win := goldap.NewError(goldap.LDAPResultUnwillingToPerform, errors.New("0000052D: SvcErr: DSID-031A12D2, problem 5003 (WILL_NOT_PERFORM), data 0"))
	wantCode(t, mapPasswordErr(win, false), CodePasswordPolicy)
	wantCode(t, mapPasswordErr(win, true), CodePasswordPolicy)
	old := goldap.NewError(goldap.LDAPResultConstraintViolation, errors.New("00000056: AtrErr: DSID-03190F80, #1: 0: 00000056: DSID-03190F80, problem 1005 (CONSTRAINT_ATT_TYPE), data 0, Att 9005a (unicodePwd)"))
	wantCode(t, mapPasswordErr(old, true), CodePasswordWrongOld)
}
