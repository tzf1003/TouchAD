package directory

import (
	"context"
	"testing"

	"github.com/tzf1003/touchad/internal/protocol/ldapx"
)

func TestClassifyHighRiskAttributes(t *testing.T) {
	existing := ldapx.Entry{DN: "CN=x,DC=lab,DC=test", Attributes: map[string][]string{"objectClass": {"top", "user"}}}
	for _, name := range []string{
		"gPCFileSysPath", "gpcfilesyspath", "GPCFILESYSPATH", "dNSHostName", "DnsHostName",
		"msDS-GroupMSAMembership", "groupType", "msDS-HostServiceAccount", "userParameters", "profilePath", "homeDirectory",
		"userPrincipalName", "USERPRINCIPALNAME",
	} {
		r := classifyChanges(existing, []ldapx.Change{{Op: ldapx.ModReplace, Attr: name, Vals: []string{"v"}}}, nil)
		if !r.High {
			t.Errorf("%s 修改已有对象应为高风险", name)
		}
	}
	// 数字 OID 与 ;options 写法不能绕过：校验层直接拒绝。
	for _, bad := range []string{"1.3.6.1.4.1.250.1.57", "userPrincipalName;binary", "gPCFileSysPath;lang-en"} {
		if validateName(bad) == nil {
			t.Errorf("%q 应被 validateName 拒绝", bad)
		}
	}
}

func TestUserPrincipalNameHighRiskOnlyWhenModifying(t *testing.T) {
	ch := []ldapx.Change{{Op: ldapx.ModAdd, Attr: "userPrincipalName", Vals: []string{"a@lab.test"}}}
	if classifyChanges(ldapx.Entry{}, ch, nil).High {
		t.Error("新建对象时设置 UPN 不应为高风险")
	}
	if !classifyChanges(ldapx.Entry{DN: "CN=a,DC=lab,DC=test"}, ch, nil).High {
		t.Error("修改已有对象的 UPN 应为高风险")
	}
}

func TestClassifyStructuralFlagsAndDomainController(t *testing.T) {
	dc := ldapx.Entry{DN: "CN=DC1,OU=Domain Controllers,DC=lab,DC=test", Attributes: map[string][]string{"objectClass": {"top", "computer"}, "userAccountControl": {"532480"}}}
	for _, op := range []string{"delete", "move", "rename"} {
		if !classifyStructural(dc, op).High {
			t.Errorf("域控计算机账户的 %s 应为高风险", op)
		}
	}
	plain := ldapx.Entry{DN: "CN=a,DC=lab,DC=test", Attributes: map[string][]string{"objectClass": {"top", "user"}, "userAccountControl": {"512"}}}
	if classifyStructural(plain, "move").High {
		t.Error("普通用户对象的移动不应为高风险")
	}
	flag := func(f string) ldapx.Entry {
		return ldapx.Entry{DN: "CN=s,DC=lab,DC=test", Attributes: map[string][]string{"objectClass": {"top", "user"}, "systemFlags": {f}}}
	}
	if !classifyStructural(flag("2147483648"), "delete").High { // 0x80000000
		t.Error("FLAG_DISALLOW_DELETE 的对象删除应为高风险")
	}
	if classifyStructural(flag("2147483648"), "move").High {
		t.Error("只禁删除的对象，移动不因此升级")
	}
	if !classifyStructural(flag("67108864"), "move").High { // 0x4000000
		t.Error("FLAG_DISALLOW_MOVE 的对象移动应为高风险")
	}
	if !classifyStructural(flag("536870912"), "rename").High { // 0x20000000
		t.Error("FLAG_DISALLOW_RENAME 的对象改名应为高风险")
	}
}

func TestPrivilegedRIDsIncludeCertPublishers(t *testing.T) {
	if !privilegedRIDs[517] {
		t.Error("Cert Publishers(517) 应列为特权组")
	}
}

// 修改命名上下文根对象本身（口令/锁定策略、MachineAccountQuota）按高风险处理。
func TestModifyNamingContextRootIsHighRisk(t *testing.T) {
	e := setup(t, 0)
	e.conn.mu.Lock()
	e.conn.byDN = map[string]ldapx.Entry{baseDN: {DN: baseDN, Attributes: map[string][]string{
		"objectClass": {"top", "domain", "domainDNS"}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"5"},
	}}}
	e.conn.mu.Unlock()
	e.writable(t)
	e.conf.answer = true
	res, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: baseDN,
		Changes: []AttrChange{{Op: OpReplace, Attr: "ms-DS-MachineAccountQuota", Values: []string{"0"}}}})
	if err != nil || res.Risk != "high" || e.conf.n != 1 {
		t.Fatalf("根对象的修改应为高风险并经确认: res=%+v err=%v confirms=%d", res, err, e.conf.n)
	}
}
