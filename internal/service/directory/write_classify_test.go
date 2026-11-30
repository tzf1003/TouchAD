package directory

import (
	"context"
	"strings"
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
	if !classifyStructural(flag("134217728"), "rename").High { // 0x08000000 FLAG_DOMAIN_DISALLOW_RENAME
		t.Error("FLAG_DOMAIN_DISALLOW_RENAME 的对象改名应为高风险")
	}
	if classifyStructural(flag("134217728"), "move").High || classifyStructural(flag("134217728"), "delete").High {
		t.Error("只禁改名的对象，移动/删除不因此升级")
	}
	// 0x20000000 是 FLAG_CONFIG_ALLOW_MOVE（允许移动），不是禁止改名：不得据此升级。
	if classifyStructural(flag("536870912"), "rename").High {
		t.Error("FLAG_CONFIG_ALLOW_MOVE(0x20000000) 不应被当成禁止改名")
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

// 位常量必须与 MS-ADTS 一致（防止再次写错位）。
func TestSystemFlagConstantsMatchMSADTS(t *testing.T) {
	if sysFlagDisallowDelete != 0x80000000 || sysFlagDisallowRename != 0x08000000 || sysFlagDisallowMove != 0x04000000 {
		t.Fatalf("systemFlags 位常量与 MS-ADTS 不符: %#x %#x %#x", uint32(sysFlagDisallowDelete), uint32(sysFlagDisallowRename), uint32(sysFlagDisallowMove))
	}
	if uacDomainController != 0x2000|0x4000000 { // SERVER_TRUST_ACCOUNT | PARTIAL_SECRETS_ACCOUNT
		t.Fatal("域控 UAC 位不符")
	}
	want := map[uint32]string{0x20: "PASSWD_NOTREQD", 0x80: "ENCRYPTED_TEXT_PWD_ALLOWED", 0x10000: "DONT_EXPIRE_PASSWORD", 0x80000: "TRUSTED_FOR_DELEGATION",
		0x200000: "USE_DES_KEY_ONLY", 0x400000: "DONT_REQ_PREAUTH", 0x1000000: "TRUSTED_TO_AUTH_FOR_DELEGATION"}
	for _, d := range uacDanger {
		name, ok := want[d.mask]
		if !ok || !strings.HasPrefix(d.zh, name+"：") {
			t.Errorf("userAccountControl 位 %#x 与名称 %q 不符", d.mask, d.zh)
		}
		delete(want, d.mask)
	}
	if len(want) != 0 {
		t.Errorf("uacDanger 缺少: %v", want)
	}
}
