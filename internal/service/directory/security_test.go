package directory

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/protocol/secdesc"
	"github.com/tzf1003/touchad/internal/service/domain"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const (
	secBase   = "DC=lab,DC=test"
	secConfig = "CN=Configuration,DC=lab,DC=test"
	secDomSID = "S-1-5-21-1-2-3"
	aliceSID  = secDomSID + "-1105"
	ghostSID  = secDomSID + "-9999"
)

// scriptedConn 只用于单测：由 handler 按请求返回条目，并记录每次请求。
type scriptedConn struct {
	mu      sync.Mutex
	handler func(r ldapx.SearchRequest) ([]ldapx.Entry, error)
	reqs    []ldapx.SearchRequest
}

func (c *scriptedConn) RootDSE(context.Context) (ldapx.RootDSE, error) {
	return ldapx.RootDSE{DefaultNamingContext: secBase, ConfigurationNamingContext: secConfig, SchemaNamingContext: "CN=Schema," + secConfig}, nil
}
func (c *scriptedConn) run(r ldapx.SearchRequest) ([]ldapx.Entry, error) {
	c.mu.Lock()
	c.reqs = append(c.reqs, r)
	c.mu.Unlock()
	return c.handler(r)
}
func (c *scriptedConn) Search(_ context.Context, r ldapx.SearchRequest) ([]ldapx.Entry, error) {
	return c.run(r)
}
func (c *scriptedConn) SearchPage(_ context.Context, r ldapx.PageRequest) (ldapx.PageResult, error) {
	if r.PageSize <= 0 {
		return ldapx.PageResult{Done: true}, nil
	}
	es, err := c.run(r.SearchRequest)
	return ldapx.PageResult{Entries: es, Done: true}, err
}
func (c *scriptedConn) Alive() bool  { return true }
func (c *scriptedConn) Secure() bool { return true }
func (c *scriptedConn) Close() error { return nil }

func (c *scriptedConn) count(pred func(ldapx.SearchRequest) bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, r := range c.reqs {
		if pred(r) {
			n++
		}
	}
	return n
}

type scriptedOpener struct{ conn *scriptedConn }

func (o *scriptedOpener) Open(context.Context, access.Actor, string) (domain.Opened, error) {
	r, _ := o.conn.RootDSE(context.Background())
	return domain.Opened{Conn: o.conn, Server: "dc1", Secure: true, Root: r}, nil
}
func (o *scriptedOpener) Fingerprint(context.Context, string) (string, error) { return "v1", nil }

type secEnv struct {
	svc  *Service
	conn *scriptedConn
	rec  *audit.Recorder
}

func newSecEnv(t *testing.T, h func(r ldapx.SearchRequest) ([]ldapx.Entry, error)) *secEnv {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	conn := &scriptedConn{handler: h}
	svc := New(g, &scriptedOpener{conn: conn}, time.Minute)
	t.Cleanup(svc.Close)
	return &secEnv{svc: svc, conn: conn, rec: rec}
}

func (e *secEnv) audits(t *testing.T) []store.AuditRecord {
	t.Helper()
	rs, _, err := e.rec.List(context.Background(), store.AuditFilter{}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// buildSD 手工拼一个自相对安全描述符：所有者 owner、主组 group，DACL 为给定 ACE（原始字节）。
func buildSD(t *testing.T, owner, group string, control uint16, aces ...[]byte) []byte {
	t.Helper()
	ob, err := secdesc.SIDBinary(owner)
	if err != nil {
		t.Fatal(err)
	}
	gb, err := secdesc.SIDBinary(group)
	if err != nil {
		t.Fatal(err)
	}
	acl := []byte{2, 0, 0, 0, byte(len(aces)), 0, 0, 0}
	for _, a := range aces {
		acl = append(acl, a...)
	}
	binary.LittleEndian.PutUint16(acl[2:], uint16(len(acl)))
	h := make([]byte, 20)
	h[0] = 1
	binary.LittleEndian.PutUint16(h[2:], control|secdesc.CtlSelfRelative|secdesc.CtlDACLPresent)
	binary.LittleEndian.PutUint32(h[4:], 20)
	binary.LittleEndian.PutUint32(h[8:], uint32(20+len(ob)))
	binary.LittleEndian.PutUint32(h[16:], uint32(20+len(ob)+len(gb)))
	return append(append(append(h, ob...), gb...), acl...)
}

func aceBytes(t *testing.T, typ, flags uint8, mask uint32, objGUID, sid string) []byte {
	t.Helper()
	sb, err := secdesc.SIDBinary(sid)
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 4)
	binary.LittleEndian.PutUint32(body, mask)
	if objGUID != "" {
		fl := make([]byte, 4)
		fl[0] = 1
		gb, err := secdesc.GUIDBinary(objGUID)
		if err != nil {
			t.Fatal(err)
		}
		body = append(append(append(body, fl...), gb...), sb...)
	} else {
		body = append(body, sb...)
	}
	h := []byte{typ, flags, 0, 0}
	binary.LittleEndian.PutUint16(h[2:], uint16(4+len(body)))
	return append(h, body...)
}

func domainSIDBytes(t *testing.T) string {
	b, err := secdesc.SIDBinary(secDomSID)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func aclHandler(t *testing.T, sd []byte, targetDN string) func(ldapx.SearchRequest) ([]ldapx.Entry, error) {
	aliceBin, _ := secdesc.SIDBinary(aliceSID)
	return func(r ldapx.SearchRequest) ([]ldapx.Entry, error) {
		switch {
		case r.BaseDN == targetDN && r.Scope == ldapx.ScopeBase:
			return []ldapx.Entry{{DN: targetDN, Attributes: map[string][]string{"nTSecurityDescriptor": {string(sd)}}}}, nil
		case r.BaseDN == secBase && r.Scope == ldapx.ScopeBase:
			return []ldapx.Entry{{DN: secBase, Attributes: map[string][]string{"objectSid": {domainSIDBytes(t)}}}}, nil
		case strings.Contains(r.Filter, "objectSid="):
			if strings.Contains(r.Filter, escBytes(aliceBin)) {
				return []ldapx.Entry{{DN: "CN=Alice,OU=Corp," + secBase, Attributes: map[string][]string{
					"objectSid": {string(aliceBin)}, "sAMAccountName": {"alice"}, "objectClass": {"top", "person", "user"}, "name": {"Alice"}}}}, nil
			}
			return nil, nil
		}
		return nil, nil
	}
}

const (
	unknownGUID  = "11111111-2222-3333-4444-555555555555"
	resetPwdGUID = "00299570-246d-11d0-a768-00aa006e0529" // User-Force-Change-Password
)

func TestACLResolvesNamesAndCaches(t *testing.T) {
	dn := "OU=Corp," + secBase
	sd := buildSD(t, secDomSID+"-512", "S-1-5-32-544", secdesc.CtlDACLAutoInh,
		aceBytes(t, secdesc.AceAccessAllowed, 0, 0x10000, "", aliceSID),
		aceBytes(t, secdesc.AceAccessAllowedObject, secdesc.FlagInherited|secdesc.FlagContainerInherit, 0x100, resetPwdGUID, "S-1-5-32-548"),
		aceBytes(t, secdesc.AceAccessDenied, 0, 0x20, "", ghostSID),
	)
	e := newSecEnv(t, aclHandler(t, sd, dn))
	ctx := context.Background()
	res, err := e.svc.ACL(ctx, local, "d1", dn)
	if err != nil {
		t.Fatal(err)
	}
	// 读取必须带 SD 控件且不含 SACL。
	var sdFlags int32 = -1
	for _, r := range e.conn.reqs {
		if r.BaseDN == dn {
			sdFlags = r.SDFlags
		}
	}
	if sdFlags != ldapx.SDFlagsReadACL || sdFlags&ldapx.SDFlagSACL != 0 {
		t.Fatalf("SDFlags = %d，应为 OWNER|GROUP|DACL", sdFlags)
	}
	if res.Owner == nil || res.Owner.Name == "" || res.Owner.Kind == "unresolved" {
		t.Fatalf("所有者（Domain Admins）应由域 RID 表解析: %+v", res.Owner)
	}
	if len(res.ACEs) != 3 || res.ACETotal != 3 || !res.AutoInherited || res.Protected {
		t.Fatalf("ACL 概要异常: %+v", res)
	}
	if p := res.ACEs[0].Principal; p.Name != "alice" || p.Kind != "user" {
		t.Fatalf("Alice 应经 LDAP 解析: %+v", p)
	}
	if p := res.ACEs[2].Principal; p.Kind != "unresolved" || p.SID != ghostSID {
		t.Fatalf("查不到的 SID 应标 unresolved 并保留 SID: %+v", p)
	}
	if res.Unresolved != 1 {
		t.Fatalf("Unresolved = %d", res.Unresolved)
	}
	o := res.ACEs[1].ObjectType
	if o == nil || o.Kind != "extended-right" || o.Name == "" {
		t.Fatalf("扩展权限 GUID 应由内建表命名: %+v", o)
	}
	if !res.ACEs[1].Inherited || res.ACEs[1].AppliesTo != "this_containers" {
		t.Fatalf("继承标记/作用范围异常: %+v", res.ACEs[1])
	}
	if res.ACEs[2].Allow || !strings.HasPrefix(res.SDDL, "O:DAG:BAD:AI") {
		t.Fatalf("拒绝/SDDL 异常: allow=%v sddl=%s", res.ACEs[2].Allow, res.SDDL)
	}

	// 第二次读取：SID 解析命中缓存（含查不到的负缓存），不再发 objectSid 查询。
	before := e.conn.count(func(r ldapx.SearchRequest) bool { return strings.Contains(r.Filter, "objectSid=") })
	if before == 0 {
		t.Fatal("首次读取应发过 SID 批量查询")
	}
	if _, err := e.svc.ACL(ctx, local, "d1", dn); err != nil {
		t.Fatal(err)
	}
	if after := e.conn.count(func(r ldapx.SearchRequest) bool { return strings.Contains(r.Filter, "objectSid=") }); after != before {
		t.Fatalf("SID 缓存未生效：%d → %d 次查询", before, after)
	}

	// 审计：动作 directory.read_acl，只记 DN 与计数，不含描述符内容。
	var n int
	for _, a := range e.audits(t) {
		if a.Action != string(access.ActDirectoryReadACL) {
			continue
		}
		n++
		if strings.Contains(string(a.Detail), "O:DA") || strings.Contains(string(a.Detail), hex.EncodeToString(sd[:8])) {
			t.Fatalf("审计不应包含描述符内容: %s", string(a.Detail))
		}
	}
	if n == 0 {
		t.Fatal("读 ACL 必须写审计")
	}
}

func TestACLMissingDescriptorIsDenied(t *testing.T) {
	dn := "CN=x," + secBase
	e := newSecEnv(t, func(r ldapx.SearchRequest) ([]ldapx.Entry, error) {
		return []ldapx.Entry{{DN: dn, Attributes: map[string][]string{}}}, nil
	})
	_, err := e.svc.ACL(context.Background(), local, "d1", dn)
	if err == nil || !strings.Contains(err.Error(), "安全描述符") {
		t.Fatalf("应报告没有返回安全描述符: %v", err)
	}
	if _, err := e.svc.ACL(context.Background(), local, "d1", " "); err == nil {
		t.Fatal("空 DN 应拒绝")
	}
}

func TestACLConnectionErrorPropagates(t *testing.T) {
	e := newSecEnv(t, func(r ldapx.SearchRequest) ([]ldapx.Entry, error) { return nil, io.EOF })
	if _, err := e.svc.ACL(context.Background(), local, "d1", "CN=x,"+secBase); err == nil {
		t.Fatal("连接错误应返回")
	}
}

func TestTrustsRequestsNoSecrets(t *testing.T) {
	sidBin, _ := secdesc.SIDBinary("S-1-5-21-9-9-9")
	e := newSecEnv(t, func(r ldapx.SearchRequest) ([]ldapx.Entry, error) {
		if r.BaseDN != "CN=System,"+secBase {
			return nil, nil
		}
		return []ldapx.Entry{
			{DN: "CN=corp.example,CN=System," + secBase, Attributes: map[string][]string{"name": {"corp.example"}, "trustPartner": {"corp.example"}, "flatName": {"CORP"},
				"trustDirection": {"3"}, "trustType": {"2"}, "trustAttributes": {"8"}, "securityIdentifier": {string(sidBin)}, "whenCreated": {"20260101120000.0Z"}}},
			{DN: "CN=old.example,CN=System," + secBase, Attributes: map[string][]string{"name": {"old.example"}, "trustPartner": {"old.example"},
				"trustDirection": {"1"}, "trustType": {"1"}, "trustAttributes": {"4"}}},
		}, nil
	})
	res, err := e.svc.Trusts(context.Background(), local, "d1")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range e.conn.reqs {
		for _, a := range r.Attributes {
			if strings.HasPrefix(strings.ToLower(a), "trustauth") || strings.HasPrefix(strings.ToLower(a), "initialauth") {
				t.Fatalf("信任读取不得请求口令属性: %s", a)
			}
		}
	}
	if len(res.Trusts) != 2 {
		t.Fatalf("trusts = %d", len(res.Trusts))
	}
	c, o := res.Trusts[0], res.Trusts[1]
	if c.Partner != "corp.example" || c.DirectionName != "bidirectional" || c.TypeName != "uplevel" || c.Kind != "forest" || !c.Transitive || c.SID != "S-1-5-21-9-9-9" {
		t.Fatalf("林信任解析异常: %+v", c)
	}
	if o.DirectionName != "inbound" || o.TypeName != "downlevel" || o.Transitive || !o.SIDFiltering {
		t.Fatalf("下层信任解析异常: %+v", o)
	}
}

func TestParseGPLink(t *testing.T) {
	v := "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=lab,DC=test;0]" +
		"[LDAP://CN={AAAAAAAA-0000-0000-0000-000000000001},CN=Policies,CN=System,DC=lab,DC=test;3]" +
		"[LDAP://cn=garbage,DC=other;1]"
	ls := parseGPLink(v)
	if len(ls) != 3 {
		t.Fatalf("links = %+v", ls)
	}
	if ls[0].gpoID != "{31B2F340-016D-11D2-945F-00C04FB984F9}" || ls[0].disabled || ls[0].enforced {
		t.Fatalf("link0 %+v", ls[0])
	}
	if !ls[1].disabled || !ls[1].enforced || ls[1].gpoID != "{AAAAAAAA-0000-0000-0000-000000000001}" {
		t.Fatalf("link1 %+v", ls[1])
	}
	if ls[2].gpoID != "" || !ls[2].disabled {
		t.Fatalf("悬空/外域链接应无 gpoID: %+v", ls[2])
	}
	if len(parseGPLink("")) != 0 || len(parseGPLink("[LDAP://x;0")) != 0 {
		t.Fatal("空/残缺串应无链接")
	}
	if parseWQLFilter("[lab.test;{bbbbbbbb-0000-0000-0000-00000000000f};0]") != "{BBBBBBBB-0000-0000-0000-00000000000F}" {
		t.Fatal("WQL 过滤器 GUID 解析失败")
	}
}

func TestGPOsLinksVersionsAndWMI(t *testing.T) {
	g1, g2 := "{31B2F340-016D-11D2-945F-00C04FB984F9}", "{AAAAAAAA-0000-0000-0000-000000000001}"
	wmi := "{BBBBBBBB-0000-0000-0000-00000000000F}"
	pol := "CN=Policies,CN=System," + secBase
	e := newSecEnv(t, func(r ldapx.SearchRequest) ([]ldapx.Entry, error) {
		switch r.BaseDN {
		case pol:
			return []ldapx.Entry{
				{DN: "CN=" + g1 + "," + pol, Attributes: map[string][]string{"name": {g1}, "displayName": {"Default Domain Policy"}, "versionNumber": {"196612"}, "flags": {"0"},
					"gPCFileSysPath": {`\\lab.test\sysvol\lab.test\Policies\` + g1}, "gPCFunctionalityVersion": {"2"}}},
				{DN: "CN=" + g2 + "," + pol, Attributes: map[string][]string{"name": {g2}, "displayName": {"Locked down"}, "versionNumber": {"1"}, "flags": {"3"},
					"gPCWQLFilter": {"[lab.test;" + wmi + ";0]"}}},
			}, nil
		case "CN=SOM,CN=WMIPolicy,CN=System," + secBase:
			return []ldapx.Entry{{DN: "CN=" + wmi + ",CN=SOM,CN=WMIPolicy,CN=System," + secBase, Attributes: map[string][]string{
				"msWMI-ID": {wmi}, "msWMI-Name": {"Win11 only"}, "msWMI-Parm1": {"desc"}, "msWMI-Parm2": {"1;3;10;60;WQL;root\\CIMv2;SELECT * FROM Win32_OperatingSystem;"}}}}, nil
		case secBase:
			if r.Scope == ldapx.ScopeSub {
				return []ldapx.Entry{
					{DN: secBase, Attributes: map[string][]string{"name": {"lab"}, "objectClass": {"top", "domain", "domainDNS"},
						"gPLink": {"[LDAP://cn=" + g1 + ",cn=policies,cn=system," + secBase + ";0]"}}},
					{DN: "OU=Corp," + secBase, Attributes: map[string][]string{"name": {"Corp"}, "objectClass": {"top", "organizationalUnit"}, "gPOptions": {"1"},
						"gPLink": {"[LDAP://cn=" + g1 + ",cn=policies,cn=system," + secBase + ";0][LDAP://cn=" + g2 + ",cn=policies,cn=system," + secBase + ";2][LDAP://cn={DEAD0000-0000-0000-0000-000000000000},cn=policies,cn=system," + secBase + ";1]"}}},
				}, nil
			}
		}
		return nil, nil
	})
	res, err := e.svc.GPOs(context.Background(), local, "d1")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.GPOs) != 2 || len(res.Targets) != 2 {
		t.Fatalf("gpos=%d targets=%d", len(res.GPOs), len(res.Targets))
	}
	def := res.GPOs[0] // 按显示名排序：Default Domain Policy 在前
	if def.DisplayName != "Default Domain Policy" || def.UserVersion != 3 || def.ComputerVersion != 4 || !def.UserEnabled || !def.ComputerEnabled {
		t.Fatalf("版本号高低 16 位/启用状态异常: %+v", def)
	}
	if len(def.Links) != 2 {
		t.Fatalf("Default 应被链接到域根与 Corp: %+v", def.Links)
	}
	lock := res.GPOs[1]
	if lock.UserEnabled || lock.ComputerEnabled || lock.WMIFilter == nil || lock.WMIFilter.Name != "Win11 only" || !lock.WMIFilter.Found {
		t.Fatalf("禁用/WMI 过滤器异常: %+v", lock)
	}
	var corp GPOTarget
	for _, tg := range res.Targets {
		if tg.Kind == "ou" {
			corp = tg
		}
	}
	if !corp.BlockInheritance || len(corp.Links) != 3 {
		t.Fatalf("Corp 目标异常: %+v", corp)
	}
	if corp.Links[0].Order != 3 || corp.Links[2].Order != 1 || !corp.Links[1].Enforced || !corp.Links[2].Dangling || !corp.Links[2].Disabled {
		t.Fatalf("链接顺序/强制/悬空异常: %+v", corp.Links)
	}
}

func TestGPOsToleratesMissingWMIContainer(t *testing.T) {
	e := newSecEnv(t, func(r ldapx.SearchRequest) ([]ldapx.Entry, error) {
		if strings.HasPrefix(r.BaseDN, "CN=SOM") {
			return nil, goldap.NewError(goldap.LDAPResultNoSuchObject, errors.New("no such object"))
		}
		return nil, nil
	})
	if _, err := e.svc.GPOs(context.Background(), local, "d1"); err != nil {
		t.Fatalf("缺少 WMI 容器不应报错: %v", err)
	}
}
