package access

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// kdcSetup 返回写模式、注入假解析器的 Guard，并注册远程动作 test.kdc 与非远程动作 test.plain。
func kdcSetup(t *testing.T, r Resolver) (*Guard, store.Store) {
	t.Helper()
	_, rec, db := setup(t)
	acts := DefaultActions()
	acts["test.kdc"] = remoteSpec(RiskLow)
	acts["test.plain"] = ActionSpec{Write: true, MinRisk: RiskLow, AuditAllowed: true}
	g := NewGuard(db, rec, nil, acts)
	g.SetResolver(r)
	return g, db
}

// kdcDomain 写入一个域（realm 与 KDC 来自域配置）；open 为真时打开它的域闸门。
func kdcDomain(t *testing.T, db store.Store, id, realm, dns string, kdcs []string, open bool) {
	t.Helper()
	ctx := context.Background()
	now := store.Now()
	if err := db.Domains().Create(ctx, store.Domain{ID: id, ProjectID: store.DefaultProjectID, Name: id, DNSName: dns,
		BaseDN: "DC=" + id + ",DC=test", Port: 636, Transport: "ldaps", AuthType: "simple", TimeoutSec: 10,
		Realm: realm, KDCs: kdcs, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if open {
		if err := db.Scopes().PutDomainScope(ctx, store.DomainScope{ProjectID: store.DefaultProjectID, DomainID: id,
			CreatedBy: "tester", CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
}

// kdcAsset 写入一台所属 domainID 的目录设备，并给它加允许规则（目录设备只有显式允许才会授权）。
func kdcAsset(t *testing.T, db store.Store, domainID string) string {
	t.Helper()
	id, now := store.NewID(), store.Now()
	if err := db.Assets().Create(context.Background(), store.Asset{ID: id, ProjectID: store.DefaultProjectID,
		Source: store.AssetSourceLDAP, DomainID: domainID, DN: "CN=" + id + ",DC=lab,DC=test", DirState: store.DirStatePresent,
		Hostname: "ws01", FQDN: "ws01.lab.test", IP: "192.0.2.20", Authorization: store.AuthUnauthorized,
		CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	allowAsset(t, db, id)
	return id
}

// kdcGrant 用远程动作 test.kdc 检查资产，返回判定通过的 Grant。
func kdcGrant(t *testing.T, g *Guard, assetID string) *Grant {
	t.Helper()
	gr, err := g.Check(context.Background(), Request{Actor: Local("ops"), Action: "test.kdc", TargetType: TargetAsset, TargetID: assetID})
	if err != nil {
		t.Fatalf("远程动作检查应通过: %v", err)
	}
	return gr
}

func TestKDCForHomeRealmUsesConfiguredKDC(t *testing.T) {
	r := &fakeResolver{hosts: map[string][]string{"kdc-a.lab.test": {"192.0.2.51"}}}
	g, db := kdcSetup(t, r)
	kdcDomain(t, db, "home", "LAB.TEST", "lab.test", []string{"kdc-a.lab.test:8088"}, true)
	gr := kdcGrant(t, g, kdcAsset(t, db, "home"))
	// 凭据 realm 为空，或与资产所在域的 realm 只是大小写不同：都只给资产所在域一项。
	for _, cred := range []string{"", "lab.test"} {
		krs, err := g.AuthorizeKDC(context.Background(), gr, cred)
		if err != nil {
			t.Fatalf("凭据 realm %q: %v", cred, err)
		}
		if len(krs) != 1 || !krs[0].Home || krs[0].Realm != "LAB.TEST" || krs[0].DNSName != "lab.test" {
			t.Fatalf("凭据 realm %q: 应只给资产所在域一项: %+v", cred, krs)
		}
		k := krs[0].KDCs
		if len(k) != 1 || k[0].Err != nil || len(k[0].Addrs) != 1 || k[0].Name != "kdc-a.lab.test" || k[0].Port != 8088 ||
			k[0].Addrs[0] != authorizedAddr("192.0.2.51") {
			t.Fatalf("凭据 realm %q: KDC = %+v", cred, k)
		}
	}
	if len(r.srvs) != 0 {
		t.Fatalf("域里已配置 KDC，不应做 SRV 发现: %v", r.srvs)
	}
}

func TestKDCUnconfiguredRealmIsDiscoveredBySRV(t *testing.T) {
	r := &fakeResolver{
		srv:   []*net.SRV{{Target: "kdc-b.lab.test.", Port: 88, Priority: 20}, {Target: "kdc-a.lab.test.", Port: 8088, Priority: 10}},
		hosts: map[string][]string{"kdc-a.lab.test": {"192.0.2.51"}, "kdc-b.lab.test": {"192.0.2.52"}},
	}
	g, db := kdcSetup(t, r)
	kdcDomain(t, db, "home", "LAB.TEST", "lab.test", nil, true)
	krs, err := g.AuthorizeKDC(context.Background(), kdcGrant(t, g, kdcAsset(t, db, "home")), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(krs) != 1 || len(krs[0].KDCs) != 2 {
		t.Fatalf("应经 SRV 得到两台 KDC: %+v", krs)
	}
	k := krs[0].KDCs
	if k[0].Name != "kdc-a.lab.test" || k[0].Port != 8088 || k[1].Name != "kdc-b.lab.test" || k[1].Port != 88 {
		t.Fatalf("SRV 结果应按 Priority 排序并去掉尾点: %+v", k)
	}
	if len(r.srvs) != 1 || r.srvs[0] != "kerberos.tcp.lab.test" {
		t.Fatalf("SRV 查询 = %v，应为 kerberos.tcp.lab.test", r.srvs)
	}
}

func TestKDCCredentialRealmDomainJoinsWhenGateOpen(t *testing.T) {
	r := &fakeResolver{hosts: map[string][]string{"kdc-a.lab.test": {"192.0.2.51"}, "kdc-x.other.test": {"192.0.2.61"}}}
	g, db := kdcSetup(t, r)
	kdcDomain(t, db, "home", "LAB.TEST", "lab.test", []string{"kdc-a.lab.test"}, true)
	kdcDomain(t, db, "other", "OTHER.TEST", "other.test", []string{"kdc-x.other.test"}, true)
	krs, err := g.AuthorizeKDC(context.Background(), kdcGrant(t, g, kdcAsset(t, db, "home")), "other.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(krs) != 2 || !krs[0].Home || krs[0].Realm != "LAB.TEST" || krs[1].Home || krs[1].Realm != "OTHER.TEST" {
		t.Fatalf("应为资产所在域加凭据 realm 所在域两项（realm 大小写不敏感匹配）: %+v", krs)
	}
	if len(krs[1].KDCs) != 1 || krs[1].KDCs[0].Name != "kdc-x.other.test" || krs[1].KDCs[0].Addrs[0] != authorizedAddr("192.0.2.61") {
		t.Fatalf("凭据 realm 所在域的 KDC = %+v", krs[1].KDCs)
	}
}

func TestKDCCredentialRealmOutsideScopeIsDenied(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cred   string
		others []bool // 每个同为 OTHER.TEST 的域是否打开域闸门
	}{
		{name: "项目里没有该 realm", cred: "NOPE.TEST"},
		{name: "域闸门关闭", cred: "OTHER.TEST", others: []bool{false}},
		{name: "同名域不止一个", cred: "OTHER.TEST", others: []bool{true, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &fakeResolver{}
			g, db := kdcSetup(t, r)
			kdcDomain(t, db, "home", "LAB.TEST", "lab.test", []string{"kdc-a.lab.test"}, true)
			for i, open := range tc.others {
				kdcDomain(t, db, fmt.Sprintf("other%d", i), "OTHER.TEST", fmt.Sprintf("other%d.test", i),
					[]string{fmt.Sprintf("kdc-x%d.other.test", i)}, open)
			}
			gr := kdcGrant(t, g, kdcAsset(t, db, "home"))
			_, err := g.AuthorizeKDC(context.Background(), gr, tc.cred)
			if deniedCode(err) != CodeOutOfScope {
				t.Fatalf("应拒绝为 access.out_of_scope，得到 %v", err)
			}
			var de *DeniedError
			errors.As(err, &de)
			if !strings.Contains(de.Reason, tc.cred) {
				t.Fatalf("原因里应写明凭据的 realm %q: %q", tc.cred, de.Reason)
			}
			if len(r.lookups)+len(r.srvs) != 0 {
				t.Fatalf("被拒的 realm 不应触发任何名字解析或 SRV 查询: lookups=%v srvs=%v", r.lookups, r.srvs)
			}
		})
	}
}

func TestKDCRefusedForManualDeviceAndNonRemoteAction(t *testing.T) {
	g, db := kdcSetup(t, &fakeResolver{})
	kdcDomain(t, db, "home", "LAB.TEST", "lab.test", []string{"kdc-a.lab.test"}, true)
	dev := manualDevice(t, db, "lab01")
	allowAsset(t, db, dev)
	if _, err := g.AuthorizeKDC(context.Background(), kdcGrant(t, g, dev), ""); deniedCode(err) != CodeDialNotPermitted {
		t.Fatalf("手工设备没有所属域，P3 不走 Kerberos，应为 access.dial_not_permitted，得到 %v", err)
	}
	gr, err := g.Check(context.Background(), Request{Actor: Local("ops"), Action: "test.plain", TargetType: TargetAsset,
		TargetID: kdcAsset(t, db, "home")})
	if err != nil {
		t.Fatalf("非远程动作的检查应通过: %v", err)
	}
	if _, err := g.AuthorizeKDC(context.Background(), gr, ""); deniedCode(err) != CodeDialNotPermitted {
		t.Fatalf("非远程动作不能拿 KDC，得到 %v", err)
	}
}
