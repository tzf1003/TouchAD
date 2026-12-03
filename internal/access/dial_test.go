package access

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/store"
)

// fakeResolver 是 Resolver 的测试替身：按名字返回预置结果，并记录每次查询（用来证明手工地址与 IP 字面量不经 DNS）。
type fakeResolver struct {
	hosts   map[string][]string
	srv     []*net.SRV
	srvErr  error
	lookups []string
	srvs    []string // "service.proto.name"
}

func (f *fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	f.lookups = append(f.lookups, host)
	ips, ok := f.hosts[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return ips, nil
}

func (f *fakeResolver) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	f.srvs = append(f.srvs, service+"."+proto+"."+name)
	return "", f.srv, f.srvErr
}

// dialGuard 返回已开启写模式、注入假解析器的 Guard；extra 注册测试专用的动作。
func dialGuard(t *testing.T, r Resolver, extra map[string]ActionSpec) (*Guard, *audit.Recorder, store.Store) {
	t.Helper()
	_, rec, db := setup(t)
	acts := DefaultActions()
	for k, v := range extra {
		acts[k] = v
	}
	g := NewGuard(db, rec, nil, acts)
	g.SetResolver(r)
	return g, rec, db
}

func authorizedAddr(s string) dialaddr.Addr { return dialaddr.Authorized(netip.MustParseAddr(s)) }

// decisionDetail 返回判定记录的明细：放行的拨号名字写在这里，供事后审计。
func decisionDetail(t *testing.T, rec *audit.Recorder) string {
	t.Helper()
	for _, r := range records(t, rec) {
		if r.Phase == store.PhaseDecision {
			return string(r.Detail)
		}
	}
	t.Fatal("没有判定记录")
	return ""
}

func TestDialDraftNamesAreFixedAtCheckAndRecorded(t *testing.T) {
	r := &fakeResolver{hosts: map[string][]string{"dc1.lab.test": {"192.0.2.10"}}}
	g, rec, _ := dialGuard(t, r, nil)
	ctx := context.Background()
	draft := store.Domain{Servers: []store.Server{{Host: "dc1.lab.test"}}, Port: 389, Transport: "ldap"}
	gr, err := g.Check(ctx, Request{Actor: Local("ops"), Action: ActDirectoryConnect, DialDraft: &draft})
	if err != nil {
		t.Fatal(err)
	}
	// Check 之后调用方改动草稿（例如确认框期间的编辑）：放行的名字不随之改变。
	draft.Servers[0].Host = "attacker.example"
	servers, kdcs, err := g.AuthorizeDomainDial(ctx, gr)
	if err != nil {
		t.Fatal(err)
	}
	if len(kdcs) != 0 || len(servers) != 1 || servers[0].Name != "dc1.lab.test" || servers[0].Port != 389 || servers[0].Addrs[0] != authorizedAddr("192.0.2.10") {
		t.Fatalf("servers = %+v kdcs = %+v", servers, kdcs)
	}
	if err := gr.Done(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	if d := decisionDetail(t, rec); !contains(d, "dc1.lab.test") || contains(d, "attacker.example") {
		t.Fatalf("判定记录应记下实际放行的名字: %s", d)
	}
}

func TestSavedDomainUsesRecordNamesAndIgnoresRequest(t *testing.T) {
	r := &fakeResolver{hosts: map[string][]string{"dc1.lab.test": {"192.0.2.10"}}}
	g, _, st := dialGuard(t, r, nil)
	ctx := context.Background()
	now := store.Now()
	saved := store.Domain{ID: "dom1", ProjectID: store.DefaultProjectID, Name: "lab", DNSName: "lab.test", BaseDN: "DC=lab,DC=test",
		Servers: []store.Server{{Host: "dc1.lab.test", Addr: "192.0.2.10"}}, Port: 636, Transport: "ldaps", AuthType: "simple", TimeoutSec: 10, CreatedAt: now, UpdatedAt: now}
	if err := st.Domains().Create(ctx, saved); err != nil {
		t.Fatal(err)
	}
	// 请求里的草稿声明了另一台服务器和端口：已保存的域只用存储里的配置。
	gr, err := g.Check(ctx, Request{Actor: Local("ops"), Action: ActDomainTest, DomainID: "dom1",
		DialDraft: &store.Domain{Servers: []store.Server{{Host: "attacker.example"}}, Port: 9999}})
	if err != nil {
		t.Fatal(err)
	}
	servers, _, err := g.AuthorizeDomainDial(ctx, gr)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 || servers[0].Name != "dc1.lab.test" || servers[0].Port != 636 || servers[0].Addrs[0] != authorizedAddr("192.0.2.10") {
		t.Fatalf("servers = %+v", servers)
	}
	if len(r.lookups) != 0 {
		t.Fatalf("手工地址与 IP 字面量不应经 DNS 解析: %v", r.lookups)
	}
}

func TestRemoteAndNonDialGrantsAreRefused(t *testing.T) {
	r := &fakeResolver{hosts: map[string][]string{"dc1.lab.test": {"192.0.2.10"}}}
	g, rec, _ := dialGuard(t, r, map[string]ActionSpec{
		"test.remote": {Dial: true, Remote: true, MinRisk: RiskLow, AuditAllowed: true},
		"test.nodial": {MinRisk: RiskLow, AuditAllowed: true},
	})
	ctx := context.Background()
	draft := store.Domain{Servers: []store.Server{{Host: "dc1.lab.test"}}, Port: 389}
	// 远程动作没有资产目标时在 Check 就被范围检查拒绝（§3.2）；有资产的远程 Grant 在 AuthorizeDomainDial 被拒绝，见 scope_guard_test.go。
	_, err := g.Check(ctx, Request{Actor: Local("ops"), Action: "test.remote", DialDraft: &draft})
	var de *DeniedError
	if !errors.As(err, &de) || de.Code != CodeOutOfScope {
		t.Fatalf("test.remote 无资产目标应在 Check 被拒绝为 %s，得到 %v", CodeOutOfScope, err)
	}
	gr, err := g.Check(ctx, Request{Actor: Local("ops"), Action: "test.nodial", DialDraft: &draft})
	if err != nil {
		t.Fatalf("test.nodial: Check: %v", err)
	}
	_, _, err = g.AuthorizeDomainDial(ctx, gr)
	if !errors.As(err, &de) || de.Code != CodeDialNotPermitted {
		t.Fatalf("test.nodial: err = %v，应为 %s", err, CodeDialNotPermitted)
	}
	if len(r.lookups) != 0 {
		t.Fatalf("被拒绝的动作不应解析名字: %v", r.lookups)
	}
	denied := 0
	for _, rc := range records(t, rec) {
		if rc.Phase == store.PhaseOutcome && rc.Result == store.ResultError && contains(string(rc.Detail), CodeDialNotPermitted) {
			denied++
		}
	}
	if denied != 1 {
		t.Fatalf("被拒绝的域拨号应写入结果记录，得到 %d", denied)
	}
}

func TestDialAddressesAuthorizedAndUnusableDropped(t *testing.T) {
	r := &fakeResolver{hosts: map[string][]string{
		"dc2.lab.test": {"0.0.0.0", "224.0.0.1", "fe80::1%eth0", "::ffff:192.0.2.30", "192.0.2.31"},
		"dc3.lab.test": {"0.0.0.0"},
	}}
	g, _, _ := dialGuard(t, r, nil)
	ctx := context.Background()
	draft := store.Domain{Servers: []store.Server{
		{Host: "dc2.lab.test"}, {Host: "dc3.lab.test"}, {Host: "dc4.lab.test"},
		{Host: "dc5.lab.test", Addr: "192.0.2.40:3389"}, {Host: "dc6.lab.test", Addr: "192.0.2.41"},
	}, Port: 389, Transport: "ldap"}
	gr, err := g.Check(ctx, Request{Actor: Local("ops"), Action: ActDomainTest, DialDraft: &draft})
	if err != nil {
		t.Fatal(err)
	}
	servers, _, err := g.AuthorizeDomainDial(ctx, gr)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 5 {
		t.Fatalf("每台服务器都应有一个目标，得到 %d", len(servers))
	}
	// dc2：不可放行的地址（未指定、组播、带区域）丢弃，IPv4 映射地址解开，解析顺序保持。
	if got := servers[0].Addrs; len(got) != 2 || got[0] != authorizedAddr("192.0.2.30") || got[1] != authorizedAddr("192.0.2.31") {
		t.Fatalf("dc2 addrs = %v", got)
	}
	// dc3：解析结果全部不可放行，该目标带错误；其它目标照常返回。
	if !errors.Is(servers[1].Err, ErrNoUsableAddress) {
		t.Fatalf("dc3 err = %v", servers[1].Err)
	}
	// dc4：解析失败。
	var re *ResolveError
	if !errors.As(servers[2].Err, &re) {
		t.Fatalf("dc4 err = %v", servers[2].Err)
	}
	// dc5：手工地址带端口，覆盖域的端口，不经 DNS。
	if servers[3].Err != nil || servers[3].Port != 3389 || len(servers[3].Addrs) != 1 || servers[3].Addrs[0] != authorizedAddr("192.0.2.40") {
		t.Fatalf("dc5 = %+v", servers[3])
	}
	// dc6：手工地址不带端口，用域的端口。
	if servers[4].Err != nil || servers[4].Port != 389 || servers[4].Addrs[0] != authorizedAddr("192.0.2.41") {
		t.Fatalf("dc6 = %+v", servers[4])
	}
	for _, h := range r.lookups {
		if h == "dc5.lab.test" || h == "dc6.lab.test" {
			t.Fatalf("手工地址的服务器不应经 DNS 解析: %v", r.lookups)
		}
	}
}

func TestKerberosKDCsFromSRVOrExplicitList(t *testing.T) {
	r := &fakeResolver{
		hosts: map[string][]string{"dc1.lab.test": {"192.0.2.10"}, "kdc-a.lab.test": {"192.0.2.51"}, "kdc-b.lab.test": {"192.0.2.52"}},
		srv:   []*net.SRV{{Target: "kdc-b.lab.test.", Port: 88, Priority: 20}, {Target: "kdc-a.lab.test.", Port: 8088, Priority: 10}},
	}
	g, _, _ := dialGuard(t, r, nil)
	ctx := context.Background()
	draft := store.Domain{Servers: []store.Server{{Host: "dc1.lab.test"}}, Port: 389, Transport: "ldap", AuthType: "kerberos", Realm: "LAB.TEST"}

	// 没有配置 KDC：经 SRV 发现 _kerberos._tcp.<realm>（realm 小写），按优先级排序，端口取记录里的值。
	gr, err := g.Check(ctx, Request{Actor: Local("ops"), Action: ActDirectoryConnect, DialDraft: &draft})
	if err != nil {
		t.Fatal(err)
	}
	_, kdcs, err := g.AuthorizeDomainDial(ctx, gr)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.srvs) != 1 || r.srvs[0] != "kerberos.tcp.lab.test" {
		t.Fatalf("SRV 查询 = %v", r.srvs)
	}
	if len(kdcs) != 2 || kdcs[0].Name != "kdc-a.lab.test" || kdcs[0].Port != 8088 || kdcs[0].Addrs[0] != authorizedAddr("192.0.2.51") ||
		kdcs[1].Name != "kdc-b.lab.test" || kdcs[1].Port != 88 {
		t.Fatalf("SRV 发现的 KDC = %+v", kdcs)
	}

	// 配置了 KDC：主机与「IP:端口」都可用，默认端口 88，不再做 SRV 发现。
	draft.KDCs = []string{"kdc-b.lab.test", "192.0.2.60:8088"}
	gr, err = g.Check(ctx, Request{Actor: Local("ops"), Action: ActDirectoryConnect, DialDraft: &draft})
	if err != nil {
		t.Fatal(err)
	}
	_, kdcs, err = g.AuthorizeDomainDial(ctx, gr)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.srvs) != 1 {
		t.Fatalf("配置了 KDC 时不应再做 SRV 发现: %v", r.srvs)
	}
	if len(kdcs) != 2 || kdcs[0].Name != "kdc-b.lab.test" || kdcs[0].Port != 88 || kdcs[1].Name != "192.0.2.60" || kdcs[1].Port != 8088 ||
		kdcs[1].Addrs[0] != authorizedAddr("192.0.2.60") {
		t.Fatalf("显式 KDC = %+v", kdcs)
	}

	// SRV 查询失败：没有 KDC（由 kerb 报告「没有可用的 KDC」），不阻断其它判定。
	r.srvErr = errors.New("dns timeout")
	draft.KDCs = nil
	gr, err = g.Check(ctx, Request{Actor: Local("ops"), Action: ActDirectoryConnect, DialDraft: &draft})
	if err != nil {
		t.Fatal(err)
	}
	if _, kdcs, err = g.AuthorizeDomainDial(ctx, gr); err != nil || len(kdcs) != 0 {
		t.Fatalf("SRV 失败时 kdcs = %+v err = %v", kdcs, err)
	}
}

func TestMissingDialInputIsDeniedAtCheck(t *testing.T) {
	g, _, _ := dialGuard(t, &fakeResolver{}, nil)
	ctx := context.Background()
	for _, req := range []Request{
		{Actor: Local("ops"), Action: ActDirectoryConnect},                      // 没有域，也没有草稿
		{Actor: Local("ops"), Action: ActDirectoryConnect, DomainID: "missing"}, // 存储里没有这个域
	} {
		_, err := g.Check(ctx, req)
		var de *DeniedError
		if !errors.As(err, &de) || de.Code != CodeDialUnavailable {
			t.Fatalf("Check(%+v) err = %v，应为 %s", req, err, CodeDialUnavailable)
		}
	}
}
