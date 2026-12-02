package domain

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/store"
)

// dialStubResolver 是 access.Resolver 的假实现：hosts 里有的名字解析成功，其余失败；SRV 查询记在 srvs 里。
type dialStubResolver struct {
	hosts map[string][]string
	srv   []*net.SRV
	srvs  []string
}

func (r *dialStubResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	ips, ok := r.hosts[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return ips, nil
}

func (r *dialStubResolver) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	r.srvs = append(r.srvs, service+"."+proto+"."+name)
	return "", r.srv, nil
}

// testResolver 给服务层单测用：任何主机名都解析到 TEST-NET-1 的文档地址，没有 SRV 记录。
// 原因：Guard 在拨号前解析域名，拨号本身是假的；若解析走真实 DNS，结果取决于宿主机
// （本机 /etc/hosts 有 dc1.lab.test，CI 没有），会在 CI 上失败。需要解析失败的用例自己注入 dialStubResolver。
type testResolver struct{}

func (testResolver) LookupHost(context.Context, string) ([]string, error) {
	return []string{"192.0.2.10"}, nil
}

func (testResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, nil
}

// upnCreds 的主体名带域后缀（alice@corp.example），用来验证 realm 从凭据主体名推导到 SRV 发现与登录两端。
type upnCreds struct{}

func (upnCreds) Resolve(context.Context, string) (credential.Resolved, error) {
	return credential.Resolved{Info: credential.Info{ID: "c1", Username: "alice@corp.example"}, Secret: secret.FromString("pw")}, nil
}

// saveDomain 直接写入存储（不经 Create 的 Guard 判定），只用来准备「已保存的域」。
func saveDomain(t *testing.T, e env, id string, in Input) {
	t.Helper()
	d := fromInput(in)
	now := store.Now()
	d.ID, d.ProjectID, d.CreatedAt, d.UpdatedAt = id, store.DefaultProjectID, now, now
	if err := e.st.Domains().Create(context.Background(), d); err != nil {
		t.Fatal(err)
	}
}

func authAddrOf(s string) dialaddr.Addr { return dialaddr.Authorized(netip.MustParseAddr(s)) }

// saveCredential 只写入凭据元数据：域记录的外键要求它存在。Guard 只读用户名、从不解密，所以密文用占位字节（满足 NOT NULL）。
func saveCredential(t *testing.T, e env, id, username string) {
	t.Helper()
	now := store.Now()
	c := store.Credential{ID: id, ProjectID: store.DefaultProjectID, Name: id, Kind: "password", Username: username,
		Ciphertext: []byte{0}, Nonce: []byte{0}, KeyVersion: 1, CreatedAt: now, UpdatedAt: now}
	if err := e.st.Credentials().Create(context.Background(), c); err != nil {
		t.Fatal(err)
	}
}

// diagCodeOf 返回错误链里第一个 diag 错误的码；没有则返回空串。
func diagCodeOf(err error) string {
	if de, ok := diag.As(err); ok {
		return de.Code
	}
	return ""
}

// driftStore 在 armed 之后，第二次及以后的域读取返回另一组服务器：模拟 PinCertificate 读配置与 Guard 判定之间配置被并发改动。
type driftStore struct {
	store.Store
	armed bool
	reads int
}

func (s *driftStore) Domains() store.DomainRepo { return driftDomains{s.Store.Domains(), s} }

type driftDomains struct {
	store.DomainRepo
	owner *driftStore
}

func (d driftDomains) Get(ctx context.Context, id string) (store.Domain, error) {
	got, err := d.DomainRepo.Get(ctx, id)
	if err != nil || !d.owner.armed {
		return got, err
	}
	d.owner.reads++
	if d.owner.reads > 1 {
		got.Servers = []store.Server{{Host: "other.lab.test", Addr: "192.0.2.77"}}
	}
	return got, nil
}

// 显式填写的 KDC 解析失败必须报出来（fail closed）；SRV 发现的陈旧记录只在全部失败时才报错。
func TestKerbKDCsReportsExplicitDNSFailure(t *testing.T) {
	bad := &access.ResolveError{Host: "kdc-bad.lab.test", Err: &net.DNSError{Err: "no such host", Name: "kdc-bad.lab.test", IsNotFound: true}}
	good := access.DialTarget{Name: "kdc-a.lab.test", Port: 88, Addrs: []dialaddr.Addr{authAddrOf("192.0.2.51")}}
	cases := []struct {
		name     string
		kdcs     []access.DialTarget
		wantErr  bool
		wantKDCs int
	}{
		{"显式 KDC 解析失败：即使还有可用的也报错", []access.DialTarget{good, {Name: "kdc-bad.lab.test", Port: 88, Explicit: true, Err: bad}}, true, 0},
		{"SRV 发现的一条失败：跳过，用其余的", []access.DialTarget{{Name: "stale.lab.test", Port: 88, Err: bad}, good}, false, 1},
		{"SRV 发现的全部失败：报错", []access.DialTarget{{Name: "stale.lab.test", Port: 88, Err: bad}}, true, 0},
		{"没有 KDC：空列表，不报错", nil, false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, err := kerbKDCs(c.kdcs)
			if c.wantErr {
				if got := diagCodeOf(err); got != "net.dns.failed" {
					t.Fatalf("错误码 = %q（err=%v），想要 net.dns.failed", got, err)
				}
				return
			}
			if err != nil || len(out) != c.wantKDCs {
				t.Fatalf("out=%+v err=%v，想要 %d 个 KDC 且无错误", out, err, c.wantKDCs)
			}
			if c.wantKDCs == 1 && out[0].Addr != good.Addrs[0] {
				t.Fatalf("留下的 KDC 地址 = %v，想要 %v", out[0].Addr, good.Addrs[0])
			}
		})
	}
}

// 端到端：显式 KDC 解析失败时 Open 在拨号之前失败，错误码是 DNS 失败，且没有任何拨号。
func TestExplicitKDCDNSFailureFailsClosedBeforeDial(t *testing.T) {
	e := setup(t)
	e.g.SetResolver(&dialStubResolver{}) // 没有任何名字可解析
	in := base()
	in.Servers = []Server{{Host: "dc1.lab.test", Addr: "192.0.2.10"}}
	in.AuthType, in.CredentialID, in.Realm, in.KDCs = AuthKerberos, "c1", "LAB.TEST", []string{"kdc-bad.lab.test"}
	saveCredential(t, e, "c1", "u")
	saveDomain(t, e, "dom-kdc", in)

	_, err := e.svc.Open(context.Background(), op, "dom-kdc")
	if err == nil {
		t.Fatal("显式 KDC 解析失败时 Open 必须失败")
	}
	if got := diagCodeOf(err); got != "net.dns.failed" {
		t.Fatalf("错误码 = %q（err=%v），想要 net.dns.failed", got, err)
	}
	if n := len(e.dial.calls); n != 0 {
		t.Fatalf("解析失败后不应拨号，实际拨号 %d 次", n)
	}
}

// 端到端：域没写 realm 时，SRV 查询与登录用的 realm 都取凭据主体名的域部分。
func TestKerberosRealmFromCredentialUPNReachesSRVAndLogin(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	saveCredential(t, e, "c1", "alice@corp.example")
	r := &dialStubResolver{hosts: map[string][]string{"kdc1.corp.example": {"192.0.2.88"}},
		srv: []*net.SRV{{Target: "kdc1.corp.example.", Port: 88}}}
	e.g.SetResolver(r)
	svc := New(e.st, e.g, upnCreds{}, e.dial)
	in := base()
	in.Servers = []Server{{Host: "dc1.lab.test", Addr: "192.0.2.10"}}
	in.AuthType, in.CredentialID = AuthKerberos, "c1"
	saveDomain(t, e, "dom-upn", in)

	opened, err := svc.Open(ctx, op, "dom-upn")
	if err != nil {
		t.Fatal(err)
	}
	_ = opened.Conn.Close()
	if len(r.srvs) != 1 || r.srvs[0] != "kerberos.tcp.corp.example" {
		t.Fatalf("SRV 查询 = %v，想要 [kerberos.tcp.corp.example]", r.srvs)
	}
	a := e.dial.auths[len(e.dial.auths)-1]
	if a.Kind != ldapx.AuthKerberos || a.Realm != "CORP.EXAMPLE" || a.Username != "alice" {
		t.Fatalf("登录参数 = kind %q realm %q user %q，想要 kerberos / CORP.EXAMPLE / alice", a.Kind, a.Realm, a.Username)
	}
	if len(a.KDCs) != 1 || a.KDCs[0].Addr != authAddrOf("192.0.2.88") || a.KDCs[0].Port != 88 {
		t.Fatalf("登录用的 KDC = %+v，想要 192.0.2.88:88", a.KDCs)
	}
}

// 已保存的域：Guard 只放行记录里的服务器，入参里的不同服务器（草稿）被忽略；Open 也只拨记录里的服务器。
func TestSavedDomainIgnoresInputDraftAtCheck(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	in := base()
	in.Servers = []Server{{Host: "dc1.lab.test", Addr: "192.0.2.10"}}
	saveDomain(t, e, "dom-saved", in)

	draft := base()
	draft.Servers = []Server{{Host: "evil.lab.test", Addr: "192.0.2.66"}}
	gr, err := e.g.Check(ctx, connectRequest(op, access.ActDirectoryConnect, "dom-saved", draft, nil, "连接目录 lab", "Connect to directory lab"))
	if err != nil {
		t.Fatal(err)
	}
	targets, _, err := e.g.AuthorizeDomainDial(ctx, gr)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Name != "dc1.lab.test" || targets[0].Addrs[0] != authAddrOf("192.0.2.10") {
		t.Fatalf("判定时应只放行已保存的服务器，实际 %+v", targets)
	}

	opened, err := e.svc.Open(ctx, op, "dom-saved")
	if err != nil {
		t.Fatal(err)
	}
	_ = opened.Conn.Close()
	for _, c := range e.dial.calls {
		if c.Host != "dc1.lab.test" || c.Addr != authAddrOf("192.0.2.10") {
			t.Fatalf("拨号目标 = %s @ %v，应只拨已保存的服务器", c.Host, c.Addr)
		}
	}
}

// PinCertificate 命中放行列表之外的服务器（判定之前配置被改动）：直接拒绝，不取证书。
func TestPinCertificateRejectsTargetOutsideGuardList(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	in := base()
	in.Servers = []Server{{Host: "dc1.lab.test", Addr: "192.0.2.10"}}
	saveDomain(t, e, "dom-pin", in)

	ds := &driftStore{Store: e.st}
	g := access.NewGuard(ds, e.rec, nil, nil)
	g.SetResolver(testResolver{})
	g.SetConfirmer(e.conf)
	svc := New(ds, g, fakeCreds{}, e.dial)
	ds.armed = true
	_, err := svc.PinCertificate(ctx, op, "dom-pin", "dc1.lab.test", PinReplace)
	if got := diagCodeOf(err); got != diag.CodeAddrUnauthorized {
		t.Fatalf("错误码 = %q（err=%v），想要 %q", got, err, diag.CodeAddrUnauthorized)
	}
	if e.dial.fetch != 0 {
		t.Fatalf("放行列表之外的服务器不应取证书，实际 FetchCert %d 次", e.dial.fetch)
	}
}
