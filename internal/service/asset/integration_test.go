//go:build integration

package asset

// 资产台账对 deploy/samba-ad 靶场的端到端测试：真实 LDAPS、真实 uSNChanged / whenChanged、真实对象增删改。
//
//	docker compose -f deploy/samba-ad/compose.yaml up -d --build --wait
//	go test -tags integration ./internal/service/asset/...
//
// 靶场没起来时跳过；TOUCHAD_REQUIRE_LAB=1（CI）则失败，防止静默没测。

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/directory"
	"github.com/tzf1003/touchad/internal/service/domain"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const (
	labBase   = "DC=lab,DC=touchad,DC=test"
	labAdmin  = "Administrator@lab.touchad.test"
	adminPass = "TouchAD-Lab-Admin1!" // 公开的靶场测试口令，仅用于隔离环境
	wsOU      = "OU=Workstations,OU=Corp," + labBase
)

type labKS struct {
	mu sync.Mutex
	k  map[int][]byte
}

func (l *labKS) Get(v int) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if k, ok := l.k[v]; ok {
		return append([]byte(nil), k...), nil
	}
	return nil, secret.ErrKeyNotFound
}

func (l *labKS) Put(v int, k []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.k == nil {
		l.k = map[int][]byte{}
	}
	l.k[v] = append([]byte(nil), k...)
	return nil
}

func requireLab(t *testing.T) {
	t.Helper()
	c, err := net.DialTimeout("tcp", "127.0.0.1:10636", 2*time.Second)
	if err != nil {
		if os.Getenv("TOUCHAD_REQUIRE_LAB") == "1" {
			t.Fatalf("靶场不可达：%v", err)
		}
		t.Skipf("靶场未启动（%v）；见 deploy/samba-ad/README.md", err)
	}
	c.Close()
}

func labCA(t *testing.T) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "ca.pem")
	out, err := exec.Command("docker", "compose", "-f", "../../../deploy/samba-ad/compose.yaml", "cp", "dc-strict:/etc/touchad-lab/tls/ca.pem", dst).CombinedOutput()
	if err != nil {
		t.Fatalf("取靶场 CA 失败：%v\n%s", err, out)
	}
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type lab struct {
	svc   *Service
	dir   *directory.Service
	db    *sqlite.DB
	rec   *audit.Recorder
	dom   *domain.Service
	in    domain.Input // 同一份域输入，删域后用来重新加入
	rev   *recRevoker
	domID string
	ca    string
}

func newLab(t *testing.T) *lab {
	t.Helper()
	requireLab(t)
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "lab.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	accesstest.EnableWrites(t, db)
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	g.SetConfirmer(&scopeConfirm{answer: true}) // 范围写入的两级确认：靶场里自动同意
	creds := credential.New(db, g, secret.NewVault(&labKS{}))
	dom := domain.New(db, g, creds, ldapx.NetDialer{})
	op := access.Local("lab")
	ctx := context.Background()
	cred, err := creds.Create(ctx, op, credential.CreateInput{Name: labAdmin, Username: labAdmin, Secret: secret.FromString(adminPass)})
	if err != nil {
		t.Fatal(err)
	}
	ca := labCA(t)
	// BaseDN 显式给出：域的 naming_contexts 只在域连接测试后才会记录，OU 规则的校验依赖它。
	in := domain.Input{Name: "lab", BaseDN: labBase, Servers: []domain.Server{{Host: "dc1.lab.touchad.test", Addr: "127.0.0.1"}}, Port: 10636,
		Transport: domain.TransportLDAPS, AuthType: domain.AuthSimple, CredentialID: cred.ID, TLSCAPEM: ca, ReadOnly: true}
	info, err := dom.Create(ctx, op, in)
	if err != nil {
		t.Fatal(err)
	}
	dir := directory.New(g, dom, time.Minute)
	t.Cleanup(dir.Close)
	dom.OnChange(dir.Forget)
	svc := New(db, g, dir)
	rev := &recRevoker{}
	svc.SetRevoker(rev)
	return &lab{svc: svc, dir: dir, db: db, rec: rec, dom: dom, in: in, rev: rev, domID: info.ID, ca: ca}
}

// admin 打开一条管理员 LDAPS 连接，用来在靶场里直接增删改计算机对象（测试夹具；被测的是服务的读取与同步）。
func (l *lab) admin(t *testing.T) *goldap.Conn {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(l.ca))
	c, err := goldap.DialURL("ldaps://127.0.0.1:10636", goldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: "dc1.lab.touchad.test", MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetTimeout(30 * time.Second)
	if err := c.Bind(labAdmin, adminPass); err != nil {
		t.Fatal(err)
	}
	return c
}

func addComputer(t *testing.T, c *goldap.Conn, name, osName string) string {
	t.Helper()
	dn := "CN=" + name + "," + wsOU
	r := goldap.NewAddRequest(dn, nil)
	r.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user", "computer"})
	r.Attribute("sAMAccountName", []string{name + "$"})
	r.Attribute("userAccountControl", []string{"4096"})
	r.Attribute("dNSHostName", []string{strings.ToLower(name) + ".lab.touchad.test"})
	if osName != "" {
		r.Attribute("operatingSystem", []string{osName})
	}
	if err := c.Add(r); err != nil {
		t.Fatalf("创建 %s：%v", dn, err)
	}
	return dn
}

func delComputer(c *goldap.Conn, dn string) { _ = c.Del(goldap.NewDelRequest(dn, nil)) }

func TestLabSyncAddModifyDelete(t *testing.T) {
	lb := newLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	ac := lb.admin(t)
	names := []string{"ASSETIT01", "ASSETIT02"}
	for _, n := range names { // 清理上一次失败遗留
		delComputer(ac, "CN="+n+","+wsOU)
	}
	t.Cleanup(func() {
		for _, n := range names {
			delComputer(ac, "CN="+n+","+wsOU)
		}
	})

	// 1. 首次同步 = 全量；靶场里原有的 WS01 / SRV01 / DC1 都在。
	r1, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Mode != "full" || r1.Added < 3 || r1.Partial {
		t.Fatalf("首次同步: %+v", r1)
	}
	for _, h := range []string{"WS01", "SRV01", "DC1"} {
		a := labAsset(t, lb, h)
		if a.Source != "ldap" || a.Directory == nil || a.Directory.State != "present" || a.ObjectGUID == "" || a.SID == "" || a.OU == "" || a.Probe != nil {
			t.Fatalf("%s: %+v", h, a)
		}
	}
	if dc := labAsset(t, lb, "DC1"); !dc.Directory.IsDC {
		t.Fatalf("DC1 应识别为域控: %+v", dc.Directory)
	}
	if got := labAsset(t, lb, "SRV01"); !strings.Contains(got.OU, "OU=Servers") || got.DomainName == "" {
		t.Fatalf("SRV01 的 OU/域: %+v", got)
	}

	// 2. 无变更的增量同步：什么都不变。
	r2, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Mode != "incremental" || r2.Added+r2.Updated+r2.MarkedDeleted+r2.Restored != 0 || r2.Total != r1.Total {
		t.Fatalf("无变更: %+v", r2)
	}

	// 3. 新增两个计算机对象 → 增量读到恰好这两个。
	dn1 := addComputer(t, ac, names[0], "Windows 11 Pro")
	addComputer(t, ac, names[1], "")
	r3, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r3.Mode != "incremental" || r3.Added != 2 || r3.Fetched < 2 || r3.Total != r1.Total+2 {
		t.Fatalf("新增: %+v", r3)
	}
	a1 := labAsset(t, lb, names[0])
	if a1.OS != "Windows 11 Pro" || a1.OU != wsOU || a1.FQDN != "assetit01.lab.touchad.test" || a1.FieldSources["os"].Source != "ldap" {
		t.Fatalf("新增对象字段: %+v", a1)
	}
	// 台账自己的信息先写上，稍后验证同步不会碰。
	if _, err := lb.svc.SetNote(ctx, op, a1.ID, "测试备注"); err != nil {
		t.Fatal(err)
	}
	if _, err := lb.svc.SetTags(ctx, op, a1.ID, []string{"集成测试"}); err != nil {
		t.Fatal(err)
	}
	if _, err := lb.svc.SetFavorite(ctx, op, a1.ID, true); err != nil {
		t.Fatal(err)
	}

	// 4. 修改属性 → 增量只更新这一个，且保留台账字段。
	mod := goldap.NewModifyRequest(dn1, nil)
	mod.Replace("operatingSystem", []string{"Windows 11 Enterprise"})
	mod.Replace("operatingSystemVersion", []string{"10.0 (26100)"})
	if err := ac.Modify(mod); err != nil {
		t.Fatal(err)
	}
	r4, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r4.Updated != 1 || r4.Added != 0 || r4.MarkedDeleted != 0 {
		t.Fatalf("修改: %+v", r4)
	}
	a1 = labAsset(t, lb, names[0])
	if a1.OS != "Windows 11 Enterprise" || a1.OSVersion != "10.0 (26100)" || a1.Note != "测试备注" || !a1.Favorite || len(a1.Tags) != 1 {
		t.Fatalf("修改后: %+v", a1)
	}
	if a1.Directory.USNChanged == "" || a1.Directory.WhenChanged == "" {
		t.Fatalf("应记录 uSNChanged / whenChanged: %+v", a1.Directory)
	}

	// 5. 移动到另一个 OU → 按 GUID 认出同一台设备（不重复）。
	newParent := "OU=Servers,OU=Corp," + labBase
	if err := ac.ModifyDN(goldap.NewModifyDNRequest(dn1, "CN="+names[0], true, newParent)); err != nil {
		t.Fatal(err)
	}
	r5, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	moved := labAsset(t, lb, names[0])
	if r5.Added != 0 || moved.ID != a1.ID || moved.OU != newParent || moved.Note != "测试备注" {
		t.Fatalf("移动: %+v / %+v", r5, moved)
	}
	dn1 = "CN=" + names[0] + "," + newParent

	// 6. 删除对象 → 资产保留并标记「目录中已删除」。
	delComputer(ac, dn1)
	r6, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r6.MarkedDeleted != 1 || r6.Total != r3.Total {
		t.Fatalf("删除: %+v", r6)
	}
	gone := labAsset(t, lb, names[0])
	if gone.Directory.State != "deleted" || gone.Directory.DeletedAt == "" || gone.Note != "测试备注" || !gone.Favorite {
		t.Fatalf("已删除对象应保留台账信息: %+v", gone)
	}
	if got := mustListLab(t, lb, Filter{DirState: "deleted", Query: "ASSETIT"}); len(got) != 1 {
		t.Fatalf("按目录状态筛选: %+v", got)
	}
	// 对象不会被反复标记。
	if r7, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil); err != nil || r7.MarkedDeleted != 0 {
		t.Fatalf("再同步: %+v %v", r7, err)
	}
	// 全量同步结果与增量一致。
	rf, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{Full: true}, nil)
	if err != nil || rf.Mode != "full" || rf.Added != 0 || rf.Updated != 0 || rf.MarkedDeleted != 0 {
		t.Fatalf("全量: %+v %v", rf, err)
	}

	// 7. 审计：每次同步判定 + 结果两段，且不含目录内容。
	recs, _, err := lb.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	var n int
	for _, r := range recs {
		if r.Action == access.ActAssetSync {
			n++
			if strings.Contains(string(r.Detail), "ASSETIT") {
				t.Fatalf("审计里不应出现设备名: %s", r.Detail)
			}
		}
	}
	if n < 14 {
		t.Fatalf("7 次同步应至少 14 条审计，得到 %d", n)
	}
	st, err := lb.svc.SyncStatus(ctx, op, lb.domID)
	if err != nil || !st.Synced || st.Server == "" {
		t.Fatalf("SyncStatus: %+v %v", st, err)
	}
	// 真实 Samba 域控必须给出 invocationId 身份，而不是退回 ds: 前缀（那样检测不到备份还原）。
	if state, err := lb.db.Assets().GetSyncState(ctx, store.DefaultProjectID, lb.domID); err != nil || !strings.HasPrefix(state.InvocationID, "invocation:") || state.MaxUSN <= 0 {
		t.Fatalf("同步状态应记 invocationId 身份与 highestCommittedUSN: %+v %v", state, err)
	}
	// 真实域控必须读得到域 SID：读不到时孤儿认领会静默全部跳过（fail-safe，但功能等于没生效），fake 测不到这一点。
	sp, err := lb.dir.SyncPoint(ctx, op, lb.domID)
	if err != nil || !strings.HasPrefix(sp.DomainSID, "S-1-5-21-") {
		t.Fatalf("SyncPoint 应给出真实域 SID: %+v %v", sp, err)
	}
	synced := 0
	for _, a := range mustListLab(t, lb, Filter{}) {
		if a.Source != "ldap" || a.Directory == nil || a.Directory.State != "present" {
			continue
		}
		synced++
		if !sameDomainSID(a.SID, sp.DomainSID) {
			t.Fatalf("同步到的资产 SID %q 应以域 SID %q 为前缀", a.SID, sp.DomainSID)
		}
	}
	if synced == 0 {
		t.Fatal("没有同步到任何目录资产")
	}
}

func labAsset(t *testing.T, lb *lab, host string) Asset {
	t.Helper()
	for _, a := range mustListLab(t, lb, Filter{Query: host}) {
		if strings.EqualFold(a.Hostname, host) {
			return a
		}
	}
	t.Fatalf("找不到资产 %s", host)
	return Asset{}
}

func mustListLab(t *testing.T, lb *lab, f Filter) []Asset {
	t.Helper()
	res, err := lb.svc.List(context.Background(), access.Local("lab"), ListRequest{Filter: f, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return res.Items
}

// 导出再导入：目录对象与手工设备混合，往返后台账字段一致，目录字段不被覆盖。
func TestLabExportImportRoundTrip(t *testing.T) {
	lb := newLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	if _, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := lb.svc.Create(ctx, op, ManualInput{Hostname: "laptop-ext", IP: "192.0.2.10", OS: "macOS", Tags: []string{"外部"}, Note: "=1+1"}); err != nil {
		t.Fatal(err)
	}
	ws := labAsset(t, lb, "WS01")
	if _, err := lb.svc.SetTags(ctx, op, ws.ID, []string{"财务", "重要"}); err != nil {
		t.Fatal(err)
	}
	var buf strings.Builder
	n, err := lb.svc.Export(ctx, op, ExportRequest{Format: "csv"}, &buf)
	if err != nil || n < 4 {
		t.Fatalf("Export: %d %v", n, err)
	}
	if !strings.Contains(buf.String(), "'=1+1") || strings.Contains(buf.String(), ",=1+1") {
		t.Fatalf("公式单元格应被转义:\n%s", buf.String())
	}
	pv, err := lb.svc.ImportPreview(ctx, op, []byte(buf.String()))
	if err != nil || pv.Invalid != 0 || pv.Update != 0 || pv.Create != 0 {
		t.Fatalf("导出的文件再预览应全部 unchanged: %+v %v", pv, err)
	}
	res, err := lb.svc.Import(ctx, op, []byte(buf.String()), ImportOptions{ExpectDigest: pv.Digest})
	if err != nil || res.Created+res.Updated != 0 {
		t.Fatalf("Import: %+v %v", res, err)
	}
	if got := labAsset(t, lb, "laptop-ext"); got.Note != "=1+1" || got.Source != "manual" {
		t.Fatalf("往返: %+v", got)
	}
}
