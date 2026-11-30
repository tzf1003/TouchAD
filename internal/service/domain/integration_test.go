//go:build integration

package domain

// 域服务对 deploy/samba-ad 靶场的端到端测试：真实 LDAPS / StartTLS 连接，经 Guard 与审计。
//
//	docker compose -f deploy/samba-ad/compose.yaml up -d --build --wait
//	go test -tags integration ./internal/service/domain/...
//
// 靶场没起来时跳过；TOUCHAD_REQUIRE_LAB=1（CI）则失败，防止静默没测。

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const labPass = "TouchAD-Lab-User1!" // 公开的靶场测试口令，仅用于隔离环境

type labKS struct {
	mu sync.Mutex
	k  map[int][]byte
}

func (l *labKS) Get(v int) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if k, ok := l.k[v]; ok {
		return append([]byte(nil), k...), nil // 拷贝：Vault 用完会清零它拿到的切片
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

type sinkRec struct{ stages []Stage }

func (s *sinkRec) Send(st Stage) error { s.stages = append(s.stages, st); return nil }

func requireLab(t *testing.T, port string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 2*time.Second)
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

type labEnv struct {
	svc   *Service
	creds *credential.Service
	rec   *audit.Recorder
	db    store.Store
}

func newLabEnv(t *testing.T) labEnv {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "lab.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	accesstest.EnableWrites(t, db)
	g.SetConfirmer(autoYes{})
	creds := credential.New(db, g, secret.NewVault(&labKS{}))
	return labEnv{New(db, g, creds, ldapx.NetDialer{}), creds, rec, db}
}

type autoYes struct{}

func (autoYes) Confirm(context.Context, access.ConfirmRequest) (bool, error) { return true, nil }

func TestLabDomainEndToEnd(t *testing.T) {
	requireLab(t, "10636")
	e := newLabEnv(t)
	ctx := context.Background()
	op := access.Local("lab")

	cred, err := e.creds.Create(ctx, op, credential.CreateInput{Name: "alice", Username: "alice@lab.touchad.test", Secret: secret.FromString(labPass)})
	if err != nil {
		t.Fatal(err)
	}
	info, err := e.svc.Create(ctx, op, Input{
		Name: "lab", Servers: []Server{{Host: "dc1.lab.touchad.test", Addr: "127.0.0.1"}}, Port: 10636,
		Transport: TransportLDAPS, AuthType: AuthSimple, CredentialID: cred.ID, TLSCAPEM: labCA(t), ReadOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	sink := &sinkRec{}
	res, err := e.svc.Test(ctx, op, info.ID, sink)
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || !res.Secure {
		t.Fatalf("真实 LDAPS 测试应成功: %+v", res)
	}
	if res.Discovery == nil || !strings.EqualFold(res.Discovery.BaseDN, "DC=lab,DC=touchad,DC=test") {
		t.Fatalf("发现结果不对: %+v", res.Discovery)
	}
	var stages []string
	for _, s := range sink.stages {
		stages = append(stages, s.Stage)
	}
	for _, want := range []string{"tcp", "tls", "bind", "rootdse"} {
		if !strings.Contains(strings.Join(stages, ","), want) {
			t.Errorf("缺少阶段 %s: %v", want, stages)
		}
	}

	got, err := e.svc.Get(ctx, op, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastTestStatus != "ok" || got.LastTestAt == nil {
		t.Fatalf("测试结果应落库: %+v", got)
	}

	// 审计：测试动作有决定+结果两条，共享 request_id，且任何记录里没有口令。
	recs, _, err := e.rec.List(ctx, store.AuditFilter{Action: string(access.ActDomainTest)}, store.Page{Limit: 50})
	if err != nil || len(recs) != 2 {
		t.Fatalf("应有 2 条 domain.test 审计，得到 %d，err=%v", len(recs), err)
	}
	if recs[0].RequestID != recs[1].RequestID || recs[0].RequestID == "" {
		t.Fatalf("决定与结果应共享 request_id: %q %q", recs[0].RequestID, recs[1].RequestID)
	}
	all, _, _ := e.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 500})
	for _, r := range all {
		if strings.Contains(string(r.Detail), labPass) {
			t.Fatalf("审计里出现了口令明文: %s", r.Detail)
		}
	}
	if v, err := e.rec.Verify(ctx); err != nil || !v.OK {
		t.Fatalf("哈希链应完好: %+v %v", v, err)
	}
}

// 宽松靶场（接受明文简单绑定）：默认配置下客户端自己拒绝，且审计记录为被拒绝而不是网络错误。
func TestLabPlaintextBindRefusedByDefault(t *testing.T) {
	requireLab(t, "11389")
	e := newLabEnv(t)
	ctx := context.Background()
	op := access.Local("lab")
	cred, err := e.creds.Create(ctx, op, credential.CreateInput{Name: "alice", Username: "alice@lab.touchad.test", Secret: secret.FromString(labPass)})
	if err != nil {
		t.Fatal(err)
	}
	in := Input{
		Name: "plain", Servers: []Server{{Host: "dc1.lab.touchad.test", Addr: "127.0.0.1"}}, Port: 11389,
		Transport: TransportLDAP, AuthType: AuthSimple, CredentialID: cred.ID, ReadOnly: true,
	}
	res, err := e.svc.TestDraft(ctx, op, in, &sinkRec{})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Error == nil || res.Error.Code != access.CodePlaintextRefused {
		t.Fatalf("明文绑定应被客户端拒绝: %+v", res)
	}
	denied, _, _ := e.rec.List(ctx, store.AuditFilter{Result: store.ResultDenied}, store.Page{Limit: 10})
	if len(denied) == 0 {
		t.Fatal("拒绝应进审计")
	}
}

// 证书固定的端到端：不导入 CA，对靶场 LDAPS 取指纹 → 原生确认（自动确认）→ 固定 → 测试通过；
// 取消固定后同一配置因不受信任的颁发者失败；固定带两段式审计。
func TestLabPinCertificateEndToEnd(t *testing.T) {
	requireLab(t, "10636")
	e := newLabEnv(t)
	ctx := context.Background()
	op := access.Local("lab")
	cred, err := e.creds.Create(ctx, op, credential.CreateInput{Name: "alice", Username: "alice@lab.touchad.test", Secret: secret.FromString(labPass)})
	if err != nil {
		t.Fatal(err)
	}
	info, err := e.svc.Create(ctx, op, Input{
		Name: "lab-pin", Servers: []Server{{Host: "dc1.lab.touchad.test", Addr: "127.0.0.1"}}, Port: 10636,
		Transport: TransportLDAPS, AuthType: AuthSimple, CredentialID: cred.ID, ReadOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := e.svc.Test(ctx, op, info.ID, nil); err != nil || res.OK {
		t.Fatalf("没有 CA 也没有 pin：应因颁发者不受信任而失败: %+v %v", res, err)
	}
	pinned, err := e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.touchad.test", PinReplace)
	if err != nil {
		t.Fatal(err)
	}
	if len(pinned.TLSPins) != 1 || len(pinned.TLSPins[0].SPKISHA256) != 64 {
		t.Fatalf("pin 未写入: %+v", pinned.TLSPins)
	}
	res, err := e.svc.Test(ctx, op, info.ID, nil)
	if err != nil || !res.OK {
		t.Fatalf("固定后应连接成功: %+v %v", res, err)
	}
	recs, _, err := e.rec.List(ctx, store.AuditFilter{Action: string(access.ActDomainTLSPin)}, store.Page{Limit: 10})
	if err != nil || len(recs) != 2 {
		t.Fatalf("应有判定+结果两条 domain.tls_pin 审计: %d %v", len(recs), err)
	}
	if _, err := e.svc.UnpinCertificate(ctx, op, info.ID, "dc1.lab.touchad.test", ""); err != nil {
		t.Fatal(err)
	}
	if res, _ := e.svc.Test(ctx, op, info.ID, nil); res.OK {
		t.Fatalf("移除 pin 后应回到普通校验并失败")
	}
}
