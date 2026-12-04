//go:build integration

package sshconn

// 服务层对真实 OpenSSH 靶机（deploy/ssh-lab）的端到端：范围检查（资产须在授权清单内）→ 首次信任（TOFU）→ 连接执行 → 主机密钥变更阻断 → 显式替换。
// 靶场没起来时跳过；TOUCHAD_REQUIRE_LAB=1（CI）则失败。

import (
	"bytes"
	"context"
	"errors"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/protocol/sshx"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/deviceconn"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const (
	labCompose = "../../../deploy/ssh-lab/compose.yaml"
	labUser    = "touchad"
	labPass    = "touchad-lab-pw"
	labPort    = 12222
	rotatePort = 12224 // ssh-rotate-svc：专供本包轮换主机密钥
	labHost    = "ssh-lab.touchad.test"
	labIP      = "127.0.0.1"
)

// labResolver 把台账里的靶机主机名解析到本机端口映射的靶场，测试不触碰真实 DNS。
type labResolver struct{}

func (labResolver) LookupHost(context.Context, string) ([]string, error) {
	return []string{labIP}, nil
}

func (labResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, errors.New("测试中不解析 SRV")
}

func requireLab(t *testing.T, port int) {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		if os.Getenv("TOUCHAD_REQUIRE_LAB") == "1" {
			t.Fatalf("SSH 靶机不可达：%v", err)
		}
		t.Skipf("SSH 靶机未启动（%v）；见 deploy/ssh-lab/README.md", err)
	}
	_ = c.Close()
}

func compose(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", append([]string{"compose", "-f", labCompose}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
	return string(out)
}

type memKS struct{ keys map[int][]byte }

func (m *memKS) Get(v int) ([]byte, error) {
	k, ok := m.keys[v]
	if !ok {
		return nil, secret.ErrKeyNotFound
	}
	return append([]byte(nil), k...), nil
}
func (m *memKS) Put(v int, k []byte) error {
	if m.keys == nil {
		m.keys = map[int][]byte{}
	}
	m.keys[v] = append([]byte(nil), k...)
	return nil
}

type labEnv struct {
	svc   *Service
	conf  *scriptedConfirm
	rec   *audit.Recorder
	st    store.Store
	asset string // 台账中指向靶场的资产（已放行）
	pwID  string
	keyID string
}

// seedLabAsset 在台账登记一台指向靶场的手工资产；allow 为真时放行它。
func seedLabAsset(t *testing.T, st store.Store, host string, allow bool) string {
	t.Helper()
	ctx := context.Background()
	asset := store.NewID()
	if err := st.Assets().Create(ctx, store.Asset{ID: asset, ProjectID: store.DefaultProjectID,
		Source: store.AssetSourceManual, Hostname: host, IP: labIP}); err != nil {
		t.Fatal(err)
	}
	if allow {
		if err := st.Scopes().CreateHostScope(ctx, store.HostScope{ID: store.NewID(), ProjectID: store.DefaultProjectID,
			Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, AssetID: asset, CreatedBy: string(op)}); err != nil {
			t.Fatal(err)
		}
	}
	return asset
}

func labSetup(t *testing.T, port int) *labEnv {
	t.Helper()
	requireLab(t, port)
	ctx := context.Background()
	db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	g.SetResolver(labResolver{})
	accesstest.EnableWrites(t, db)
	conf := &scriptedConfirm{answer: true}
	g.SetConfirmer(conf)
	creds := credential.New(db, g, secret.NewVault(&memKS{}))
	pw, err := creds.Create(ctx, op, credential.CreateInput{Name: "ssh-pw", Kind: credential.KindPassword, Username: labUser, Secret: secret.FromString(labPass)})
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "id_ed25519")
	compose(t, "cp", "ssh-target:/etc/touchad-lab/id_ed25519", dst)
	pem, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	key, err := creds.Create(ctx, op, credential.CreateInput{Name: "ssh-key", Kind: credential.KindSSHKey, Username: labUser, Secret: secret.New(pem)})
	if err != nil {
		t.Fatal(err)
	}
	asset := seedLabAsset(t, db, labHost, true)
	setSSHPort(t, db, asset, port)
	return &labEnv{svc: New(db, g, creds, rsvc.New(g, rsvc.Deps{}, 0)), conf: conf, rec: rec, st: db,
		asset: asset, pwID: pw.ID, keyID: key.ID}
}

// in 构造指向靶场资产的连接请求；端口由 labSetup 写入的远程连接配置决定。
func (e *labEnv) in(cred string) ConnectInput {
	return ConnectInput{Target: Target{ProjectID: store.DefaultProjectID, AssetID: e.asset}, CredentialID: cred}
}

func run(t *testing.T, s remote.Session, line string) (string, int) {
	t.Helper()
	var out bytes.Buffer
	res, err := s.Exec(context.Background(), remote.Command{Line: line}, remote.Streams{Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out.String()), res.ExitCode
}

// hostTrustPrompts 只数主机密钥信任（TOFU）的确认框。SSH 命令本身也是高风险确认（每条一次），不能和它混在一起数。
func hostTrustPrompts(reqs []access.ConfirmRequest) []access.ConfirmRequest {
	var out []access.ConfirmRequest
	for _, r := range reqs {
		if r.Action == access.ActRemoteSSHHostKeyTrust {
			out = append(out, r)
		}
	}
	return out
}

func TestLabTOFUThenConnectWithPasswordAndKey(t *testing.T) {
	e := labSetup(t, labPort)
	ctx := context.Background()

	s, err := e.svc.Connect(ctx, op, e.in(e.pwID))
	if err != nil {
		t.Fatal(err)
	}
	if out, code := run(t, s, "echo tofu-ok; exit 3"); out != "tofu-ok" || code != 3 {
		t.Fatalf("exec = %q %d", out, code)
	}
	_ = s.Close()
	tofu := hostTrustPrompts(e.conf.reqs)
	if len(tofu) != 1 || !strings.Contains(strings.Join(tofu[0].Targets, "\n"), "SHA256:") {
		t.Fatalf("首次连接应弹一次主机密钥确认框并展示 SHA256 指纹：%+v", e.conf.reqs)
	}
	if n := len(e.conf.reqs) - len(tofu); n != 1 {
		t.Fatalf("一次命令执行应弹一次高风险确认（SSH 命令与 WinRM 一样每条确认）：%d", n)
	}

	// 第二次（用私钥凭据）：已固定，不再弹主机密钥确认框。
	s2, err := e.svc.Connect(ctx, op, e.in(e.keyID))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if out, _ := run(t, s2, "whoami"); out != labUser {
		t.Fatalf("whoami = %q", out)
	}
	if n := len(hostTrustPrompts(e.conf.reqs)); n != 1 {
		t.Fatalf("已固定的主机不应再弹主机密钥确认框：%d", n)
	}
	hosts, err := e.svc.ListKnownHosts(ctx, store.DefaultProjectID)
	if err != nil || len(hosts) != 1 || hosts[0].Port != labPort {
		t.Fatalf("known hosts = %+v %v", hosts, err)
	}
	// 与靶机上 ssh-keygen 算出的指纹一致。
	out := compose(t, "exec", "-T", "ssh-target", "ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub")
	if !strings.Contains(out, hosts[0].Fingerprint) {
		t.Fatalf("指纹与 OpenSSH 不一致：%s vs %s", hosts[0].Fingerprint, out)
	}

	// 审计里没有口令、私钥内容。
	rs, _, err := e.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		blob := string(r.Detail)
		if strings.Contains(blob, labPass) || strings.Contains(blob, "PRIVATE KEY") {
			t.Fatalf("审计泄露凭据：%+v", r)
		}
	}
}

func TestLabDeclinedTrustSendsNoCredentials(t *testing.T) {
	e := labSetup(t, labPort)
	e.conf.answer = false
	_, err := e.svc.Connect(context.Background(), op, e.in(e.pwID))
	if !errors.Is(err, access.ErrDenied) && codeOf(err) != sshx.CodeHostKeyRejected {
		t.Fatalf("操作员拒绝信任应中止连接：%v", err)
	}
	hosts, _ := e.svc.ListKnownHosts(context.Background(), store.DefaultProjectID)
	if len(hosts) != 0 {
		t.Fatalf("拒绝后不应保存主机密钥：%+v", hosts)
	}
}

func TestLabHostKeyChangeBlockedThenExplicitReplace(t *testing.T) {
	e := labSetup(t, rotatePort)
	ctx := context.Background()
	s, err := e.svc.Connect(ctx, op, e.in(e.pwID))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	before, _ := e.svc.ListKnownHosts(ctx, store.DefaultProjectID)

	compose(t, "exec", "-T", "ssh-rotate-svc", "rotate-hostkey.sh")
	prompts := len(e.conf.reqs)
	// 池里仍存活的会话在拨号时已核对过旧密钥，复用时不重新握手；空闲回收之后的新建连接才会撞上密钥变更。
	e.svc.pool.RecycleAll("测试：模拟空闲回收")

	_, err = e.svc.Connect(ctx, op, e.in(e.pwID))
	if codeOf(err) != sshx.CodeHostKeyChanged {
		t.Fatalf("更换主机密钥后必须阻断：%v", err)
	}
	if strings.Contains(err.Error(), labPass) {
		t.Fatal("错误信息泄露口令")
	}
	if len(e.conf.reqs) != prompts {
		t.Fatal("主机密钥变更不应走「再确认一次就放行」的路径")
	}
	cur, _ := e.svc.ListKnownHosts(ctx, store.DefaultProjectID)
	if cur[0].Fingerprint != before[0].Fingerprint {
		t.Fatal("阻断时不得改动已固定的指纹")
	}

	// 显式处置：高风险确认，展示新旧指纹，之后可以连接。
	e.svc.guard.SetClock(func() time.Time { return time.Now().Add(10 * time.Second) })
	info, err := e.svc.ReplaceHostKey(ctx, op, e.in(e.pwID))
	if err != nil {
		t.Fatal(err)
	}
	if info.Fingerprint == before[0].Fingerprint {
		t.Fatal("替换后指纹应为新的")
	}
	last := e.conf.reqs[len(e.conf.reqs)-1]
	if all := strings.Join(last.Targets, "\n"); !strings.Contains(all, before[0].Fingerprint) || !strings.Contains(all, info.Fingerprint) {
		t.Fatalf("替换确认框应同时展示新旧指纹：%q", all)
	}
	s2, err := e.svc.Connect(ctx, op, e.in(e.pwID))
	if err != nil {
		t.Fatal(err)
	}
	_ = s2.Close()
}

// 同一台靶场，但台账里这台资产没有放行：范围检查必须在拨号与首次信任确认之前拒绝。
func TestLabOutOfScopeNoContact(t *testing.T) {
	e := labSetup(t, labPort)
	outside := seedLabAsset(t, e.st, "outside.touchad.test", false)
	_, err := e.svc.Connect(context.Background(), op, ConnectInput{
		Target:       Target{ProjectID: store.DefaultProjectID, AssetID: outside},
		CredentialID: e.pwID,
	})
	if !errors.Is(err, access.ErrDenied) || denyCode(err) != access.CodeOutOfScope {
		t.Fatalf("不在授权清单内必须拒绝：%v", err)
	}
	if len(e.conf.reqs) != 0 {
		t.Fatalf("范围拒绝前不得弹出首次信任确认：%d", len(e.conf.reqs))
	}
	if hosts, _ := e.svc.ListKnownHosts(context.Background(), store.DefaultProjectID); len(hosts) != 0 {
		t.Fatalf("范围拒绝前不得写入主机密钥：%+v", hosts)
	}
}

// 资产在授权清单内、靶场也在线，但没有远程连接配置：必须以 remote.not_configured 拒绝，
// 拒绝前不弹首次信任确认、不写主机密钥，并留下审计（fail closed，#26 PR-A3）。
func TestLabUnconfiguredDeviceFailsClosed(t *testing.T) {
	e := labSetup(t, labPort)
	bare := seedLabAsset(t, e.st, "bare.touchad.test", true)
	_, err := e.svc.Connect(context.Background(), op, ConnectInput{
		Target:       Target{ProjectID: store.DefaultProjectID, AssetID: bare},
		CredentialID: e.pwID,
	})
	if codeOf(err) != deviceconn.CodeNotConfigured {
		t.Fatalf("未配置远程连接必须以 %s 拒绝：%v", deviceconn.CodeNotConfigured, err)
	}
	if len(e.conf.reqs) != 0 {
		t.Fatalf("未配置时不得弹出首次信任确认：%d", len(e.conf.reqs))
	}
	if hosts, _ := e.svc.ListKnownHosts(context.Background(), store.DefaultProjectID); len(hosts) != 0 {
		t.Fatalf("未配置时不得写入主机密钥：%+v", hosts)
	}
	recs, _, err := e.st.Audit().List(context.Background(), store.AuditFilter{}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.Action == access.ActRemoteSSHConnect && r.TargetID == bare {
			return
		}
	}
	t.Fatal("未配置的拒绝没有写审计")
}
