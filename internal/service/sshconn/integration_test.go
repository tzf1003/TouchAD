//go:build integration

package sshconn

// 服务层对真实 OpenSSH 靶机（deploy/ssh-lab）的端到端：设备授权 → 首次信任（TOFU）→ 连接执行 → 主机密钥变更阻断 → 显式替换。
// 靶场没起来时跳过；TOUCHAD_REQUIRE_LAB=1（CI）则失败。

import (
	"bytes"
	"context"
	"errors"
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
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const (
	labCompose = "../../../deploy/ssh-lab/compose.yaml"
	labUser    = "touchad"
	labPass    = "touchad-lab-pw"
	labPort    = 12222
	rotatePort = 12224 // ssh-rotate-svc：专供本包轮换主机密钥
)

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

type permit struct{}

func (permit) Authorized(context.Context, string, remote.Device) (bool, error) { return true, nil }

type labEnv struct {
	svc   *Service
	conf  *scriptedConfirm
	rec   *audit.Recorder
	st    store.Store
	pwID  string
	keyID string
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
	svc := New(db, g, creds, permit{})
	return &labEnv{svc: svc, conf: conf, rec: rec, st: db, pwID: pw.ID, keyID: key.ID}
}

func (e *labEnv) in(port int, cred string) ConnectInput {
	return ConnectInput{Target: Target{ProjectID: store.DefaultProjectID, Host: "127.0.0.1", Port: port}, CredentialID: cred}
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

func TestLabTOFUThenConnectWithPasswordAndKey(t *testing.T) {
	e := labSetup(t, labPort)
	ctx := context.Background()

	s, err := e.svc.Connect(ctx, op, e.in(labPort, e.pwID))
	if err != nil {
		t.Fatal(err)
	}
	if out, code := run(t, s, "echo tofu-ok; exit 3"); out != "tofu-ok" || code != 3 {
		t.Fatalf("exec = %q %d", out, code)
	}
	_ = s.Close()
	if len(e.conf.reqs) != 1 || !strings.Contains(strings.Join(e.conf.reqs[0].Targets, "\n"), "SHA256:") {
		t.Fatalf("首次连接应弹一次确认框并展示 SHA256 指纹：%+v", e.conf.reqs)
	}

	// 第二次（用私钥凭据）：已固定，不再弹框。
	s2, err := e.svc.Connect(ctx, op, e.in(labPort, e.keyID))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if out, _ := run(t, s2, "whoami"); out != labUser {
		t.Fatalf("whoami = %q", out)
	}
	if len(e.conf.reqs) != 1 {
		t.Fatalf("已固定的主机不应再弹确认框：%d", len(e.conf.reqs))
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
	_, err := e.svc.Connect(context.Background(), op, e.in(labPort, e.pwID))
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
	s, err := e.svc.Connect(ctx, op, e.in(rotatePort, e.pwID))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	before, _ := e.svc.ListKnownHosts(ctx, store.DefaultProjectID)

	compose(t, "exec", "-T", "ssh-rotate-svc", "rotate-hostkey.sh")
	prompts := len(e.conf.reqs)

	_, err = e.svc.Connect(ctx, op, e.in(rotatePort, e.pwID))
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
	info, err := e.svc.ReplaceHostKey(ctx, op, e.in(rotatePort, e.pwID))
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
	s2, err := e.svc.Connect(ctx, op, e.in(rotatePort, e.pwID))
	if err != nil {
		t.Fatal(err)
	}
	_ = s2.Close()
}

func TestLabDefaultAuthorizerDenies(t *testing.T) {
	e := labSetup(t, labPort)
	denied := New(e.st, e.svc.guard, e.svc.creds, nil)
	_, err := denied.Connect(context.Background(), op, e.in(labPort, e.pwID))
	if codeOf(err) != CodeDeviceNotAuthorized {
		t.Fatalf("未接入设备授权前应一律拒绝：%v", err)
	}
}
