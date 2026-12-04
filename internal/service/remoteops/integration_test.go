//go:build integration

package remoteops

// 门面对真实 OpenSSH 靶机（deploy/ssh-lab）的端到端：命令执行（输出、退出码、审计不含口令）、交互终端（输入、窗口大小、
// 远端退出、页面关闭、取消）、越界资产在任何连接之前被拒绝。靶场没起来时跳过；TOUCHAD_REQUIRE_LAB=1（CI）则失败。
// 台账与凭据的搭建与 sshconn 的靶场测试相同（不跨包共享测试替身）。

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
	"github.com/tzf1003/touchad/internal/service/sshconn"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

const (
	labUser = "touchad"
	labPass = "touchad-lab-pw" // deploy/ssh-lab/README.md 公开的实验账号
	labPort = 12222
	labHost = "ssh-lab.touchad.test"
	labIP   = "127.0.0.1"
)

// labResolver 把台账里的靶机主机名解析到本机端口映射的靶场，测试不触碰真实 DNS。
type labResolver struct{}

func (labResolver) LookupHost(context.Context, string) ([]string, error) {
	return []string{labIP}, nil
}

func (labResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, nil
}

// labConfirm 无人值守地同意所有确认框，并记下每一次弹出（TOFU 与高风险命令都经过这里）。
type labConfirm struct {
	mu   sync.Mutex
	reqs []access.ConfirmRequest
}

func (c *labConfirm) Confirm(_ context.Context, r access.ConfirmRequest) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reqs = append(c.reqs, r)
	return true, nil
}

func (c *labConfirm) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.reqs)
}

type labKeys struct{ keys map[int][]byte }

func (m *labKeys) Get(v int) ([]byte, error) {
	k, ok := m.keys[v]
	if !ok {
		return nil, secret.ErrKeyNotFound
	}
	return append([]byte(nil), k...), nil
}

func (m *labKeys) Put(v int, k []byte) error {
	if m.keys == nil {
		m.keys = map[int][]byte{}
	}
	m.keys[v] = append([]byte(nil), k...)
	return nil
}

type labEnv struct {
	svc   *Service
	conf  *labConfirm
	rec   *audit.Recorder
	asset string // 台账中指向靶场的资产
	cred  string // 口令凭据
}

// labSetup 搭建真实的台账、授权、凭据与 SSH 服务；allow 为假时资产不在授权清单内。
func labSetup(t *testing.T, allow bool) *labEnv {
	t.Helper()
	requireLab(t)
	ctx := context.Background()
	db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	accesstest.EnableWrites(t, db)
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	g.SetResolver(labResolver{})
	conf := &labConfirm{}
	g.SetConfirmer(conf)
	creds := credential.New(db, g, secret.NewVault(&labKeys{}))
	pw, err := creds.Create(ctx, actor, credential.CreateInput{Name: "lab-pw", Kind: credential.KindPassword, Username: labUser, Secret: secret.FromString(labPass)})
	if err != nil {
		t.Fatal(err)
	}
	asset := store.NewID()
	if err := db.Assets().Create(ctx, store.Asset{ID: asset, ProjectID: store.DefaultProjectID,
		Source: store.AssetSourceManual, Hostname: labHost, IP: labIP}); err != nil {
		t.Fatal(err)
	}
	if allow {
		if err := db.Scopes().CreateHostScope(ctx, store.HostScope{ID: store.NewID(), ProjectID: store.DefaultProjectID,
			Kind: store.ScopeKindAsset, Effect: store.ScopeAllow, AssetID: asset, CreatedBy: string(actor)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.DeviceConns().Put(ctx, store.DeviceConn{ProjectID: store.DefaultProjectID, AssetID: asset,
		Protocol: string(remote.ProtocolSSH), Port: labPort, UpdatedBy: "test", UpdatedAt: store.Now()}); err != nil {
		t.Fatal(err)
	}
	svc := New(db, g, nil, sshconn.New(db, g, creds, rsvc.New(g, rsvc.Deps{}, 0)))
	t.Cleanup(svc.Close)
	return &labEnv{svc: svc, conf: conf, rec: rec, asset: asset, cred: pw.ID}
}

func requireLab(t *testing.T) {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(labIP, strconv.Itoa(labPort)), 2*time.Second)
	if err != nil {
		if os.Getenv("TOUCHAD_REQUIRE_LAB") == "1" {
			t.Fatalf("SSH 靶机不可达：%v", err)
		}
		t.Skipf("SSH 靶机未启动（%v）；见 deploy/ssh-lab/README.md", err)
	}
	_ = c.Close()
}

// waitLab 轮询直到 cond 为真：终端在 OpenTerminal 内部挂上会话之后才接受输入与调整大小。
func waitLab(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("等待超时：%s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

type termResult struct {
	code int
	err  error
}

// openAsync 在后台打开终端，结束结果经 done 送回。
func openAsync(ctx context.Context, svc *Service, in TerminalInput, out io.Writer) <-chan termResult {
	done := make(chan termResult, 1)
	go func() {
		code, err := svc.OpenTerminal(ctx, actor, in, out)
		done <- termResult{code, err}
	}()
	return done
}

func awaitTerminal(t *testing.T, done <-chan termResult) termResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(30 * time.Second):
		t.Fatal("终端没有结束")
		return termResult{}
	}
}

func TestLabExecReturnsOutputAndExitCodeAndAuditsWithoutSecrets(t *testing.T) {
	e := labSetup(t, true)
	ctx := context.Background()
	var stdout, stderr bytes.Buffer
	code, err := e.svc.Exec(ctx, actor, ExecInput{AssetID: e.asset, CredentialID: e.cred, Line: "echo lab-ok; echo lab-err >&2; exit 3"}, &stdout, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if code != 3 || stdout.String() != "lab-ok\n" || stderr.String() != "lab-err\n" {
		t.Fatalf("exec = %d stdout %q stderr %q", code, stdout.String(), stderr.String())
	}
	recs, _, err := e.rec.List(ctx, store.AuditFilter{Action: access.ActRemoteExec}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) == 0 {
		t.Fatal("命令执行没有写审计")
	}
	for _, r := range recs {
		if strings.Contains(string(r.Detail), labPass) {
			t.Fatalf("审计记录含明文口令：%s", r.Detail)
		}
	}
}

func TestLabTerminalRunsCommandsResizesAndEndsWithRemoteExit(t *testing.T) {
	e := labSetup(t, true)
	var out lockedBuffer
	done := openAsync(context.Background(), e.svc, TerminalInput{SessionID: "lab-1", AssetID: e.asset, CredentialID: e.cred, Cols: 80, Rows: 24}, &out)

	waitLab(t, "终端接受输入", func() bool { return e.svc.WriteTerminal("lab-1", []byte("echo term-$((6*7))\n")) == nil })
	waitLab(t, "远端输出命令结果", func() bool { return strings.Contains(out.String(), "term-42") })
	if err := e.svc.ResizeTerminal("lab-1", 100, 30); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.WriteTerminal("lab-1", []byte("exit 7\n")); err != nil {
		t.Fatal(err)
	}
	// 远端 shell 自行退出：以远端退出码返回，不是错误。
	if r := awaitTerminal(t, done); r.err != nil || r.code != 7 {
		t.Fatalf("远端退出 = 码 %d 错误 %v，应为码 7 且无错误", r.code, r.err)
	}
	assertCode(t, e.svc.WriteTerminal("lab-1", []byte("x")), CodeTerminalNotFound)
}

func TestLabTerminalCloseFromPageIsNormalEnd(t *testing.T) {
	e := labSetup(t, true)
	var out lockedBuffer
	done := openAsync(context.Background(), e.svc, TerminalInput{SessionID: "lab-2", AssetID: e.asset, CredentialID: e.cred, Cols: 80, Rows: 24}, &out)

	waitLab(t, "终端已挂上会话", func() bool { return e.svc.ResizeTerminal("lab-2", 80, 24) == nil })
	if err := e.svc.CloseTerminal("lab-2"); err != nil {
		t.Fatal(err)
	}
	if r := awaitTerminal(t, done); r.err != nil {
		t.Fatalf("页面关闭应是正常结束，得到错误 %v", r.err)
	}
	assertCode(t, e.svc.ResizeTerminal("lab-2", 80, 24), CodeTerminalNotFound)
}

func TestLabTerminalCancelledContextIsNormalEnd(t *testing.T) {
	e := labSetup(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out lockedBuffer
	done := openAsync(ctx, e.svc, TerminalInput{SessionID: "lab-3", AssetID: e.asset, CredentialID: e.cred, Cols: 80, Rows: 24}, &out)

	waitLab(t, "终端已挂上会话", func() bool { return e.svc.ResizeTerminal("lab-3", 80, 24) == nil })
	cancel()
	if r := awaitTerminal(t, done); r.err != nil {
		t.Fatalf("调用方取消应是正常结束（与页面关闭一致），得到错误 %v", r.err)
	}
	assertCode(t, e.svc.WriteTerminal("lab-3", []byte("x")), CodeTerminalNotFound)
}

func TestLabOutOfScopeAssetIsRefusedBeforeAnyConnection(t *testing.T) {
	e := labSetup(t, false)
	ctx := context.Background()
	_, err := e.svc.Exec(ctx, actor, ExecInput{AssetID: e.asset, CredentialID: e.cred, Line: "id"}, io.Discard, io.Discard)
	assertCode(t, err, access.CodeOutOfScope)
	_, err = e.svc.OpenTerminal(ctx, actor, TerminalInput{SessionID: "lab-x", AssetID: e.asset, CredentialID: e.cred, Cols: 80, Rows: 24}, io.Discard)
	assertCode(t, err, access.CodeOutOfScope)
	if n := e.conf.count(); n != 0 {
		t.Fatalf("越界资产不应发起连接，但弹出了 %d 次确认框", n)
	}
	if n := e.denied(t, access.ActRemoteExec, e.asset) + e.denied(t, access.ActRemoteShell, e.asset); n != 2 {
		t.Fatalf("越界拒绝应各写一条拒绝审计：共 %d 条", n)
	}
}

// denied 数出目标为 assetID 的拒绝审计（与 service_test.go 的 env.denied 同义，这里挂在 labEnv 上）。
func (e *labEnv) denied(t *testing.T, action, assetID string) int {
	t.Helper()
	recs, _, err := e.rec.List(context.Background(), store.AuditFilter{Action: action, Result: store.ResultDenied}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		if r.TargetID == assetID {
			n++
		}
	}
	return n
}
