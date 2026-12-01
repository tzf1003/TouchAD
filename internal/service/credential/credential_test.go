package credential

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"golang.org/x/crypto/ssh"

	"github.com/tzf1003/touchad/internal/protocol/sshx"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

type memKS struct {
	keys map[int][]byte
	down bool
}

func (m *memKS) Get(v int) ([]byte, error) {
	if m.down {
		return nil, secret.ErrKeyUnavailable
	}
	k, ok := m.keys[v]
	if !ok {
		return nil, secret.ErrKeyNotFound
	}
	return append([]byte(nil), k...), nil
}
func (m *memKS) Put(v int, k []byte) error {
	if m.down {
		return secret.ErrKeyUnavailable
	}
	if m.keys == nil {
		m.keys = map[int][]byte{}
	}
	m.keys[v] = append([]byte(nil), k...)
	return nil
}

type env struct {
	svc  *Service
	st   store.Store
	rec  *audit.Recorder
	ks   *memKS
	path string
}

func setup(t *testing.T) env {
	t.Helper()
	path := filepath.Join(t.TempDir(), "t.db")
	db, err := sqlite.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	ks := &memKS{}
	accesstest.EnableWrites(t, db)
	return env{New(db, access.NewGuard(db, rec, nil, nil), secret.NewVault(ks)), db, rec, ks, path}
}

var op = access.Local("tester")

func TestCreateListResolve(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	info, err := e.svc.Create(ctx, op, CreateInput{Name: "lab admin", Username: "Administrator", Realm: "LAB.TEST", Secret: secret.FromString("P@ssw0rd-Unique-9f3")})
	if err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.List(ctx, op)
	if err != nil || len(list) != 1 || list[0].ID != info.ID {
		t.Fatalf("list = %+v, %v", list, err)
	}
	r, err := e.svc.Resolve(ctx, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if string(r.Secret.Reveal()) != "P@ssw0rd-Unique-9f3" {
		t.Fatal("round trip 失败")
	}
	r.Secret.Zero()
}

// 落盘（含 WAL）与审计里都不得出现明文口令。
func TestNoPlaintextOnDiskOrAudit(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	const pw = "Zx9-very-unique-plaintext-marker"
	if _, err := e.svc.Create(ctx, op, CreateInput{Name: "c", Username: "u", Secret: secret.FromString(pw)}); err != nil {
		t.Fatal(err)
	}
	rs, _, err := e.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 100})
	if err != nil || len(rs) == 0 {
		t.Fatalf("audit = %v, %v", rs, err)
	}
	for _, r := range rs {
		if strings.Contains(string(r.Detail), pw) {
			t.Fatalf("审计出现明文: %s", r.Detail)
		}
	}
	// 关闭前先把 WAL 内容也纳入检查：直接读文件。
	for _, suffix := range []string{"", "-wal", "-shm"} {
		b, err := os.ReadFile(e.path + suffix)
		if err != nil {
			continue
		}
		if bytes.Contains(b, []byte(pw)) {
			t.Fatalf("数据库文件 %q 含明文口令", e.path+suffix)
		}
	}
}

func TestKeystoreUnavailableRefusesToSave(t *testing.T) {
	e := setup(t)
	e.ks.down = true
	_, err := e.svc.Create(context.Background(), op, CreateInput{Name: "c", Username: "u", Secret: secret.FromString("pw")})
	if errs.Code(err) != errs.CodeKeystoreUnavailable {
		t.Fatalf("err = %v", err)
	}
	cs, _ := e.st.Credentials().List(context.Background(), store.DefaultProjectID)
	if len(cs) != 0 {
		t.Fatal("钥匙串不可用时不得落库")
	}
}

func TestResolveDetectsMovedCiphertext(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	a, _ := e.svc.Create(ctx, op, CreateInput{Name: "a", Username: "u", Secret: secret.FromString("pa")})
	b, _ := e.svc.Create(ctx, op, CreateInput{Name: "b", Username: "u", Secret: secret.FromString("pb")})
	ca, _ := e.st.Credentials().Get(ctx, a.ID)
	cb, _ := e.st.Credentials().Get(ctx, b.ID)
	cb.Ciphertext, cb.Nonce = ca.Ciphertext, ca.Nonce // 把 a 的密文挪到 b
	if err := e.st.Credentials().Update(ctx, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Resolve(ctx, b.ID); errs.Code(err) != "credential.decrypt_failed" {
		t.Fatalf("aad 应使挪用失败: %v", err)
	}
}

func TestUpdateRotateAndDuplicate(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	a, _ := e.svc.Create(ctx, op, CreateInput{Name: "a", Username: "u", Secret: secret.FromString("old")})
	if _, err := e.svc.Create(ctx, op, CreateInput{Name: "a", Username: "u", Secret: secret.FromString("x")}); errs.Code(err) != errs.CodeConflict {
		t.Fatalf("重名应冲突: %v", err)
	}
	ns := secret.FromString("new")
	if _, err := e.svc.Update(ctx, op, a.ID, UpdateInput{Secret: &ns}); err != nil {
		t.Fatal(err)
	}
	r, _ := e.svc.Resolve(ctx, a.ID)
	if string(r.Secret.Reveal()) != "new" {
		t.Fatal("口令未轮换")
	}
	// 审计只记「改了 secret」。
	rs, _, _ := e.rec.List(ctx, store.AuditFilter{Action: access.ActCredentialUpdate}, store.Page{Limit: 10})
	for _, x := range rs {
		if strings.Contains(string(x.Detail), "new") && !strings.Contains(string(x.Detail), "secret") {
			t.Fatalf("detail = %s", x.Detail)
		}
	}
}

func TestDeleteInUseAndReadOnly(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	a, _ := e.svc.Create(ctx, op, CreateInput{Name: "a", Username: "u", Secret: secret.FromString("p")})
	now := store.Now()
	d := store.Domain{ID: store.NewID(), ProjectID: store.DefaultProjectID, Name: "d", DNSName: "d.test", BaseDN: "DC=d,DC=test", Servers: []store.Server{{Host: "dc"}},
		Port: 636, Transport: "ldaps", AuthType: "simple", CredentialID: a.ID, TimeoutSec: 10, CreatedAt: now, UpdatedAt: now}
	if err := e.st.Domains().Create(ctx, d); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(ctx, op, a.ID); errs.Code(err) != errs.CodeCredentialInUse {
		t.Fatalf("被引用时应拒绝: %v", err)
	}
	if err := e.st.Domains().Delete(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	// 只读模式下写操作被拒且已审计。
	g := access.NewGuard(e.st, e.rec, nil, nil)
	if err := g.SetReadOnly(ctx, op, true); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(ctx, op, a.ID); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("只读下应拒绝: %v", err)
	}
	if _, err := e.svc.Create(ctx, op, CreateInput{Name: "z", Username: "u", Secret: secret.FromString("p")}); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("只读下应拒绝: %v", err)
	}
	if v, _ := e.rec.Verify(ctx); !v.OK {
		t.Fatalf("verify = %+v", v)
	}
}

func TestValidation(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	for name, in := range map[string]CreateInput{
		"空名称": {Name: " ", Username: "u", Secret: secret.FromString("p")},
		"空用户": {Name: "n", Username: "", Secret: secret.FromString("p")},
		"空口令": {Name: "n", Username: "u"},
		"类型":  {Name: "n", Username: "u", Kind: "kerberos_keytab", Secret: secret.FromString("p")},
	} {
		if _, err := e.svc.Create(ctx, op, in); errs.Code(err) != errs.CodeInvalidArgument {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func testPEM(t *testing.T, pass string) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blk *pem.Block
	if pass == "" {
		blk, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		blk, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(pass))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(blk)
}

// SSH 私钥：创建时校验、加密落盘、Resolve 得到信封；私钥与口令不进审计与数据库明文。
func TestSSHKeyCredential(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	const pass = "key-passphrase-marker-77"
	pemBytes := testPEM(t, pass)
	body := pemBytes[bytes.Index(pemBytes, []byte("\n"))+1 : len(pemBytes)-40] // 取私钥正文片段作明文标记

	info, err := e.svc.Create(ctx, op, CreateInput{Name: "k", Kind: KindSSHKey, Username: "root", Secret: secret.New(pemBytes), Passphrase: secret.FromString(pass)})
	if err != nil {
		t.Fatal(err)
	}
	if info.Kind != KindSSHKey {
		t.Fatalf("kind = %q", info.Kind)
	}
	r, err := e.svc.Resolve(ctx, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Secret.Zero()
	if err := sshx.ValidatePrivateKey(r.Secret); err != nil {
		t.Fatalf("Resolve 应返回可用的信封：%v", err)
	}
	if _, err := sshx.PublicKeyFingerprint(r.Secret); err != nil {
		t.Fatal(err)
	}

	rs, _, _ := e.rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 100})
	for _, rec := range rs {
		if strings.Contains(string(rec.Detail), pass) || bytes.Contains(rec.Detail, body[:40]) {
			t.Fatalf("审计出现私钥或口令：%s", rec.Detail)
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		b, err := os.ReadFile(e.path + suffix)
		if err != nil {
			continue
		}
		if bytes.Contains(b, []byte(pass)) || bytes.Contains(b, body[:40]) {
			t.Fatalf("数据库文件 %q 含明文私钥或口令", e.path+suffix)
		}
	}
}

func TestSSHKeyCredentialRejectsBadInput(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	junk := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-key-SECRETMARK\n-----END OPENSSH PRIVATE KEY-----\n")
	_, err := e.svc.Create(ctx, op, CreateInput{Name: "bad", Kind: KindSSHKey, Username: "u", Secret: secret.New(junk)})
	if err == nil {
		t.Fatal("无法解析的私钥必须被拒绝")
	}
	if strings.Contains(err.Error(), "SECRETMARK") {
		t.Fatalf("错误信息里不得带私钥内容：%v", err)
	}
	// 加密私钥缺口令。
	_, err = e.svc.Create(ctx, op, CreateInput{Name: "enc", Kind: KindSSHKey, Username: "u", Secret: secret.New(testPEM(t, "pw"))})
	if err == nil {
		t.Fatal("加密私钥缺口令必须被拒绝")
	}
	// 口令错误。
	_, err = e.svc.Create(ctx, op, CreateInput{Name: "enc2", Kind: KindSSHKey, Username: "u", Secret: secret.New(testPEM(t, "pw")), Passphrase: secret.FromString("wrong")})
	if err == nil {
		t.Fatal("口令错误必须被拒绝")
	}
	if list, _ := e.svc.List(ctx, op); len(list) != 0 {
		t.Fatalf("失败的创建不得留下记录：%v", list)
	}
}

// 轮换 ssh_key 时重新打包；Update 不带口令即视为无口令。
func TestSSHKeyCredentialRotate(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	info, err := e.svc.Create(ctx, op, CreateInput{Name: "k", Kind: KindSSHKey, Username: "root", Secret: secret.New(testPEM(t, ""))})
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := e.svc.Resolve(ctx, info.ID)
	fp1, _ := sshx.PublicKeyFingerprint(r1.Secret)
	r1.Secret.Zero()
	next := secret.New(testPEM(t, ""))
	if _, err := e.svc.Update(ctx, op, info.ID, UpdateInput{Secret: &next}); err != nil {
		t.Fatal(err)
	}
	r2, _ := e.svc.Resolve(ctx, info.ID)
	defer r2.Secret.Zero()
	fp2, err := sshx.PublicKeyFingerprint(r2.Secret)
	if err != nil || fp1 == fp2 {
		t.Fatalf("轮换后应是新私钥：%v %q %q", err, fp1, fp2)
	}
}
