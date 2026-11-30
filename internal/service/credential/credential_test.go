package credential

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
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
		"类型":  {Name: "n", Username: "u", Kind: "ssh_key", Secret: secret.FromString("p")},
	} {
		if _, err := e.svc.Create(ctx, op, in); errs.Code(err) != errs.CodeInvalidArgument {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
