package domain

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

// outcomeFailRepo 在 fail 打开时让「结果」阶段的审计写入失败（判定阶段不受影响）。
type outcomeFailRepo struct {
	store.AuditRepo
	fail bool
}

func (r *outcomeFailRepo) AppendChained(ctx context.Context, build func(prev *store.AuditRecord) (store.AuditRecord, error)) (store.AuditRecord, error) {
	return r.AuditRepo.AppendChained(ctx, func(prev *store.AuditRecord) (store.AuditRecord, error) {
		rec, err := build(prev)
		if err == nil && r.fail && rec.Phase == store.PhaseOutcome {
			return store.AuditRecord{}, errors.New("disk full")
		}
		return rec, err
	})
}

type failStore struct {
	store.Store
	repo *outcomeFailRepo
}

func (f failStore) Audit() store.AuditRepo { return f.repo }

func setupAuditFail(t *testing.T) (*Service, *outcomeFailRepo, string) {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	repo := &outcomeFailRepo{AuditRepo: db.Audit()}
	st := failStore{Store: db, repo: repo}
	g := access.NewGuard(st, audit.New(repo), nil, nil)
	g.SetResolver(testResolver{})
	accesstest.EnableWrites(t, db)
	g.SetConfirmer(&scriptedConfirm{answer: true})
	svc := New(st, g, fakeCreds{}, &fakeDialer{})
	info, err := svc.Create(context.Background(), op, base())
	if err != nil {
		t.Fatal(err)
	}
	return svc, repo, info.ID
}

// 连接测试：结果有效但审计「结果」记录写不进去 → 结果带 AuditFailed，而不是只写日志。
func TestTestSurfacesAuditFailure(t *testing.T) {
	svc, repo, id := setupAuditFail(t)
	repo.fail = true
	res, err := svc.Test(context.Background(), op, id, nil)
	if err != nil {
		t.Fatalf("测试结果有效，不应返回错误: %v", err)
	}
	if !res.OK || !res.AuditFailed {
		t.Fatalf("应 OK 且标记审计缺口: %+v", res)
	}
	repo.fail = false
	if res, err = svc.Test(context.Background(), op, id, nil); err != nil || res.AuditFailed {
		t.Fatalf("审计正常时不应标记: %+v %v", res, err)
	}
}

// 目录连接：成功建立但结果记录写不进审计 → fail closed，返回可见错误且不交出连接。
func TestOpenFailsClosedOnAuditGap(t *testing.T) {
	svc, repo, id := setupAuditFail(t)
	repo.fail = true
	o, err := svc.Open(context.Background(), op, id)
	if err == nil || o.Conn != nil {
		t.Fatalf("应拒绝交出连接: %+v %v", o, err)
	}
	if c := errCode(err); c != CodeAuditIncomplete {
		t.Fatalf("code = %q err=%v", c, err)
	}
}
