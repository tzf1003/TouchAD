package asset

import (
	"context"
	"errors"
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// failingStore 让第 N 次目录台账写入（UpdateDirectory）失败，模拟同步写到一半出错。
// writes 是还能成功的写入次数；同步的写入既可能走 s.st.Assets()，也可能走 InTx 里的 tx，两条路都要拦住。
type failingStore struct {
	store.Store
	writes *int
}

func (f failingStore) Assets() store.AssetRepo {
	return failingAssets{AssetRepo: f.Store.Assets(), writes: f.writes}
}

func (f failingStore) InTx(ctx context.Context, fn func(tx store.Store) error) error {
	return f.Store.InTx(ctx, func(tx store.Store) error {
		return fn(failingStore{Store: tx, writes: f.writes})
	})
}

type failingAssets struct {
	store.AssetRepo
	writes *int
}

func (a failingAssets) UpdateDirectory(ctx context.Context, x store.Asset) error {
	if *a.writes <= 0 {
		return errors.New("注入的写入失败")
	}
	*a.writes--
	return a.AssetRepo.UpdateDirectory(ctx, x)
}

// §9.1：同步写到一半失败，已写入的那部分仍要在收尾时重算并断开会话；未写入的部分保持原状。
func TestSyncWriteFailureMidwayStillRecomputesAndRevokes(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e)
	e.openDomain(t)
	allow := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	if _, err := e.applyScope(allow, e.previewScope(t, allow).Digest); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"WS01", "WS02"} {
		if byHost(t, e, h).Authorization != store.AuthAuthorized {
			t.Fatalf("%s 应因 OU 放行而已授权", h)
		}
	}
	// 两台都移到未放行的 OU；同步只允许第一次目录写入成功，第二次失败。
	e.dir.put(e.computer("WS01", "aaaaaaaa-0000-0000-0000-000000000011", "OU=Quarantine,DC=corp,DC=example"))
	e.dir.put(e.computer("WS02", "aaaaaaaa-0000-0000-0000-000000000012", "OU=Quarantine,DC=corp,DC=example"))

	rv := &recRevoker{}
	budget := 1
	svc := New(failingStore{Store: e.db, writes: &budget}, e.svc.guard, e.dir)
	svc.now = e.svc.now
	svc.SetRevoker(rv)
	if _, err := svc.Sync(ctx(), local, e.dom.ID, SyncOptions{Full: true}, nil); err == nil {
		t.Fatal("注入的写入失败应使同步返回错误")
	}

	revoked, kept := 0, 0
	for _, h := range []string{"WS01", "WS02"} {
		a := byHost(t, e, h)
		if a.Authorization != store.AuthAuthorized {
			if !rv.has(a.ID) {
				t.Fatalf("%s 写入已提交并被取消授权，应通知断开会话", h)
			}
			revoked++
			continue
		}
		if rv.has(a.ID) {
			t.Fatalf("%s 仍然授权，不应被断开会话", h)
		}
		kept++
	}
	if revoked != 1 || kept != 1 {
		t.Fatalf("写入成功的一台应被取消授权、另一台保持授权，实际 取消 %d 台、保持 %d 台", revoked, kept)
	}
	assertMaterializedMatchesLive(t, e)
}
