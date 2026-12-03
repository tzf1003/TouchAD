package remote

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/store"
)

// 复核前、复核后各撤销一次（§9.1 会话池）：调用方拿不到可用会话，这次拨号建成的会话全部关闭。
// 「复核后」指复核已通过、借出之前；此时 Hold 失效，Acquire 会重建一次，重建后的复核必须再次失败。
func TestRevokedAroundRecheckIsNotHandedOut(t *testing.T) {
	for _, when := range []string{"复核前", "复核后"} {
		t.Run(when, func(t *testing.T) {
			e := setup(t, nil)
			ctx := context.Background()
			k := Key{ProjectID: store.DefaultProjectID, AssetID: e.asset, Protocol: remote.ProtocolWinRM, Port: 5985, CredentialID: testCredID}
			authorized := true
			revoke := func() {
				authorized = false
				_ = e.st.Scopes().DeleteHostScope(ctx, store.DefaultProjectID, e.rule)
				e.svc.RevokeAssets(store.DefaultProjectID, []string{e.asset}, "测试：撤销授权")
			}
			var made []*fakeSession
			dial := func(context.Context) (remote.Session, error) {
				s := &fakeSession{}
				made = append(made, s)
				if when == "复核前" && len(made) == 1 {
					revoke() // 连接建成之后、复核之前
				}
				return s, nil
			}
			checks := 0
			check := func(context.Context) error {
				checks++
				if when == "复核后" && checks == 1 {
					revoke() // 本次复核通过之后、Hold 之前
					return nil
				}
				if !authorized {
					return errors.New("授权已变更")
				}
				return nil
			}
			_, release, _, err := e.svc.Acquire(ctx, k, "", "h", check, dial)
			if err == nil {
				release()
				t.Fatal("撤销后不得把会话交给调用方")
			}
			if len(made) == 0 {
				t.Fatal("测试应当至少拨号一次")
			}
			for i, s := range made {
				if !s.closed.Load() {
					t.Fatalf("第 %d 个建成的会话必须关闭", i+1)
				}
			}
		})
	}
}

// 池不在后台拨号（§9.1）：只有调用方的 Acquire 会拨号；清扫、回收与撤销都不触发拨号闭包。
func TestPoolNeverDialsWithoutCaller(t *testing.T) {
	e := setupIdle(t, nil, time.Millisecond)
	ctx := context.Background()
	k := Key{ProjectID: store.DefaultProjectID, AssetID: e.asset, Protocol: remote.ProtocolWinRM, Port: 5985, CredentialID: testCredID}
	dials := 0
	dial := func(context.Context) (remote.Session, error) { dials++; return &fakeSession{}, nil }
	_, release, _, err := e.svc.Acquire(ctx, k, "", "h", nil, dial)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if dials != 1 {
		t.Fatalf("一次 Acquire 只能拨号一次：dials=%d", dials)
	}
	e.svc.SweepOutOfScope(ctx)
	e.svc.RecycleKey(k, "测试：回收")
	e.svc.RevokeAssets(store.DefaultProjectID, []string{e.asset}, "测试：撤销")
	e.svc.SweepOutOfScope(ctx)
	if dials != 1 {
		t.Fatalf("清扫、回收与撤销不得后台拨号：dials=%d", dials)
	}
}
