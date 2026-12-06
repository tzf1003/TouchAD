package ipc

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/service/asset"
	"github.com/tzf1003/touchad/internal/service/deviceconn"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
	"github.com/tzf1003/touchad/internal/service/remoteops"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

// 只读模式下，IPC 层的写入必须把 Guard 的拒绝码（access.read_only）原样交给页面，而不是包成内部错误
// （#109 评审非阻塞项：SetAuthorized 只读透传；#26 PR-A3：设备连接配置的保存与删除同理）。
// 显式写入只读标志，读者不必猜新库的默认状态；被拒绝的写入不得在库里留下任何记录。
func TestReadOnlyWritesReturnReadOnlyCodeThroughIPC(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Security().Set(ctx, access.SettingReadOnly, []byte("true")); err != nil {
		t.Fatal(err)
	}
	if err := db.Assets().Create(ctx, store.Asset{ID: "a1", ProjectID: store.DefaultProjectID,
		Source: store.AssetSourceManual, Hostname: "ws01", IP: "10.1.1.1"}); err != nil {
		t.Fatal(err)
	}

	op := access.Local("tester")
	actor := func() access.Actor { return op }
	g := access.NewGuard(db, audit.New(db.Audit()), nil, nil)
	m := NewMapper(nil, func(s string) string { return s })

	svc := asset.New(db, g, nil)
	as := NewAssetService(m)
	AttachAssets(as, svc, nil, actor)
	// 预览属于读取，只读模式下允许；拿到的摘要用于提交，使拒绝只能来自 Guard 的写入判定。
	plan, err := svc.PreviewScope(ctx, op, asset.ScopeChange{Op: asset.OpAssetSet, AssetID: "a1", Authorized: true})
	if err != nil {
		t.Fatalf("只读下预览应允许: %v", err)
	}
	if _, err := as.SetAuthorized(ctx, "a1", true, plan.Digest); ipcErrCode(t, err) != "access.read_only" {
		t.Fatalf("AssetService.SetAuthorized 只读：期望 access.read_only，实际 %v", err)
	}
	batchPlan, err := as.AuthorizeBatchPreview(ctx, []string{"a1"}, true)
	if err != nil {
		t.Fatalf("只读下批量预览应允许: %v", err)
	}
	if _, err := as.SetAuthorizedBatch(ctx, []string{"a1"}, true, batchPlan.Digest); ipcErrCode(t, err) != "access.read_only" {
		t.Fatalf("AssetService.SetAuthorizedBatch 只读：期望 access.read_only，实际 %v", err)
	}
	rules, err := db.Scopes().ListHostScopes(ctx, store.DefaultProjectID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 0 {
		t.Fatalf("只读拒绝后不应写入范围规则，实际 %d 条", len(rules))
	}

	dc := NewDeviceConnService(m)
	AttachDeviceConn(dc, deviceconn.New(db, g, nil), actor)
	if _, err := dc.Save(ctx, DeviceConnDTO{AssetID: "a1", Protocol: "ssh", Port: 22}); ipcErrCode(t, err) != "access.read_only" {
		t.Fatalf("DeviceConnService.Save 只读：期望 access.read_only，实际 %v", err)
	}
	if err := dc.Delete(ctx, "a1"); ipcErrCode(t, err) != "access.read_only" {
		t.Fatalf("DeviceConnService.Delete 只读：期望 access.read_only，实际 %v", err)
	}
	if _, err := db.DeviceConns().Get(ctx, store.DefaultProjectID, "a1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("只读拒绝后不应写入连接配置，实际 err=%v", err)
	}
}

// roWinRM 记录所有到达目标机的远端调用；只读拒绝之后这些计数必须为零（#31 PR-2 的 "只读零远程连接" 门禁）。
type roWinRM struct{ calls int }

func (w *roWinRM) Exec(context.Context, access.Actor, rsvc.ExecRequest, io.Writer, io.Writer) (rsvc.ExecResult, error) {
	w.calls++
	return rsvc.ExecResult{}, nil
}

func (w *roWinRM) QueryArray(context.Context, access.Actor, rsvc.ExecRequest, int, any) error {
	w.calls++
	return nil
}

func (w *roWinRM) Mutate(context.Context, access.Actor, rsvc.WriteSpec) error {
	w.calls++
	return nil
}

// 远程写操作（结束进程、服务启停、修改启动类型）在只读模式下必须在任何远端连接之前拒绝，返回 access.read_only，
// 并且不触发任何 WinRM 调用（只读模式下零远程连接到达目标机）。
func TestReadOnlyRemoteWritesRefuseBeforeTargetContact(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Security().Set(ctx, access.SettingReadOnly, []byte("true")); err != nil {
		t.Fatal(err)
	}

	op := access.Local("tester")
	actor := func() access.Actor { return op }
	g := access.NewGuard(db, audit.New(db.Audit()), nil, nil)
	win := &roWinRM{}
	m := NewMapper(nil, func(s string) string { return s })
	ro := NewRemoteOpsService(m)
	AttachRemoteOps(ro, remoteops.New(db, g, win, nil), actor)

	cases := map[string]func() error{
		"KillProcess": func() error {
			_, err := ro.KillProcess(ctx, KillProcessDTO{AssetID: "a1", PID: 1234, Name: "notepad.exe", StartedAt: "2026-01-01T00:00:00.0000000Z"})
			return err
		},
		"ControlService": func() error {
			_, err := ro.ControlService(ctx, ControlServiceDTO{AssetID: "a1", Name: "Spooler", Action: "stop"})
			return err
		},
		"SetServiceStartType": func() error {
			_, err := ro.SetServiceStartType(ctx, SetServiceStartTypeDTO{AssetID: "a1", Name: "Spooler", StartType: "manual"})
			return err
		},
	}
	for name, call := range cases {
		if code := ipcErrCode(t, call()); code != "access.read_only" {
			t.Fatalf("RemoteOpsService.%s 只读：期望 access.read_only，实际 %q", name, code)
		}
	}
	if win.calls != 0 {
		t.Fatalf("只读模式下不得有任何 WinRM 调用到达目标机，实际 %d 次", win.calls)
	}
}

// ipcErrCode 取 IPC 返回的 AppError 错误码；不是 AppError（包括 nil）直接失败。
func ipcErrCode(t *testing.T, err error) string {
	t.Helper()
	var app *AppError
	if !errors.As(err, &app) {
		t.Fatalf("期望 *AppError，实际 %T: %v", err, err)
	}
	return app.Code
}
