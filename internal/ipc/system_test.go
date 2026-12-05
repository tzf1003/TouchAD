package ipc

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/service/system"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

type stubConfirm struct {
	answer bool
	calls  int
}

func (c *stubConfirm) Confirm(context.Context, access.ConfirmRequest) (bool, error) {
	c.calls++
	return c.answer, nil
}

func attachSystemForTest(t *testing.T, answer bool) (*SystemService, *stubConfirm, *[]string) {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	g := access.NewGuard(db, audit.New(db.Audit()), nil, nil)
	conf := &stubConfirm{answer: answer}
	g.SetConfirmer(conf)
	var opened []string
	svc := system.New(nil, g, func(u string) error {
		opened = append(opened, u)
		return nil
	})
	s := NewSystemService(NewMapper(nil, func(v string) string { return v }))
	AttachSystem(s, svc, func() access.Actor { return access.Local("tester") })
	return s, conf, &opened
}

func TestSystemNotReadyBeforeAttach(t *testing.T) {
	s := NewSystemService(NewMapper(nil, nil))
	if _, err := s.Info(context.Background()); !errors.Is(err, ErrNotReady) {
		t.Fatalf("装配前应返回 ErrNotReady: %v", err)
	}
	if _, err := s.Health(context.Background()); !errors.Is(err, ErrNotReady) {
		t.Fatalf("装配前应返回 ErrNotReady: %v", err)
	}
	if err := s.OpenExternal(context.Background(), "https://example.com/"); !errors.Is(err, ErrNotReady) {
		t.Fatalf("装配前 OpenExternal 应返回 ErrNotReady: %v", err)
	}
}

// 绑定类型的导出方法即页面可调用的全部接口，必须与文档化清单一致，避免装配入口等被意外暴露。
func TestSystemServiceExportedSurface(t *testing.T) {
	typ := reflect.TypeOf(&SystemService{})
	var got []string
	for i := 0; i < typ.NumMethod(); i++ {
		got = append(got, typ.Method(i).Name)
	}
	want := []string{"Health", "Info", "OpenExternal"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("导出方法 %v，期望 %v", got, want)
	}
}

func TestOpenExternalRejectsNonHTTP(t *testing.T) {
	s, conf, opened := attachSystemForTest(t, true)
	for _, u := range []string{"file:///etc/passwd", "javascript:alert(1)", "mygo://localhost/", "ms-msdt:/x", ""} {
		err := s.OpenExternal(context.Background(), u)
		if ipcErrCode(t, err) != system.CodeExternalURLInvalid {
			t.Fatalf("%q 应返回 %s，实际 %v", u, system.CodeExternalURLInvalid, err)
		}
	}
	if conf.calls != 0 || len(*opened) != 0 {
		t.Fatalf("非法地址不得触发确认或打开: conf=%d opened=%v", conf.calls, *opened)
	}
}

func TestOpenExternalUsesNativeConfirmThroughIPC(t *testing.T) {
	sDecline, confDecline, openedDecline := attachSystemForTest(t, false)
	if err := sDecline.OpenExternal(context.Background(), "https://example.com/a"); ipcErrCode(t, err) != "access.confirm_declined" {
		t.Fatalf("拒绝确认应返回 access.confirm_declined，实际 %v", err)
	}
	if confDecline.calls != 1 || len(*openedDecline) != 0 {
		t.Fatalf("拒绝确认后不应打开链接: conf=%d opened=%v", confDecline.calls, *openedDecline)
	}

	sAllow, confAllow, openedAllow := attachSystemForTest(t, true)
	if err := sAllow.OpenExternal(context.Background(), "https://example.com/b"); err != nil {
		t.Fatalf("确认后应打开成功: %v", err)
	}
	if confAllow.calls != 1 || len(*openedAllow) != 1 || (*openedAllow)[0] != "https://example.com/b" {
		t.Fatalf("确认后打开记录不符: conf=%d opened=%v", confAllow.calls, *openedAllow)
	}
}
