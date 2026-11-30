package settings

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

func setup(t *testing.T) (*Service, *access.Guard, store.Store, *audit.Recorder) {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	return New(db, g), g, db, rec
}

var op = access.Local("tester")

func TestDefaultsAndSet(t *testing.T) {
	s, _, _, rec := setup(t)
	ctx := context.Background()
	v, err := s.Get(ctx, op, KeyTheme)
	if err != nil || string(v) != `"system"` {
		t.Fatalf("default = %s, %v", v, err)
	}
	if err := s.Set(ctx, op, KeyTheme, json.RawMessage(`"dark"`)); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Get(ctx, op, KeyTheme); string(v) != `"dark"` {
		t.Fatalf("got %s", v)
	}
	all, err := s.List(ctx, op)
	if err != nil || len(all) != len(Keys()) {
		t.Fatalf("list = %v, %v", all, err)
	}
	if rs, _, _ := rec.List(ctx, store.AuditFilter{Action: access.ActSettingsUpdate}, store.Page{Limit: 10}); len(rs) != 2 {
		t.Fatalf("设置修改应写两段审计, got %d", len(rs))
	}
}

// 全局只读不能经通用 Set 关闭（PR #50 评审）。
func TestCannotBypassReadOnlyThroughSet(t *testing.T) {
	s, g, st, _ := setup(t)
	ctx := context.Background()
	if err := g.SetReadOnly(ctx, op, true); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{access.SettingReadOnly, "anything.else"} {
		err := s.Set(ctx, op, k, json.RawMessage(`false`))
		if errs.Code(err) != errs.CodeSettingNotAllowed {
			t.Fatalf("%s: err = %v", k, err)
		}
		if _, err := s.Get(ctx, op, k); errs.Code(err) != errs.CodeSettingNotAllowed {
			t.Fatalf("%s: Get err = %v", k, err)
		}
	}
	raw, _ := st.Settings().Get(ctx, access.SettingReadOnly)
	if string(raw) != "true" {
		t.Fatalf("只读被改动: %s", raw)
	}
	// 只读开启时，白名单键的写入也被拒。
	if err := s.Set(ctx, op, KeyTheme, json.RawMessage(`"dark"`)); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("只读下应拒绝: %v", err)
	}
}

func TestValidation(t *testing.T) {
	s, _, _, _ := setup(t)
	ctx := context.Background()
	for k, v := range map[string]string{KeyTheme: `"purple"`, KeyDefaultTime: `0`, KeyDefaultTime + "x": `1`, KeyLogLevel: `3`} {
		if err := s.Set(ctx, op, k, json.RawMessage(v)); err == nil {
			t.Errorf("%s=%s 应被拒绝", k, v)
		}
	}
}
