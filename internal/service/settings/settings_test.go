package settings

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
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
	accesstest.EnableWrites(t, db)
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
	// 仓储层也是：通用设置仓储根本读写不了这个键。
	if err := st.Settings().Set(ctx, access.SettingReadOnly, json.RawMessage(`false`)); !errors.Is(err, store.ErrReservedKey) {
		t.Fatalf("通用仓储写安全开关应被拒绝: %v", err)
	}
	raw, _ := st.Security().Get(ctx, access.SettingReadOnly)
	if string(raw) != "true" {
		t.Fatalf("只读被改动: %s", raw)
	}
	// 白名单只含界面偏好：全局只读下仍可切换主题（照样写审计），不必先开写模式。
	if err := s.Set(ctx, op, KeyTheme, json.RawMessage(`"dark"`)); err != nil {
		t.Fatalf("只读下界面偏好应可写: %v", err)
	}
}

// 证书 pin 不能经通用 Set 写入：pin 只有 DomainService.PinCertificate（Go 侧取指纹 + 原生确认）一条路（#60）。
func TestCannotWritePinsThroughSet(t *testing.T) {
	s, _, _, _ := setup(t)
	for _, k := range []string{"domains.tls_pins", "tls.pins", "domain.tls_pin", "sec.tls_pins"} {
		err := s.Set(context.Background(), op, k, json.RawMessage(`[]`))
		if errs.Code(err) != errs.CodeSettingNotAllowed {
			t.Fatalf("%s: err = %v", k, err)
		}
	}
}

func TestValidation(t *testing.T) {
	s, _, _, _ := setup(t)
	ctx := context.Background()
	for k, v := range map[string]string{KeyTheme: `"purple"`, KeySessionTimeout: `-1`, KeySessionTimeout + "x": `1`, KeyLanguage: `3`} {
		if err := s.Set(ctx, op, k, json.RawMessage(v)); err == nil {
			t.Errorf("%s=%s 应被拒绝", k, v)
		}
	}
}

// 写入成功后才通知（原生窗口外观随之同步）；失败的写入不通知。
func TestSetNotifiesOnlyAfterSuccessfulWrite(t *testing.T) {
	s, _, _, _ := setup(t)
	ctx := context.Background()
	type ev struct{ key, val string }
	var got []ev
	s.SetNotify(func(key string, value json.RawMessage) { got = append(got, ev{key, string(value)}) })
	if err := s.Set(ctx, op, KeyTheme, json.RawMessage(`"dark"`)); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(ctx, op, KeyTheme, json.RawMessage(`"sepia"`)); err == nil {
		t.Fatal("非法取值应被拒绝")
	}
	if err := s.Set(ctx, op, "not.allowed", json.RawMessage(`1`)); err == nil {
		t.Fatal("白名单外应被拒绝")
	}
	if len(got) != 1 || got[0] != (ev{KeyTheme, `"dark"`}) {
		t.Fatalf("通知 = %v", got)
	}
}
