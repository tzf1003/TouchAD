package app

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/tzf1003/touchad/internal/secret"
)

type testEnv struct{ dir string }

func (e testEnv) Version() string          { return "test" }
func (e testEnv) OS() string               { return "linux" }
func (e testEnv) Arch() string             { return "amd64" }
func (e testEnv) Dev() bool                { return true }
func (e testEnv) DataDir() (string, error) { return e.dir, nil }
func (e testEnv) Operator() string         { return "tester" }

type downKS struct{}

func (downKS) Get(int) ([]byte, error) { return nil, secret.ErrKeyUnavailable }
func (downKS) Put(int, []byte) error   { return secret.ErrKeyUnavailable }

// New 不得有任何 I/O（mygo generate 会运行到 App.Run 为止）。
func TestNewHasNoSideEffects(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	_ = New(testEnv{dir}, Deps{KeyStore: downKS{}}, slog.Default())
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("New 不应创建数据目录: %v", err)
	}
}

func TestStartOpensDBAndReportsKeystoreDegraded(t *testing.T) {
	dir := t.TempDir()
	a := New(testEnv{dir}, Deps{KeyStore: downKS{}}, slog.Default())
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := os.Stat(filepath.Join(dir, "touchad.db")); err != nil {
		t.Fatal(err)
	}
	if a.Operator != "local:tester" {
		t.Fatalf("operator = %q", a.Operator)
	}
	if a.Guard == nil || a.Credentials == nil || a.Settings == nil || a.Security == nil {
		t.Fatal("服务未装配")
	}
}

type fakeUI struct{ theme, lang string }

func (f *fakeUI) SetTheme(p string)    { f.theme = p }
func (f *fakeUI) SetLanguage(l string) { f.lang = l }

// 保存过的主题/语言在窗口打开之前就交给原生层；之后在设置里改动也实时同步。
func TestStartAppliesSavedUIPrefsAndFollowsChanges(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	ui1 := &fakeUI{}
	a1 := New(testEnv{dir}, Deps{KeyStore: downKS{}, UI: ui1}, slog.Default())
	if err := a1.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if ui1.theme != "" || ui1.lang != "" {
		t.Fatalf("首次运行没有保存值，不应推送: %+v", ui1)
	}
	if err := a1.Settings.Set(ctx, a1.Operator, "ui.theme", json.RawMessage(`"dark"`)); err != nil {
		t.Fatal(err)
	}
	if err := a1.Settings.Set(ctx, a1.Operator, "ui.language", json.RawMessage(`"en"`)); err != nil {
		t.Fatal(err)
	}
	if ui1.theme != "dark" || ui1.lang != "en" {
		t.Fatalf("设置后应实时同步: %+v", ui1)
	}
	a1.Close()

	ui2 := &fakeUI{}
	a2 := New(testEnv{dir}, Deps{KeyStore: downKS{}, UI: ui2}, slog.Default())
	if err := a2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer a2.Close()
	if ui2.theme != "dark" || ui2.lang != "en" {
		t.Fatalf("启动时应应用已保存偏好: %+v", ui2)
	}
}
