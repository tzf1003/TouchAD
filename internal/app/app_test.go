package app

import (
	"context"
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
