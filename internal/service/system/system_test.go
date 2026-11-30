package system

import (
	"context"
	"errors"
	"testing"
)

type fakeEnv struct {
	dir string
	err error
}

func (f fakeEnv) Version() string          { return "1.2.3" }
func (f fakeEnv) OS() string               { return "windows" }
func (f fakeEnv) Arch() string             { return "amd64" }
func (f fakeEnv) Dev() bool                { return true }
func (f fakeEnv) DataDir() (string, error) { return f.dir, f.err }
func (f fakeEnv) Operator() string         { return "alice" }

func TestInfo(t *testing.T) {
	info, err := New(fakeEnv{dir: "/data"}).Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != "1.2.3" || info.DataDir != "/data" || info.Operator != "alice" || info.OS != "windows" || !info.Dev {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestInfoDataDirError(t *testing.T) {
	_, err := New(fakeEnv{err: errors.New("boom")}).Info(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestHealthAggregates(t *testing.T) {
	s := New(fakeEnv{})
	if r := s.Health(context.Background()); r.Status != "ok" || len(r.Components) != 0 {
		t.Fatalf("空检查应为 ok: %+v", r)
	}
	s.AddCheck(func(context.Context) Component { return Component{Name: "db", Status: "ok"} })
	s.AddCheck(func(context.Context) Component {
		return Component{Name: "keychain", Status: "unavailable", Detail: "x"}
	})
	r := s.Health(context.Background())
	if r.Status != "degraded" || len(r.Components) != 2 {
		t.Fatalf("任一组件不可用应为 degraded: %+v", r)
	}
}
