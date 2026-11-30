package security

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

type yes struct{}

func (yes) Confirm(context.Context, access.ConfirmRequest) (bool, error) { return true, nil }

func TestReadOnlyToggle(t *testing.T) {
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	g := access.NewGuard(db, audit.New(db.Audit()), nil, nil)
	s := New(g)
	ctx := context.Background()
	op := access.Local("tester")
	if ro, _ := s.ReadOnly(ctx); ro {
		t.Fatal("默认不应只读")
	}
	if err := s.SetReadOnly(ctx, op, true); err != nil {
		t.Fatal(err)
	}
	if ro, _ := s.ReadOnly(ctx); !ro {
		t.Fatal("应已只读")
	}
	if err := s.SetReadOnly(ctx, op, false); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("无确认器不能关闭: %v", err)
	}
	g.SetConfirmer(yes{})
	if err := s.SetReadOnly(ctx, op, false); err != nil {
		t.Fatal(err)
	}
	if ro, _ := s.ReadOnly(ctx); ro {
		t.Fatal("应已关闭")
	}
}
