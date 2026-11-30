package security

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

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
	if ro, _ := s.ReadOnly(ctx); !ro {
		t.Fatal("全新安装应默认只读")
	}
	if st, _ := s.State(ctx); !st.ReadOnly || st.WriteUntil != nil || st.DefaultMinutes != 45 {
		t.Fatalf("state = %+v", st)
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
	if st, _ := s.State(ctx); st.WriteUntil == nil || time.Until(*st.WriteUntil) < 44*time.Minute {
		t.Fatalf("写模式应带约 45 分钟的截止时间: %+v", st)
	}
	if err := s.SetReadOnly(ctx, op, true); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.State(ctx); !st.ReadOnly || st.WriteUntil != nil {
		t.Fatalf("回到只读后 state = %+v", st)
	}
}
