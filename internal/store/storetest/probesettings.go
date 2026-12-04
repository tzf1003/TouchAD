package storetest

import (
	"errors"
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// testProbeSettings 覆盖在线探测设置的读写与存储约束（0008_asset_probe_settings.sql）。
func testProbeSettings(t *testing.T, s store.Store) {
	pid := store.DefaultProjectID
	repo := s.ProbeSettings()

	if _, err := repo.Get(ctx(), pid); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("没有设置行应返回 ErrNotFound: %v", err)
	}

	first := store.ProbeSettings{ProjectID: pid, Enabled: true, IntervalSec: 1800, UpdatedBy: "tester", UpdatedAt: store.Now()}
	if err := repo.Put(ctx(), first); err != nil {
		t.Fatal(err)
	}
	got, err := repo.Get(ctx(), pid)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || got.IntervalSec != 1800 || got.UpdatedBy != "tester" {
		t.Fatalf("读回的设置不一致: %+v", got)
	}

	// 整行覆盖：关闭定时探测、改间隔，不留下旧值。
	second := store.ProbeSettings{ProjectID: pid, Enabled: false, IntervalSec: 900, UpdatedBy: "ops", UpdatedAt: store.Now()}
	if err := repo.Put(ctx(), second); err != nil {
		t.Fatal(err)
	}
	got, err = repo.Get(ctx(), pid)
	if err != nil {
		t.Fatal(err)
	}
	if got.Enabled || got.IntervalSec != 900 || got.UpdatedBy != "ops" {
		t.Fatalf("覆盖后的设置不一致: %+v", got)
	}

	// 间隔越界由表约束拒绝（下限 300 秒）。
	bad := store.ProbeSettings{ProjectID: pid, Enabled: true, IntervalSec: 10, UpdatedAt: store.Now()}
	if err := repo.Put(ctx(), bad); err == nil {
		t.Fatal("间隔 10 秒应被 CHECK 约束拒绝")
	}
}
