package sqlite

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/store"
)

// scopeChecksFixture 写入两台手工资产与一个域，作为规则的外键目标。
func scopeChecksFixture(t *testing.T, d *DB) (assetA, assetB, domainID string) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, id := range []string{"a1", "a2"} {
		if err := d.Assets().Create(ctx, store.Asset{ID: id, ProjectID: store.DefaultProjectID,
			Source: store.AssetSourceManual, Hostname: "host-" + id, Authorization: store.AuthUnauthorized,
			CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Domains().Create(ctx, store.Domain{ID: "dom1", ProjectID: store.DefaultProjectID, Name: "lab",
		DNSName: "lab.test", BaseDN: "DC=lab,DC=test", Port: 636, Transport: "ldaps", AuthType: "simple",
		TimeoutSec: 10, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	return "a1", "a2", "dom1"
}

// 形状约束（0006_scopes.sql 的 CHECK）：每条失败用例都只违反一条 CHECK，并断言错误文本确实来自 CHECK。
func TestHostScopeCheckConstraintsRejectInvalidShapes(t *testing.T) {
	d := open(t)
	ctx := context.Background()
	assetA, assetB, domainID := scopeChecksFixture(t, d)

	base := store.HostScope{ProjectID: store.DefaultProjectID, Effect: store.ScopeAllow, CreatedBy: "tester",
		CreatedAt: time.Now()}
	valid := base
	valid.ID, valid.Kind, valid.AssetID = "ok", store.ScopeKindAsset, assetA
	if err := d.Scopes().CreateHostScope(ctx, valid); err != nil {
		t.Fatalf("合法的资产规则应能写入（夹具有效）: %v", err)
	}

	for _, tc := range []struct {
		name  string
		scope store.HostScope
	}{
		{"资产规则没有资产", store.HostScope{ID: "x1", Kind: store.ScopeKindAsset}},
		{"资产规则带了域", store.HostScope{ID: "x2", Kind: store.ScopeKindAsset, AssetID: assetB, DomainID: domainID}},
		{"资产规则带了模式", store.HostScope{ID: "x3", Kind: store.ScopeKindAsset, AssetID: assetB, Pattern: "x"}},
		{"OU 规则没有域", store.HostScope{ID: "x4", Kind: store.ScopeKindOU, Pattern: "OU=lab"}},
		{"主机名规则带了资产", store.HostScope{ID: "x5", Kind: store.ScopeKindHostname, AssetID: assetB, Pattern: "*.lab.test"}},
		{"主机名规则没有模式", store.HostScope{ID: "x6", Kind: store.ScopeKindHostname}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.scope
			s.ProjectID, s.Effect, s.CreatedBy, s.CreatedAt = base.ProjectID, base.Effect, base.CreatedBy, base.CreatedAt
			err := d.Scopes().CreateHostScope(ctx, s)
			if !errors.Is(err, store.ErrConflict) || !strings.Contains(err.Error(), "CHECK constraint failed") {
				t.Fatalf("应被 CHECK 约束拒绝，得到 %v", err)
			}
		})
	}
}

// 同一台资产只能有一条资产规则（显式授权与排除都占这一行，靠 effect 区分）。
func TestAssetScopeRuleIsUniquePerAsset(t *testing.T) {
	d := open(t)
	ctx := context.Background()
	assetA, _, _ := scopeChecksFixture(t, d)

	s := store.HostScope{ID: "r1", ProjectID: store.DefaultProjectID, Kind: store.ScopeKindAsset, Effect: store.ScopeAllow,
		AssetID: assetA, CreatedBy: "tester", CreatedAt: time.Now()}
	if err := d.Scopes().CreateHostScope(ctx, s); err != nil {
		t.Fatal(err)
	}
	s.ID, s.Effect = "r2", store.ScopeDeny
	err := d.Scopes().CreateHostScope(ctx, s)
	if !errors.Is(err, store.ErrConflict) || !strings.Contains(err.Error(), "UNIQUE constraint failed") {
		t.Fatalf("同一台资产的第二条资产规则应被唯一索引拒绝，得到 %v", err)
	}
}
