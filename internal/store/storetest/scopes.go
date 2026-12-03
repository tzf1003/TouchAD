package storetest

import (
	"errors"
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// testScopes 覆盖设备授权清单的存储约束（docs/plans/P3-4-device-scope.md §2.1、§9.1 存储项）：
// 域门唯一、规则 CHECK 与唯一索引、删资产与删域时的级联、按项目隔离。
func testScopes(t *testing.T, s store.Store) {
	repo := s.Scopes()
	pid := store.DefaultProjectID
	lab := mustDomain(t, s, "lab")
	ws := newAsset(pid, lab.ID, "WS01")
	ws2 := newAsset(pid, "", "WS02")
	ws3 := newAsset(pid, lab.ID, "WS03")
	for _, a := range []store.Asset{ws, ws2, ws3} {
		if err := s.Assets().Create(ctx(), a); err != nil {
			t.Fatal(err)
		}
	}

	// 域门：同一项目同一域只有一行。
	gate := store.DomainScope{ProjectID: pid, DomainID: lab.ID, CreatedBy: "tester", CreatedAt: store.Now()}
	if err := repo.PutDomainScope(ctx(), gate); err != nil {
		t.Fatal(err)
	}
	if err := repo.PutDomainScope(ctx(), gate); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("同一域重复开门应 ErrConflict: %v", err)
	}
	if gates, err := repo.ListDomainScopes(ctx(), pid); err != nil || len(gates) != 1 || gates[0].DomainID != lab.ID {
		t.Fatalf("域门列表应只有 lab: %+v %v", gates, err)
	}

	// ou 规则必须绑定域；同类规则只保留一条，effect 不同则可并存。
	ou := store.HostScope{ID: store.NewID(), ProjectID: pid, Kind: "ou", Effect: "allow", DomainID: lab.ID,
		Pattern: "OU=Workstations,DC=corp,DC=example", CreatedBy: "tester", CreatedAt: store.Now()}
	if err := repo.CreateHostScope(ctx(), ou); err != nil {
		t.Fatal(err)
	}
	dupOU := ou
	dupOU.ID = store.NewID()
	if err := repo.CreateHostScope(ctx(), dupOU); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("同类 ou 规则重复应 ErrConflict: %v", err)
	}
	noDomOU := ou
	noDomOU.ID = store.NewID()
	noDomOU.DomainID = ""
	noDomOU.Pattern = "OU=Servers,DC=corp,DC=example"
	if err := repo.CreateHostScope(ctx(), noDomOU); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("ou 规则未绑定域应被 CHECK 拒绝: %v", err)
	}
	allow := store.HostScope{ID: store.NewID(), ProjectID: pid, Kind: "hostname", Effect: "allow", Pattern: "ws*", CreatedBy: "tester", CreatedAt: store.Now()}
	deny := allow
	deny.ID = store.NewID()
	deny.Effect = "deny"
	for _, r := range []store.HostScope{allow, deny} {
		if err := repo.CreateHostScope(ctx(), r); err != nil {
			t.Fatalf("hostname 规则 effect=%s: %v", r.Effect, err)
		}
	}
	dupAllow := allow
	dupAllow.ID = store.NewID()
	if err := repo.CreateHostScope(ctx(), dupAllow); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("同类 hostname 规则重复应 ErrConflict: %v", err)
	}

	// asset 规则：一台资产只有一行；不得带域或模式，必须带 asset_id。
	assetRule := store.HostScope{ID: store.NewID(), ProjectID: pid, Kind: "asset", Effect: "allow", AssetID: ws.ID, CreatedBy: "tester", CreatedAt: store.Now()}
	if err := repo.CreateHostScope(ctx(), assetRule); err != nil {
		t.Fatal(err)
	}
	second := assetRule
	second.ID = store.NewID()
	second.Effect = "deny"
	if err := repo.CreateHostScope(ctx(), second); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("同一资产第二条授权行应 ErrConflict: %v", err)
	}
	badShapes := map[string]store.HostScope{
		"asset 规则带域":            {Kind: "asset", AssetID: ws2.ID, DomainID: lab.ID},
		"asset 规则带模式":           {Kind: "asset", AssetID: ws2.ID, Pattern: "ws*"},
		"hostname 规则带 asset_id": {Kind: "hostname", Pattern: "ws*", AssetID: ws2.ID},
	}
	for name, shape := range badShapes {
		shape.ID, shape.ProjectID, shape.Effect, shape.CreatedBy, shape.CreatedAt = store.NewID(), pid, "allow", "tester", store.Now()
		if err := repo.CreateHostScope(ctx(), shape); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("%s 应被 CHECK 拒绝: %v", name, err)
		}
	}
	if err := repo.DeleteHostScope(ctx(), pid, "no-such-rule"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("删除不存在的规则应 ErrNotFound: %v", err)
	}

	// 删资产级联删除它的 asset 规则。
	if err := s.Assets().Delete(ctx(), pid, ws.ID); err != nil {
		t.Fatal(err)
	}
	rules, err := repo.ListHostScopes(ctx(), pid)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.Kind == "asset" {
			t.Fatalf("删除资产后其 asset 规则应级联删除: %+v", r)
		}
	}

	// 项目隔离：同样的 hostname 模式在另一项目可以存在，且互不可见、互不可删。
	other := store.Project{ID: "p-scope-other", Name: "另一个项目", CreatedAt: store.Now()}
	if err := s.Projects().Create(ctx(), other); err != nil {
		t.Fatal(err)
	}
	theirs := allow
	theirs.ID = store.NewID()
	theirs.ProjectID = other.ID
	if err := repo.CreateHostScope(ctx(), theirs); err != nil {
		t.Fatalf("另一项目的同模式规则应允许: %v", err)
	}
	mine, err := repo.ListHostScopes(ctx(), pid)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range mine {
		if r.ProjectID != pid {
			t.Fatalf("列表混入了其他项目的规则: %+v", r)
		}
	}
	if err := repo.DeleteHostScope(ctx(), pid, theirs.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("不能跨项目删除规则: %v", err)
	}

	// 删域：域门与绑定该域的 ou 规则级联删除；不绑域的 hostname 规则保留；资产的 domain_id 置空。
	if err := s.Domains().Delete(ctx(), lab.ID); err != nil {
		t.Fatal(err)
	}
	if gates, err := repo.ListDomainScopes(ctx(), pid); err != nil || len(gates) != 0 {
		t.Fatalf("删域后域门应级联删除: %+v %v", gates, err)
	}
	after, err := repo.ListHostScopes(ctx(), pid)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 2 {
		t.Fatalf("删域后应只剩两条不绑域的 hostname 规则: %+v", after)
	}
	for _, r := range after {
		if r.Kind != "hostname" || r.DomainID != "" {
			t.Fatalf("绑定该域的规则应随域级联删除，剩下的只能是不绑域的 hostname: %+v", r)
		}
	}
	got, err := s.Assets().Get(ctx(), pid, ws3.ID)
	if err != nil || got.DomainID != "" {
		t.Fatalf("删域后资产的 domain_id 应置空: %q %v", got.DomainID, err)
	}
}

// testAssetCreateIgnoresAuthorization：Create 不写授权列，新资产恒为未授权（§2.4，授权只由范围重算写入）。
func testAssetCreateIgnoresAuthorization(t *testing.T, s store.Store) {
	a := newAsset(store.DefaultProjectID, "", "PRE-AUTH")
	a.Authorization = store.AuthAuthorized
	if err := s.Assets().Create(ctx(), a); err != nil {
		t.Fatal(err)
	}
	got, err := s.Assets().Get(ctx(), store.DefaultProjectID, a.ID)
	if err != nil || got.Authorization != store.AuthUnauthorized {
		t.Fatalf("Create 不得写入授权列，应为 unauthorized: %q %v", got.Authorization, err)
	}
}
