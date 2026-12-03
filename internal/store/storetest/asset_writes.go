package storetest

import (
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// testAssetWritesKeepAuthorization：§9.1 存储项——目录写入、手工写入、备注、IP 写入与认领都不动授权列；
// 只有范围重算（SetAuthorization）能改授权状态。
func testAssetWritesKeepAuthorization(t *testing.T, s store.Store) {
	dom := mustDomain(t, s, "corp")
	now := store.Now()

	ldap := newLDAPAsset(store.DefaultProjectID, dom.ID, "WS-DIR", "guid-dir-1", "OU=A,DC=corp,DC=example")
	if err := s.Assets().Create(ctx(), ldap); err != nil {
		t.Fatal(err)
	}
	mustSetAuth(t, s, ldap.ID, store.AuthAuthorized)
	if err := s.Assets().SetNote(ctx(), store.DefaultProjectID, ldap.ID, "保留我", now); err != nil {
		t.Fatal(err)
	}
	if err := s.Assets().SetIP(ctx(), store.DefaultProjectID, ldap.ID, "10.1.2.3", store.FieldMeta{Source: store.FieldSourceProbe, At: now}); err != nil {
		t.Fatal(err)
	}
	ldap.OS = "Windows Server 2022"
	ldap.FieldMeta = map[string]store.FieldMeta{"os": {Source: store.FieldSourceLDAP, At: now}}
	ldap.UpdatedAt = now
	if err := s.Assets().UpdateDirectory(ctx(), ldap); err != nil {
		t.Fatal(err)
	}
	got := mustGetAsset(t, s, ldap.ID)
	if got.Authorization != store.AuthAuthorized {
		t.Fatalf("目录写入不得改授权列：%q", got.Authorization)
	}
	if got.Note != "保留我" || got.IP != "10.1.2.3" {
		t.Fatalf("目录写入不得动备注与 IP：note=%q ip=%q", got.Note, got.IP)
	}
	if m := got.FieldMeta["ip"]; m.Source != store.FieldSourceProbe || m.At.IsZero() {
		t.Fatalf("写 IP 应落库来源与时间：%+v", m)
	}

	manual := newAsset(store.DefaultProjectID, "", "PC-MANUAL")
	if err := s.Assets().Create(ctx(), manual); err != nil {
		t.Fatal(err)
	}
	mustSetAuth(t, s, manual.ID, store.AuthAuthorized)
	manual = mustGetAsset(t, s, manual.ID)
	manual.Hostname = "PC-RENAMED"
	manual.UpdatedAt = now
	if err := s.Assets().UpdateManual(ctx(), manual); err != nil {
		t.Fatal(err)
	}
	got = mustGetAsset(t, s, manual.ID)
	if got.Authorization != store.AuthAuthorized || got.Source != store.AssetSourceManual {
		t.Fatalf("手工写入不得改授权列或来源：%q %q", got.Authorization, got.Source)
	}

	orphan := newLDAPAsset(store.DefaultProjectID, "", "WS-ORPHAN", "guid-orphan-1", "OU=B,DC=corp,DC=example")
	if err := s.Assets().Create(ctx(), orphan); err != nil {
		t.Fatal(err)
	}
	mustSetAuth(t, s, orphan.ID, store.AuthAuthorized)
	dom2 := mustDomain(t, s, "corp2")
	if err := s.Assets().ClaimOrphan(ctx(), store.DefaultProjectID, orphan.ID, dom2.ID, now); err != nil {
		t.Fatal(err)
	}
	got = mustGetAsset(t, s, orphan.ID)
	if got.DomainID != dom2.ID || got.Authorization != store.AuthAuthorized {
		t.Fatalf("认领不得改授权列：domain=%q auth=%q", got.DomainID, got.Authorization)
	}
}

func mustSetAuth(t *testing.T, s store.Store, id, auth string) {
	t.Helper()
	if err := s.Assets().SetAuthorization(ctx(), store.DefaultProjectID, id, auth); err != nil {
		t.Fatal(err)
	}
}

func mustGetAsset(t *testing.T, s store.Store, id string) store.Asset {
	t.Helper()
	a, err := s.Assets().Get(ctx(), store.DefaultProjectID, id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
