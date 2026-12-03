package domain

import (
	"context"
	"errors"
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// seedDomainWithAuthorizedDevice 建一个域和域内一台目录设备：域范围已打开，设备有一条显式放行行，授权已物化为 authorized。
func seedDomainWithAuthorizedDevice(t *testing.T, e env) {
	t.Helper()
	ctx := context.Background()
	saveDomain(t, e, "d1", base())
	if err := e.st.Assets().Create(ctx, store.Asset{
		ID: "a-ws01", ProjectID: store.DefaultProjectID, Source: store.AssetSourceLDAP,
		DomainID: "d1", DomainName: "lab", Hostname: "WS01", FQDN: "ws01.lab.test", IP: "10.0.0.5",
		OU: "OU=Workstations,DC=lab,DC=test", DN: "CN=WS01,OU=Workstations,DC=lab,DC=test",
		ObjectGUID: "aaaaaaaa-0000-0000-0000-000000000011", DirState: store.DirStatePresent, DirEnabled: true,
		FieldMeta: map[string]store.FieldMeta{},
	}); err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if err := e.st.Scopes().PutDomainScope(ctx, store.DomainScope{ProjectID: store.DefaultProjectID, DomainID: "d1", CreatedBy: "tester", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Scopes().CreateHostScope(ctx, store.HostScope{ID: "r-ws01", ProjectID: store.DefaultProjectID, Kind: store.ScopeKindAsset,
		Effect: store.ScopeAllow, AssetID: "a-ws01", CreatedBy: "tester", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Assets().SetAuthorization(ctx, store.DefaultProjectID, "a-ws01", store.AuthAuthorized); err != nil {
		t.Fatal(err)
	}
}

// assetRuleCount 返回项目里 kind=asset 的显式行数量。
func assetRuleCount(t *testing.T, e env) int {
	t.Helper()
	rules, err := e.st.Scopes().ListHostScopes(context.Background(), store.DefaultProjectID)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rules {
		if r.Kind == store.ScopeKindAsset {
			n++
		}
	}
	return n
}

// 删除域：域内设备的显式行被删，设备保留但域 ID 置空并回到未授权，提交后通知一次域变化（plan §7.2）。
func TestDeleteDomainClearsItsDeviceRulesAndRecomputes(t *testing.T) {
	e := setup(t)
	seedDomainWithAuthorizedDevice(t, e)
	var changed []string
	e.svc.OnChange(func(id string) { changed = append(changed, id) })

	if err := e.svc.Delete(context.Background(), op, "d1"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := e.st.Domains().Get(ctx, "d1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("域应已删除，Get 返回 %v", err)
	}
	a, err := e.st.Assets().Get(ctx, store.DefaultProjectID, "a-ws01")
	if err != nil {
		t.Fatalf("设备应保留: %v", err)
	}
	if a.DomainID != "" {
		t.Fatalf("设备的域 ID 应被置空，实际 %q", a.DomainID)
	}
	if a.Authorization != store.AuthUnauthorized {
		t.Fatalf("域删除后设备应回到未授权，实际 %s", a.Authorization)
	}
	if n := assetRuleCount(t, e); n != 0 {
		t.Fatalf("域内设备的显式行应已删除，剩余 %d 条", n)
	}
	if len(changed) != 1 || changed[0] != "d1" {
		t.Fatalf("提交后应通知一次域变化，实际 %v", changed)
	}
}

// deleteFailStore 让删除域那一步失败，用来验证设备行清理与授权重算随同一事务回滚。
type deleteFailStore struct{ store.Store }

func (s deleteFailStore) InTx(ctx context.Context, fn func(tx store.Store) error) error {
	return s.Store.InTx(ctx, func(tx store.Store) error { return fn(deleteFailStore{tx}) })
}

func (s deleteFailStore) Domains() store.DomainRepo { return deleteFailDomains{s.Store.Domains()} }

type deleteFailDomains struct{ store.DomainRepo }

func (deleteFailDomains) Delete(context.Context, string) error {
	return errors.New("注入：删除域失败")
}

// 事务中途失败：域、域内设备的显式行与授权都保持原样，且不通知任何变化。
func TestFailedDomainDeleteRollsBackDeviceRows(t *testing.T) {
	e := setup(t)
	seedDomainWithAuthorizedDevice(t, e)
	svc := New(deleteFailStore{e.st}, e.g, fakeCreds{}, e.dial)
	var changed []string
	svc.OnChange(func(id string) { changed = append(changed, id) })

	if err := svc.Delete(context.Background(), op, "d1"); err == nil {
		t.Fatal("注入的失败应返回错误")
	}
	ctx := context.Background()
	if _, err := e.st.Domains().Get(ctx, "d1"); err != nil {
		t.Fatalf("回滚后域应仍然存在: %v", err)
	}
	a, err := e.st.Assets().Get(ctx, store.DefaultProjectID, "a-ws01")
	if err != nil {
		t.Fatal(err)
	}
	if a.DomainID != "d1" || a.Authorization != store.AuthAuthorized {
		t.Fatalf("回滚后设备应仍在域内并保持授权，实际 domain=%q auth=%s", a.DomainID, a.Authorization)
	}
	if n := assetRuleCount(t, e); n != 1 {
		t.Fatalf("回滚后设备的显式行应保留，实际 %d 条", n)
	}
	if len(changed) != 0 {
		t.Fatalf("事务失败不应通知变化，实际 %v", changed)
	}
}
