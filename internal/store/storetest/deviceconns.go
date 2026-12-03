package storetest

import (
	"errors"
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// testDeviceConns 覆盖资产远程连接配置的存储语义（docs/plans/P3-4-device-scope.md §10 PR-A3）：
// 整行覆盖、按项目与资产隔离、写入不动资产授权列、删凭据被引用时冲突、删资产级联删除配置。
func testDeviceConns(t *testing.T, s store.Store) {
	pid := store.DefaultProjectID
	repo := s.DeviceConns()

	a := newAsset(pid, "", "SRV-CONN")
	if err := s.Assets().Create(ctx(), a); err != nil {
		t.Fatal(err)
	}
	mustSetAuth(t, s, a.ID, store.AuthAuthorized)
	cred := newCred("conn-ops")
	if err := s.Credentials().Create(ctx(), cred); err != nil {
		t.Fatal(err)
	}

	if _, err := repo.Get(ctx(), pid, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("未配置的资产应返回 ErrNotFound: %v", err)
	}

	first := store.DeviceConn{
		ProjectID: pid, AssetID: a.ID, Protocol: "winrm", Port: 5986, WinRMHTTPS: true, WinRMAuth: "ntlm",
		SkipVerify: true, CAPEM: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
		DefaultCredentialID: cred.ID, UpdatedBy: "tester", UpdatedAt: store.Now(),
	}
	if err := repo.Put(ctx(), first); err != nil {
		t.Fatal(err)
	}
	got, err := repo.Get(ctx(), pid, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Protocol != "winrm" || got.Port != 5986 || !got.WinRMHTTPS || got.WinRMAuth != "ntlm" ||
		!got.SkipVerify || got.CAPEM != first.CAPEM || got.DefaultCredentialID != cred.ID || got.UpdatedBy != "tester" {
		t.Fatalf("读回的配置与写入不一致: %+v", got)
	}

	// 整行覆盖：改成 SSH 后，WinRM 专属字段与默认凭据都必须清空，不能残留。
	second := store.DeviceConn{ProjectID: pid, AssetID: a.ID, Protocol: "ssh", UpdatedBy: "tester", UpdatedAt: store.Now()}
	if err := repo.Put(ctx(), second); err != nil {
		t.Fatal(err)
	}
	got, err = repo.Get(ctx(), pid, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Protocol != "ssh" || got.WinRMHTTPS || got.WinRMAuth != "" || got.SkipVerify || got.CAPEM != "" || got.DefaultCredentialID != "" {
		t.Fatalf("覆盖后残留了旧字段: %+v", got)
	}

	// 写配置不动资产的授权列（§2.4：授权只由范围重算写入）。
	asset, err := s.Assets().Get(ctx(), pid, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if asset.Authorization != store.AuthAuthorized {
		t.Fatalf("写连接配置后授权列被改动: %q", asset.Authorization)
	}

	// 项目隔离：其它项目查不到这台资产的配置。
	if _, err := repo.Get(ctx(), "other-project", a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("其它项目不应看到该配置: %v", err)
	}

	// 默认凭据被配置引用时，凭据不能删除。
	if err := repo.Put(ctx(), store.DeviceConn{ProjectID: pid, AssetID: a.ID, Protocol: "ssh",
		DefaultCredentialID: cred.ID, UpdatedAt: store.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := s.Credentials().Delete(ctx(), cred.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("被配置引用的凭据应拒绝删除（ErrConflict）: %v", err)
	}

	// 删除配置：之后读不到；重复删除返回 ErrNotFound。
	if err := repo.Delete(ctx(), pid, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Get(ctx(), pid, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("删除后仍能读到配置: %v", err)
	}
	if err := repo.Delete(ctx(), pid, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("重复删除应返回 ErrNotFound: %v", err)
	}

	// 删资产级联删除配置。
	if err := repo.Put(ctx(), second); err != nil {
		t.Fatal(err)
	}
	if err := s.Assets().Delete(ctx(), pid, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Get(ctx(), pid, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("资产删除后配置应级联删除: %v", err)
	}
}
