package ipc

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// 页面可调用的接口 = 绑定类型的全部导出方法。这张清单就是 docs/ipc.md 的方法表；
// 新增导出方法（尤其是装配入口、未经 Guard 的内部方法）必须在这里显式登记，评审才看得见。
func TestBoundServicesExportedSurface(t *testing.T) {
	m := NewMapper(nil, nil)
	cases := map[string]struct {
		svc  any
		want []string
	}{
		"DomainService":     {NewDomainService(m), []string{"Create", "Delete", "Discover", "Get", "List", "PinCertificate", "Test", "TestDraft", "UnpinCertificate", "Update"}},
		"DirectoryService":  {NewDirectoryService(m), []string{"ACL", "AddEntry", "Children", "CloseCursor", "Connect", "Connection", "DeleteEntry", "DeleteQuery", "Disconnect", "Entry", "GPOs", "ListQueries", "ModifyEntry", "MoveEntry", "RenameEntry", "RevealSecret", "SaveQuery", "Schema", "Search", "Trusts", "ValidateFilter"}},
		"AssetService":      {NewAssetService(m), []string{"AuthorizeBatchPreview", "AuthorizePreview", "Create", "Delete", "Export", "Get", "Groups", "Import", "ImportPreview", "List", "PickImportFile", "Probe", "ProbeConfig", "ReleaseImportFile", "Scope", "SetAuthorized", "SetAuthorizedBatch", "SetFavorite", "SetNote", "SetProbeConfig", "SetTags", "Sync", "SyncStatus", "Update"}},
		"LdifService":       {NewLdifService(m), []string{"CancelImport", "Export", "Import", "PickFile", "Preview", "ReleaseFile"}},
		"ObjectService":     {NewObjectService(m), []string{"AddMembers", "ChangePassword", "CreateComputer", "CreateGroup", "CreateOU", "CreateUser", "Delete", "Get", "List", "Move", "RemoveMembers", "Rename", "ResetPassword", "SetEnabled", "Unlock", "Update"}},
		"AccessService":     {NewAccessService(m), []string{"AddScope", "EnableWriteMode", "ListScopes", "PreviewScope", "RemoveScope", "SetDistinctApprover", "SetDomainScope", "SetReadOnly", "SetStartReadOnly", "State"}},
		"CredentialService": {NewCredentialService(m), []string{"Create", "Delete", "List", "Update"}},
		"AuditService":      {NewAuditService(m), []string{"List", "Verify"}},
		"SettingsService":   {NewSettingsService(m), []string{"Get", "List", "Set"}},
		"RemoteService":     {NewRemoteService(m), []string{"Disconnect", "Sessions"}},
		"DeviceConnService": {NewDeviceConnService(m), []string{"Delete", "Get", "Save"}},
		"RemoteOpsService":  {NewRemoteOpsService(m), []string{"ControlService", "Exec", "KillProcess", "OpenTerminal", "Processes", "Services", "SetServiceStartType", "SystemInfo", "TerminalClose", "TerminalResize", "TerminalWrite"}},
	}
	for name, c := range cases {
		typ := reflect.TypeOf(c.svc)
		var got []string
		for i := 0; i < typ.NumMethod(); i++ {
			got = append(got, typ.Method(i).Name)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s 导出方法 %v，期望 %v", name, got, c.want)
		}
	}
}

// 装配前所有方法都应返回 app.not_ready，而不是 panic（Start 在 WhenReady 里异步完成）。
func TestServicesNotReadyBeforeAttach(t *testing.T) {
	m := NewMapper(nil, nil)
	ctx := context.Background()
	if _, err := NewDomainService(m).List(ctx); !errors.Is(err, ErrNotReady) {
		t.Errorf("DomainService.List: %v", err)
	}
	if _, err := NewDirectoryService(m).Search(ctx, DirSearchDTO{}); !errors.Is(err, ErrNotReady) {
		t.Errorf("DirectoryService.Search: %v", err)
	}
	if _, err := NewDirectoryService(m).RevealSecret(ctx, "d", "dn", "a"); !errors.Is(err, ErrNotReady) {
		t.Errorf("DirectoryService.RevealSecret: %v", err)
	}
	if _, err := NewDirectoryService(m).ACL(ctx, "d", "dn"); !errors.Is(err, ErrNotReady) {
		t.Errorf("DirectoryService.ACL: %v", err)
	}
	if _, err := NewDirectoryService(m).Trusts(ctx, "d"); !errors.Is(err, ErrNotReady) {
		t.Errorf("DirectoryService.Trusts: %v", err)
	}
	if _, err := NewDirectoryService(m).GPOs(ctx, "d"); !errors.Is(err, ErrNotReady) {
		t.Errorf("DirectoryService.GPOs: %v", err)
	}
	if _, err := NewLdifService(m).Preview(ctx, "d", "h"); !errors.Is(err, ErrNotReady) {
		t.Errorf("LdifService.Preview: %v", err)
	}
	if _, err := NewAssetService(m).List(ctx, AssetListRequestDTO{}); !errors.Is(err, ErrNotReady) {
		t.Errorf("AssetService.List: %v", err)
	}
	if _, err := NewObjectService(m).List(ctx, ObjectListDTO{}); !errors.Is(err, ErrNotReady) {
		t.Errorf("ObjectService.List: %v", err)
	}
	if _, err := NewObjectService(m).ResetPassword(ctx, PasswordResetDTO{}); !errors.Is(err, ErrNotReady) {
		t.Errorf("ObjectService.ResetPassword: %v", err)
	}
	if _, err := NewAccessService(m).State(ctx); !errors.Is(err, ErrNotReady) {
		t.Errorf("AccessService.State: %v", err)
	}
	if _, err := NewAccessService(m).ListScopes(ctx); !errors.Is(err, ErrNotReady) {
		t.Errorf("AccessService.ListScopes: %v", err)
	}
	if _, err := NewAssetService(m).SetAuthorized(ctx, "a", true, "d"); !errors.Is(err, ErrNotReady) {
		t.Errorf("AssetService.SetAuthorized: %v", err)
	}
	if _, err := NewAssetService(m).SetAuthorizedBatch(ctx, []string{"a"}, true, "d"); !errors.Is(err, ErrNotReady) {
		t.Errorf("AssetService.SetAuthorizedBatch: %v", err)
	}
	if _, err := NewRemoteService(m).Sessions(); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteService.Sessions: %v", err)
	}
	if _, err := NewCredentialService(m).List(ctx); !errors.Is(err, ErrNotReady) {
		t.Errorf("CredentialService.List: %v", err)
	}
	if _, err := NewAuditService(m).Verify(ctx); !errors.Is(err, ErrNotReady) {
		t.Errorf("AuditService.Verify: %v", err)
	}
	if _, err := NewSettingsService(m).List(ctx); !errors.Is(err, ErrNotReady) {
		t.Errorf("SettingsService.List: %v", err)
	}
	if _, err := NewDeviceConnService(m).Get(ctx, "a"); !errors.Is(err, ErrNotReady) {
		t.Errorf("DeviceConnService.Get: %v", err)
	}
	if _, err := NewDeviceConnService(m).Save(ctx, DeviceConnDTO{}); !errors.Is(err, ErrNotReady) {
		t.Errorf("DeviceConnService.Save: %v", err)
	}
	if err := NewDeviceConnService(m).Delete(ctx, "a"); !errors.Is(err, ErrNotReady) {
		t.Errorf("DeviceConnService.Delete: %v", err)
	}
	if _, err := NewRemoteOpsService(m).OpenTerminal(ctx, TerminalOpenDTO{}, nil); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteOpsService.OpenTerminal: %v", err)
	}
	if _, err := NewRemoteOpsService(m).Exec(ctx, ExecDTO{}, nil); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteOpsService.Exec: %v", err)
	}
	if _, err := NewRemoteOpsService(m).SystemInfo(ctx, "a", "c"); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteOpsService.SystemInfo: %v", err)
	}
	if _, err := NewRemoteOpsService(m).Processes(ctx, "a", "c"); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteOpsService.Processes: %v", err)
	}
	if _, err := NewRemoteOpsService(m).Services(ctx, "a", "c"); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteOpsService.Services: %v", err)
	}
	if err := NewRemoteOpsService(m).TerminalWrite("s", "x"); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteOpsService.TerminalWrite: %v", err)
	}
	if err := NewRemoteOpsService(m).TerminalResize("s", 80, 24); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteOpsService.TerminalResize: %v", err)
	}
	if err := NewRemoteOpsService(m).TerminalClose("s"); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteOpsService.TerminalClose: %v", err)
	}
	if _, err := NewRemoteOpsService(m).KillProcess(ctx, KillProcessDTO{}); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteOpsService.KillProcess: %v", err)
	}
	if _, err := NewRemoteOpsService(m).ControlService(ctx, ControlServiceDTO{}); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteOpsService.ControlService: %v", err)
	}
	if _, err := NewRemoteOpsService(m).SetServiceStartType(ctx, SetServiceStartTypeDTO{}); !errors.Is(err, ErrNotReady) {
		t.Errorf("RemoteOpsService.SetServiceStartType: %v", err)
	}
}
