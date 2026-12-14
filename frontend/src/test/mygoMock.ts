import { vi } from "vitest";

/**
 * 测试用的 @/mygo 替身：只存在于 *.test.* 里，不进产品代码路径。
 * 每个服务方法都是 vi.fn，用例按需 mockResolvedValue / mockRejectedValue。默认全部「后端不可用」。
 */
function service(...methods: string[]) {
  return Object.fromEntries(
    methods.map((m) => {
      const fn = vi.fn().mockRejectedValue(new Error("no backend"));
      // 生成的绑定支持 `.with({ signal })`；替身里选项被忽略，调用落到同一个 mock。
      return [m, Object.assign(fn, { with: () => fn })];
    }),
  );
}

function event() {
  const listeners = new Set<(p: unknown) => void>();
  return {
    on: vi.fn((cb: (p: unknown) => void) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    }),
    emit: (p: unknown) => listeners.forEach((cb) => cb(p)),
  };
}

export function createMygoMock() {
  return {
    SystemService: service("health", "info", "openExternal"),
    DomainService: service("create", "delete", "discover", "get", "list", "pinCertificate", "test", "testDraft", "unpinCertificate", "update"),
    ObjectService: service("addMembers", "changePassword", "createComputer", "createGroup", "createOU", "createUser", "delete", "get", "list", "move", "removeMembers", "rename", "resetPassword", "setEnabled", "unlock", "update"),
    DirectoryService: service("acl", "addEntry", "children", "closeCursor", "connect", "connection", "deleteEntry", "deleteQuery", "disconnect", "entry", "gpOs", "listQueries", "modifyEntry", "moveEntry", "renameEntry", "revealSecret", "saveQuery", "schema", "search", "trusts", "validateFilter"),
    LdifService: service("cancelImport", "export", "import", "pickFile", "preview", "releaseFile"),
    AccessService: service("addScope", "enableWriteMode", "listScopes", "previewScope", "removeScope", "setDistinctApprover", "setDomainScope", "setReadOnly", "setStartReadOnly", "state"),
    CredentialService: service("create", "delete", "list", "update"),
    AssetService: service(
      "authorizeBatchPreview",
      "authorizePreview",
      "create",
      "delete",
      "export",
      "get",
      "groups",
      "import",
      "importPreview",
      "list",
      "pickImportFile",
      "probe",
      "probeConfig",
      "releaseImportFile",
      "scope",
      "setAuthorized",
      "setAuthorizedBatch",
      "setFavorite",
      "setNote",
      "setProbeConfig",
      "setTags",
      "sync",
      "syncStatus",
      "update",
    ),
    RemoteService: service("disconnect", "sessions"),
    DeviceConnService: service("delete", "get", "save"),
    RemoteOpsService: service(
      "controlService",
      "exec",
      "killProcess",
      "openTerminal",
      "processes",
      "services",
      "setServiceStartType",
      "systemInfo",
      "terminalClose",
      "terminalResize",
      "terminalWrite",
    ),
    AuditService: service("list", "verify"),
    SettingsService: service("get", "list", "set"),
    events: { accessChanged: event(), assetProbed: event(), assetSync: event(), auditAppended: event(), domainStatus: event(), domainConnection: event(), ldifProgress: event(), remoteStatus: event() },
  };
}
