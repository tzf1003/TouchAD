import { describe, expect, it } from "vitest";
import type { ProcessDTO, ServiceDTO } from "@/mygo";
import {
  classifyWriteError,
  filterProcesses,
  filterServices,
  inventoryGate,
  nextSort,
  serviceActions,
  sortProcesses,
  sortServices,
} from "./inventory";

function proc(over: Partial<ProcessDTO> & Pick<ProcessDTO, "pid" | "name">): ProcessDTO {
  return {
    user: "ops",
    cpuSeconds: 1,
    workingSetBytes: 1024,
    startedAt: "2026-12-01T00:00:00Z",
    commandLine: null,
    commandLineAvailable: false,
    protected: false,
    ...over,
  };
}

function svc(over: Partial<ServiceDTO> & Pick<ServiceDTO, "name">): ServiceDTO {
  return {
    displayName: over.name,
    state: "Running",
    startType: "automatic",
    delayedAutoStart: false,
    runAs: "LocalSystem",
    protected: false,
    ...over,
  };
}

describe("inventoryGate", () => {
  const ok = { isAuthorized: true, configured: true, protocol: "winrm", credentialId: "c1" };

  it("只有全部条件满足才放行；未授权优先于其它原因", () => {
    expect(inventoryGate(ok)).toBe("ready");
    expect(inventoryGate({ ...ok, isAuthorized: false, configured: false, protocol: "ssh", credentialId: "" })).toBe(
      "unauthorized",
    );
  });

  it("非 WinRM 协议报告协议不支持，而不是缺凭据", () => {
    expect(inventoryGate({ ...ok, protocol: "ssh", credentialId: "" })).toBe("unsupported_protocol");
  });

  it("未配置连接与缺少凭据分别报告", () => {
    expect(inventoryGate({ ...ok, configured: false })).toBe("not_configured");
    expect(inventoryGate({ ...ok, credentialId: "" })).toBe("no_credential");
  });
});

describe("process list", () => {
  const items = [
    proc({ pid: 300, name: "b.exe", commandLine: "b.exe --Token=abc" }),
    proc({ pid: 100, name: "a.exe", user: null, startedAt: null }),
    proc({ pid: 200, name: "c.exe", startedAt: "2026-12-05T10:00:00Z" }),
  ];

  it("搜索不区分大小写，覆盖命令行，并忽略空用户", () => {
    expect(filterProcesses(items, "  TOKEN ").map((p) => p.pid)).toEqual([300]);
    expect(filterProcesses(items, "").map((p) => p.pid)).toEqual([300, 100, 200]);
  });

  it("空启动时间无论升序降序都排在末尾；值相同时按 PID 升序", () => {
    const asc = sortProcesses(items, { key: "startedAt", dir: "asc" }).map((p) => p.pid);
    const desc = sortProcesses(items, { key: "startedAt", dir: "desc" }).map((p) => p.pid);
    expect(asc).toEqual([300, 200, 100]);
    expect(desc).toEqual([200, 300, 100]);
  });
});

describe("service list", () => {
  const items = [
    svc({ name: "Spooler", displayName: "Print Spooler", state: "Running", startType: "automatic" }),
    svc({ name: "WSearch", displayName: "Windows Search", state: "Running", startType: "automatic", delayedAutoStart: true }),
    svc({ name: "wuauserv", displayName: "Windows Update", state: "Stopped", startType: "manual" }),
    svc({ name: "DiagTrack", displayName: "Telemetry", state: "StopPending", startType: "disabled" }),
    svc({ name: "Mystery", displayName: "Unknown state", state: "Weird", startType: "Boot" }),
  ];

  it("状态筛选的「其它」包含处理中与未知状态，但不包含运行中与已停止", () => {
    const names = filterServices(items, { query: "", state: "other", startType: "all" }).map((s) => s.name);
    expect(names).toEqual(["DiagTrack", "Mystery"]);
  });

  it("延迟自动启动只在「延迟」筛选中出现，不混入普通自动", () => {
    const names = filterServices(items, { query: "", state: "all", startType: "delayed" }).map((s) => s.name);
    expect(names).toEqual(["WSearch"]);
  });

  it("搜索同时匹配服务名与显示名", () => {
    expect(filterServices(items, { query: "print", state: "all", startType: "all" }).map((s) => s.name)).toEqual([
      "Spooler",
    ]);
  });

  it("启动类型排序：自动 < 延迟 < 手动 < 禁用 < 其它，相同时按服务名", () => {
    const names = sortServices(items, { key: "startType", dir: "asc" }).map((s) => s.name);
    expect(names).toEqual(["Spooler", "WSearch", "wuauserv", "DiagTrack", "Mystery"]);
  });
});

describe("serviceActions", () => {
  it("受保护服务运行中时只能启动（但已运行则不可启动），不能停止、重启或改启动类型", () => {
    const actions = serviceActions(svc({ name: "WinRM", state: "Running", protected: true }));
    expect(actions).toEqual({ start: false, stop: false, restart: false, startType: false });
  });

  it("受保护且已停止的服务仍允许启动", () => {
    const actions = serviceActions(svc({ name: "WinRM", state: "Stopped", protected: true }));
    expect(actions.start).toBe(true);
    expect(actions.stop).toBe(false);
  });

  it("已禁用服务不能启动，也不能重启；延迟自动启动不能改启动类型", () => {
    expect(serviceActions(svc({ name: "x", state: "Stopped", startType: "disabled" })).start).toBe(false);
    expect(serviceActions(svc({ name: "x", state: "Running", startType: "disabled" })).restart).toBe(false);
    expect(serviceActions(svc({ name: "x", startType: "automatic", delayedAutoStart: true })).startType).toBe(false);
  });

  it("普通运行中的自动服务可停止、重启、改启动类型", () => {
    expect(serviceActions(svc({ name: "x", state: "Running" }))).toEqual({
      start: false,
      stop: true,
      restart: true,
      startType: true,
    });
  });
});

describe("write results and sorting", () => {
  it("确认框取消、结果未知与超时分别归类，其它错误按失败处理", () => {
    expect(classifyWriteError("access.confirm_declined")).toBe("cancelled");
    expect(classifyWriteError("remote.state_unknown")).toBe("unknown");
    expect(classifyWriteError("remote.service_timeout")).toBe("unknown");
    expect(classifyWriteError("remote.service_protected")).toBe("failed");
  });

  it("点同一列翻转方向，换列时从升序开始", () => {
    const start = { key: "pid" as const, dir: "asc" as const };
    expect(nextSort(start, "pid")).toEqual({ key: "pid", dir: "desc" });
    expect(nextSort(start, "name")).toEqual({ key: "name", dir: "asc" });
  });
});
