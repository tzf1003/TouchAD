import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "@/i18n";
import { RemoteOpsService, type ServiceDTO, type ServiceListDTO } from "@/mygo";
import type { RemoteTarget, WriteResult } from "./InventoryPanel";
import { ServicesPanel } from "./ServicesPanel";

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());

const services = vi.mocked(RemoteOpsService.services);
const controlService = vi.mocked(RemoteOpsService.controlService);
const setServiceStartType = vi.mocked(RemoteOpsService.setServiceStartType);

const BASE: RemoteTarget = {
  assetId: "a1",
  credentialId: "c1",
  isAuthorized: true,
  configured: true,
  protocol: "winrm",
  readOnly: false,
};
const COLLECTED = "2026-12-07T05:00:00Z";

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

function list(items: ServiceDTO[]): ServiceListDTO {
  return { collectedAt: COLLECTED, items };
}

/** 覆盖各类状态的样本：受保护运行中、受保护已停止、已禁用、延迟自动启动、显示名含 HTML。 */
function fixture(): ServiceListDTO {
  return list([
    svc({ name: "Spooler", displayName: "Print Spooler" }),
    svc({ name: "WinRM", displayName: "Windows Remote Management", protected: true }),
    svc({ name: "EventLog", displayName: "Windows Event Log", state: "Stopped", protected: true }),
    svc({ name: "wuauserv", displayName: "Windows Update", state: "Stopped", startType: "manual", runAs: "" }),
    svc({ name: "DiagTrack", displayName: "<b>Telemetry</b>", state: "Stopped", startType: "disabled" }),
    svc({ name: "WSearch", displayName: "Windows Search", startType: "automatic", delayedAutoStart: true }),
  ]);
}

/** 与后端 AppError 线格式一致的 CallError；hint 可选。 */
function callError(code: string, hint?: string): Error {
  const e = new Error(JSON.stringify({ code, message: code, retryable: false, hint }));
  e.name = "CallError";
  return e;
}

/** 与页面一致：写结果由外部持有（页面按设备整页重挂载，故按 assetId 键控），面板本身不保存结果。 */
function Host({ target }: { target: RemoteTarget }) {
  const [result, setResult] = useState<WriteResult | null>(null);
  return <ServicesPanel target={target} result={result} onResult={setResult} />;
}

function mount(overrides: Partial<RemoteTarget> = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const target = { ...BASE, ...overrides };
  render(
    <I18nProvider>
      <QueryClientProvider client={client}>
        <Host key={target.assetId} target={target} />
      </QueryClientProvider>
    </I18nProvider>,
  );
}

/** 取服务名所在的表格行；行内按钮通过 within 查找，避免跨行误点。 */
function rowOf(name: string): HTMLElement {
  const row = screen.getByText(name).closest('[role="row"]');
  if (!(row instanceof HTMLElement)) throw new Error(`找不到服务行：${name}`);
  return row;
}

beforeEach(() => {
  services.mockReset();
  controlService.mockReset();
  setServiceStartType.mockReset();
});

describe("服务 Tab：列表与交互", () => {
  it("显示名按纯文本呈现，状态与启动类型可读", async () => {
    services.mockResolvedValue(fixture());
    mount();
    expect(await screen.findByText("<b>Telemetry</b>")).toBeInTheDocument();
    expect(document.querySelector("b")).toBeNull();
    expect(within(rowOf("Spooler")).getByText("运行中")).toBeInTheDocument();
    expect(within(rowOf("wuauserv")).getByText("已停止")).toBeInTheDocument();
    expect(within(rowOf("WSearch")).getByText("自动（延迟）")).toBeInTheDocument();
  });

  it("搜索匹配服务名与显示名", async () => {
    const user = userEvent.setup();
    services.mockResolvedValue(fixture());
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    await user.type(screen.getByRole("searchbox", { name: "搜索服务" }), "remote");
    expect(screen.getByText("WinRM")).toBeInTheDocument();
    expect(screen.queryByText("Spooler")).toBeNull();
  });

  it("按状态筛选只显示匹配的服务", async () => {
    const user = userEvent.setup();
    services.mockResolvedValue(fixture());
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    await user.selectOptions(screen.getByRole("combobox", { name: "按状态筛选" }), "stopped");
    expect(screen.getByText("wuauserv")).toBeInTheDocument();
    expect(screen.queryByText("Spooler")).toBeNull();
  });

  it("按启动类型筛选：延迟自动启动与普通自动分开", async () => {
    const user = userEvent.setup();
    services.mockResolvedValue(fixture());
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    await user.selectOptions(screen.getByRole("combobox", { name: "按启动类型筛选" }), "delayed");
    expect(screen.getByText("WSearch")).toBeInTheDocument();
    expect(screen.queryByText("Spooler")).toBeNull();
  });

  it("受保护运行中的服务：停止、重启与修改启动类型禁用，并显示受保护标识", async () => {
    services.mockResolvedValue(fixture());
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    const row = rowOf("WinRM");
    expect(within(row).getByText("受保护")).toBeInTheDocument();
    expect(within(row).getByRole("button", { name: "停止" })).toBeDisabled();
    expect(within(row).getByRole("button", { name: "重启" })).toBeDisabled();
    expect(within(row).getByRole("button", { name: "修改启动类型" })).toBeDisabled();
  });

  it("受保护且已停止的服务仍可启动", async () => {
    services.mockResolvedValue(fixture());
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    expect(within(rowOf("EventLog")).getByRole("button", { name: "启动" })).toBeEnabled();
  });

  it("已禁用服务不能直接启动，但仍可修改启动类型", async () => {
    services.mockResolvedValue(fixture());
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    expect(within(rowOf("DiagTrack")).getByRole("button", { name: "启动" })).toBeDisabled();
    expect(within(rowOf("DiagTrack")).getByRole("button", { name: "修改启动类型" })).toBeEnabled();
  });

  it("延迟自动启动的启动类型不可修改", async () => {
    services.mockResolvedValue(fixture());
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    expect(within(rowOf("WSearch")).getByRole("button", { name: "修改启动类型" })).toBeDisabled();
  });

  it("启动已停止的服务：调用 controlService，完成后提示并重新查询", async () => {
    const user = userEvent.setup();
    services.mockResolvedValue(fixture());
    controlService.mockResolvedValue({ result: "ok", auditIncomplete: false });
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    await user.click(within(rowOf("wuauserv")).getByRole("button", { name: "启动" }));

    await waitFor(() =>
      expect(controlService).toHaveBeenCalledWith({ assetId: "a1", credentialId: "c1", name: "wuauserv", action: "start" }),
    );
    expect(await screen.findByText("操作已完成，列表已刷新。")).toBeInTheDocument();
    await waitFor(() => expect(services).toHaveBeenCalledTimes(2));
  });

  it("审计不完整：写操作结果给出明确警告", async () => {
    const user = userEvent.setup();
    services.mockResolvedValue(fixture());
    controlService.mockResolvedValue({ result: "ok", auditIncomplete: true });
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    await user.click(within(rowOf("wuauserv")).getByRole("button", { name: "启动" }));
    expect(await screen.findByText("操作已执行，但审计记录不完整，请到审计页核对；请勿重复执行。")).toBeInTheDocument();
  });

  it("依赖服务阻止停止：显示后端给出的依赖提示", async () => {
    const user = userEvent.setup();
    services.mockResolvedValue(fixture());
    controlService.mockRejectedValue(callError("remote.service_dependents", "运行中的依赖服务：W32Time"));
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    await user.click(within(rowOf("Spooler")).getByRole("button", { name: "停止" }));
    expect(await screen.findByText("运行中的依赖服务：W32Time")).toBeInTheDocument();
  });

  it("同设备一次写操作进行中，其它行的写按钮全部禁用，直到结果返回", async () => {
    const user = userEvent.setup();
    services.mockResolvedValue(fixture());
    let finish!: (r: { result: string; auditIncomplete: boolean }) => void;
    controlService.mockReturnValueOnce(
      new Promise((resolve) => {
        finish = resolve;
      }),
    );
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    await user.click(within(rowOf("wuauserv")).getByRole("button", { name: "启动" }));

    await waitFor(() => expect(within(rowOf("Spooler")).getByRole("button", { name: "停止" })).toBeDisabled());
    expect(within(rowOf("WSearch")).getByRole("button", { name: "重启" })).toBeDisabled();

    finish({ result: "ok", auditIncomplete: false });
    expect(await screen.findByText("操作已完成，列表已刷新。")).toBeInTheDocument();
  });

  it("修改启动类型：对话框内选择后经 setServiceStartType 应用；未改动时不可应用", async () => {
    const user = userEvent.setup();
    services.mockResolvedValue(fixture());
    setServiceStartType.mockResolvedValue({ result: "ok", auditIncomplete: false });
    mount();
    await screen.findByRole("table", { name: "服务列表" });
    await user.click(within(rowOf("wuauserv")).getByRole("button", { name: "修改启动类型" }));

    const dialog = await screen.findByRole("dialog");
    const apply = within(dialog).getByRole("button", { name: "应用" });
    expect(apply).toBeDisabled();

    await user.selectOptions(within(dialog).getByLabelText("启动类型"), "automatic");
    expect(apply).toBeEnabled();
    await user.click(apply);
    await waitFor(() =>
      expect(setServiceStartType).toHaveBeenCalledWith({
        assetId: "a1",
        credentialId: "c1",
        name: "wuauserv",
        startType: "automatic",
      }),
    );
  });

  it("只读模式：写按钮禁用并显示只读提示", async () => {
    services.mockResolvedValue(fixture());
    mount({ readOnly: true });
    expect(await screen.findByText("只读模式：结束进程、启停服务等写操作已禁用，列表仍可查看。")).toBeInTheDocument();
    await screen.findByRole("table", { name: "服务列表" });
    expect(within(rowOf("wuauserv")).getByRole("button", { name: "启动" })).toBeDisabled();
    expect(within(rowOf("wuauserv")).getByRole("button", { name: "修改启动类型" })).toBeDisabled();
  });

  it("未授权设备不发起查询", async () => {
    mount({ isAuthorized: false });
    expect(await screen.findByText("设备未授权，远程入口已禁用。请到「终端」标签页完成授权后再查看。")).toBeInTheDocument();
    expect(services).not.toHaveBeenCalled();
  });

  it("SSH 设备显示协议不支持，且不调用后端", async () => {
    mount({ protocol: "ssh" });
    expect(await screen.findByText("该设备的远程协议（ssh）暂不支持进程与服务的结构化查询。")).toBeInTheDocument();
    expect(services).not.toHaveBeenCalled();
  });
});
