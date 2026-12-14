import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "@/i18n";
import { RemoteOpsService, type ProcessDTO, type ProcessListDTO } from "@/mygo";
import type { RemoteTarget, WriteResult } from "./InventoryPanel";
import { ProcessesPanel } from "./ProcessesPanel";

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());

const processes = vi.mocked(RemoteOpsService.processes);
const killProcess = vi.mocked(RemoteOpsService.killProcess);

const BASE: RemoteTarget = {
  assetId: "a1",
  credentialId: "c1",
  isAuthorized: true,
  configured: true,
  protocol: "winrm",
  readOnly: false,
};
const COLLECTED = "2026-12-07T05:00:00Z";

function proc(over: Partial<ProcessDTO> & Pick<ProcessDTO, "pid" | "name">): ProcessDTO {
  return {
    user: "ops",
    cpuSeconds: 12.5,
    workingSetBytes: 64 * 1024 * 1024,
    startedAt: "2026-12-01T00:00:00Z",
    commandLine: null,
    commandLineAvailable: false,
    protected: false,
    ...over,
  };
}

function list(items: ProcessDTO[]): ProcessListDTO {
  return { collectedAt: COLLECTED, items };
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
  return <ProcessesPanel target={target} result={result} onResult={setResult} />;
}

function mount(overrides: Partial<RemoteTarget> = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const ui = (target: RemoteTarget) => (
    <I18nProvider>
      <QueryClientProvider client={client}>
        <Host key={target.assetId} target={target} />
      </QueryClientProvider>
    </I18nProvider>
  );
  const view = render(ui({ ...BASE, ...overrides }));
  return { ...view, switchTo: (next: Partial<RemoteTarget>) => view.rerender(ui({ ...BASE, ...next })) };
}

beforeEach(() => {
  processes.mockReset();
  killProcess.mockReset();
});

describe("进程 Tab：列表与交互", () => {
  it("按纯文本渲染目标主机提供的进程名与命令行，不产生 HTML 元素", async () => {
    processes.mockResolvedValue(
      list([proc({ pid: 4321, name: "<img src=x onerror=alert(1)>", commandLine: "<script>alert(2)</script> --x" })]),
    );
    mount();
    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
    expect(screen.getByText("<script>alert(2)</script> --x")).toBeInTheDocument();
    expect(document.querySelector("img, script")).toBeNull();
  });

  it("搜索同时匹配 PID、名称、用户与命令行，且不区分大小写", async () => {
    const user = userEvent.setup();
    processes.mockResolvedValue(
      list([
        proc({ pid: 100, name: "svchost.exe", user: "SYSTEM" }),
        proc({ pid: 200, name: "notepad.exe", user: "ops", commandLine: "notepad.exe C:\\notes.txt" }),
      ]),
    );
    mount();
    await screen.findByRole("table", { name: "进程列表" });
    const search = screen.getByRole("searchbox", { name: "搜索进程" });

    await user.type(search, "system");
    expect(screen.getByText("svchost.exe")).toBeInTheDocument();
    expect(screen.queryByText("notepad.exe")).toBeNull();

    await user.clear(search);
    await user.type(search, "NOTES");
    expect(screen.getByText("notepad.exe")).toBeInTheDocument();
    expect(screen.queryByText("svchost.exe")).toBeNull();

    await user.clear(search);
    await user.type(search, "zzz");
    expect(screen.getByText("没有匹配的进程。")).toBeInTheDocument();
  });

  it("点击列头切换排序方向，并通过 aria-sort 暴露当前排序", async () => {
    const user = userEvent.setup();
    processes.mockResolvedValue(list([proc({ pid: 1, name: "b.exe" }), proc({ pid: 2, name: "a.exe" })]));
    mount();
    await screen.findByRole("table", { name: "进程列表" });
    const header = screen.getByRole("columnheader", { name: "名称" });
    expect(header).toHaveAttribute("aria-sort", "none");

    await user.click(within(header).getByRole("button"));
    expect(header).toHaveAttribute("aria-sort", "ascending");
    expect(screen.getAllByText(/\.exe$/).map((el) => el.textContent)).toEqual(["a.exe", "b.exe"]);

    await user.click(within(header).getByRole("button"));
    expect(header).toHaveAttribute("aria-sort", "descending");
    expect(screen.getAllByText(/\.exe$/).map((el) => el.textContent)).toEqual(["b.exe", "a.exe"]);
  });

  it("受保护进程显示标识并禁用结束按钮，普通进程可以结束", async () => {
    processes.mockResolvedValue(
      list([proc({ pid: 4, name: "System", protected: true }), proc({ pid: 900, name: "notepad.exe" })]),
    );
    mount();
    await screen.findByRole("table", { name: "进程列表" });
    expect(screen.getByText("受保护")).toBeInTheDocument();
    const [systemKill, notepadKill] = screen.getAllByRole("button", { name: "结束进程" });
    expect(systemKill).toBeDisabled();
    expect(notepadKill).toBeEnabled();
  });

  it("只读模式下结束进程按钮禁用，并把只读提示挂为按钮的描述", async () => {
    processes.mockResolvedValue(list([proc({ pid: 900, name: "notepad.exe" })]));
    mount({ readOnly: true });
    expect(await screen.findByText("只读模式：结束进程、启停服务等写操作已禁用，列表仍可查看。")).toBeInTheDocument();
    const kill = await screen.findByRole("button", { name: "结束进程" });
    expect(kill).toBeDisabled();
    expect(kill).toHaveAccessibleDescription(/只读模式/);
  });

  it("结束进程按列表记录的身份调用 killProcess，审计不完整时给出警告并重新核对列表", async () => {
    const user = userEvent.setup();
    processes.mockResolvedValue(list([proc({ pid: 900, name: "notepad.exe", startedAt: "2026-12-01T00:00:00Z" })]));
    killProcess.mockResolvedValue({ result: "ok", auditIncomplete: true });
    mount();
    await user.click(await screen.findByRole("button", { name: "结束进程" }));

    await waitFor(() =>
      expect(killProcess).toHaveBeenCalledWith({
        assetId: "a1",
        credentialId: "c1",
        pid: 900,
        name: "notepad.exe",
        startedAt: "2026-12-01T00:00:00Z",
      }),
    );
    expect(await screen.findByText("操作已执行，但审计记录不完整，请到审计页核对；请勿重复执行。")).toBeInTheDocument();
    await waitFor(() => expect(processes).toHaveBeenCalledTimes(2));
  });

  it("用户在系统确认框取消：提示已取消，且不重新查询列表", async () => {
    const user = userEvent.setup();
    processes.mockResolvedValue(list([proc({ pid: 900, name: "notepad.exe" })]));
    killProcess.mockRejectedValue(callError("access.confirm_declined"));
    mount();
    await user.click(await screen.findByRole("button", { name: "结束进程" }));
    expect(await screen.findByText("已取消，未做任何更改。")).toBeInTheDocument();
    expect(processes).toHaveBeenCalledTimes(1);
  });

  it("结果未知：提示需要核对，并重新查询列表", async () => {
    const user = userEvent.setup();
    processes.mockResolvedValue(list([proc({ pid: 900, name: "notepad.exe" })]));
    killProcess.mockRejectedValue(callError("remote.state_unknown"));
    mount();
    await user.click(await screen.findByRole("button", { name: "结束进程" }));
    expect(await screen.findByText("结果未知：操作可能已执行，请刷新核对，不要重复执行。")).toBeInTheDocument();
    await waitFor(() => expect(processes).toHaveBeenCalledTimes(2));
  });

  it("未授权设备不发起查询，只显示未授权说明", async () => {
    mount({ isAuthorized: false });
    expect(await screen.findByText("设备未授权，远程入口已禁用。请到「终端」标签页完成授权后再查看。")).toBeInTheDocument();
    expect(processes).not.toHaveBeenCalled();
  });

  it("SSH 设备显示协议不支持，且不调用后端", async () => {
    mount({ protocol: "ssh" });
    expect(await screen.findByText("该设备的远程协议（ssh）暂不支持进程与服务的结构化查询。")).toBeInTheDocument();
    expect(processes).not.toHaveBeenCalled();
  });

  it("千级进程只渲染可视区附近的行", async () => {
    const many = Array.from({ length: 2000 }, (_, i) => proc({ pid: i + 1, name: `p${i + 1}.exe` }));
    processes.mockResolvedValue(list(many));
    mount();
    await screen.findByRole("table", { name: "进程列表" });
    expect(screen.getByText(/共 2000 项/)).toBeInTheDocument();
    const rendered = screen.getAllByRole("row").length;
    expect(rendered).toBeGreaterThan(10);
    expect(rendered).toBeLessThan(60);
  });

  it("查询失败显示错误与重试按钮，重试会重新查询", async () => {
    const user = userEvent.setup();
    processes
      .mockRejectedValueOnce(callError("remote.output_too_large"))
      .mockResolvedValueOnce(list([proc({ pid: 900, name: "notepad.exe" })]));
    mount();
    await user.click(await screen.findByRole("button", { name: "重试" }));
    expect(await screen.findByRole("table", { name: "进程列表" })).toBeInTheDocument();
    expect(processes).toHaveBeenCalledTimes(2);
  });

  it("定时刷新默认关闭", async () => {
    processes.mockResolvedValue(list([]));
    mount();
    await screen.findByText("没有进程数据。");
    expect(screen.getByRole("checkbox", { name: "定时刷新（每 30 秒）" })).not.toBeChecked();
  });

  it("切换设备后不沿用旧设备的进程，并按新设备重新查询", async () => {
    processes.mockImplementation(async (assetId: string) =>
      list(assetId === "a1" ? [proc({ pid: 1, name: "only-on-a1.exe" })] : [proc({ pid: 2, name: "only-on-a2.exe" })]),
    );
    const view = mount();
    expect(await screen.findByText("only-on-a1.exe")).toBeInTheDocument();

    view.switchTo({ assetId: "a2" });
    expect(await screen.findByText("only-on-a2.exe")).toBeInTheDocument();
    expect(screen.queryByText("only-on-a1.exe")).toBeNull();
    expect(processes).toHaveBeenLastCalledWith("a2", "c1");
  });
});
