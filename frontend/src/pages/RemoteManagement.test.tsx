import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());
vi.mock("@/lib/runtime", () => ({ hasRuntime: () => true }));
// Channel 只保存回调；测试里直接调用 onmessage 模拟后端推送分片。
vi.mock("mygo-runtime", () => ({
  isCallError: (e: unknown) => e instanceof Error && e.name === "CallError",
  isMyGo: () => true,
  Channel: class {
    constructor(public onmessage?: (v: unknown) => void) {}
  },
}));

// 终端替身：jsdom 没有 WebGL；与 lib/terminalSession.test.ts 同一套替身。
vi.mock("@xterm/addon-webgl", () => ({
  WebglAddon: class {
    activate() {}
    dispose() {}
    onContextLoss() {
      return { dispose() {} };
    }
  },
}));
vi.mock("@xterm/addon-fit", () => ({
  FitAddon: class {
    activate() {}
    dispose() {}
    fit() {}
  },
}));

import { I18nProvider } from "@/i18n";
import * as mygo from "@/mygo";
import { ThemeProvider } from "@/lib/theme";
import { LinkConfirm, RemoteManagement } from "./RemoteManagement";

type Mock = ReturnType<typeof vi.fn>;
type Chan = { onmessage?: (chunk: unknown) => void };
const assets = mygo.AssetService as unknown as Record<"list", Mock>;
const creds = mygo.CredentialService as unknown as Record<"list", Mock>;
const conns = mygo.DeviceConnService as unknown as Record<"get", Mock>;
const remote = mygo.RemoteOpsService as unknown as Record<"exec" | "systemInfo" | "openTerminal" | "terminalClose", Mock>;
const system = mygo.SystemService as unknown as Record<"openExternal", Mock>;

const asset: mygo.Asset = {
  id: "a1",
  source: "ldap",
  hostname: "lab-win01",
  ip: "10.0.0.5",
  authorization: "authorized",
  tags: [],
  favorite: false,
  fieldSources: {},
  createdAt: "2026-12-01T00:00:00Z",
  updatedAt: "2026-12-01T00:00:00Z",
};
const cred = { id: "c1", name: "lab-admin", kind: "password", username: "Administrator" } as mygo.CredentialDTO;

function conn(over: Partial<mygo.DeviceConnDTO>): mygo.DeviceConnDTO {
  return { assetId: "a1", configured: true, protocol: "winrm", port: 5985, https: false, winrmAuth: "negotiate", skipVerify: false, caPem: "", defaultCredentialId: "c1", ...over } as mygo.DeviceConnDTO;
}

function callError(code: string, message = "m"): Error {
  const e = new Error(JSON.stringify({ code, message, retryable: false }));
  e.name = "CallError";
  return e;
}

function renderPage(ui: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <I18nProvider>
      <ThemeProvider>
        <QueryClientProvider client={client}>{ui}</QueryClientProvider>
      </ThemeProvider>
    </I18nProvider>,
  );
}

// 设备下拉框由异步目录查询填充：等选项出现后再选，避免在列表到达前选择。
async function pickDevice(user: ReturnType<typeof userEvent.setup>) {
  await screen.findByRole("option", { name: /lab-win01/ });
  await user.selectOptions(screen.getByLabelText("设备"), "a1");
}

beforeEach(() => {
  vi.clearAllMocks();
  assets.list.mockResolvedValue({ items: [asset], total: 1, offset: 0, limit: 200 });
  creds.list.mockResolvedValue([cred]);
});

describe("远程管理页", () => {
  it("目录读取失败时显示错误，不列出设备", async () => {
    assets.list.mockRejectedValue(callError("remote.failed"));
    renderPage(<RemoteManagement />);
    expect(await screen.findByText("远程操作失败")).toBeInTheDocument();
    expect(screen.queryByText("lab-win01")).toBeNull();
  });

  it("设备未配置远程连接：提示未配置，不出现命令输出与查询按钮", async () => {
    const user = userEvent.setup();
    conns.get.mockResolvedValue(conn({ configured: false, protocol: "", defaultCredentialId: "" }));
    renderPage(<RemoteManagement />);
    await pickDevice(user);
    expect(await screen.findByText("该设备尚未配置远程连接参数，无法远程操作。")).toBeInTheDocument();
    expect(screen.queryByRole("log", { name: "命令输出" })).toBeNull();
    expect(screen.queryByRole("button", { name: "查询" })).toBeNull();
  });

  it("WinRM 设备：没有交互终端，命令可选 PowerShell，系统信息按需查询", async () => {
    const user = userEvent.setup();
    conns.get.mockResolvedValue(conn({ protocol: "winrm" }));
    remote.systemInfo.mockResolvedValue({
      computerName: "WIN-LAB01",
      osCaption: "Windows Server 2022",
      osVersion: "10.0.20348",
      osBuild: "20348",
      servicePack: "",
      updateRevision: 1,
      lastBoot: "2026-12-01 08:00",
      manufacturer: "VMware",
      model: "VM",
      memoryBytes: 8 * 1024 ** 3,
      cpuName: "Xeon",
      cpuCores: 4,
    } as mygo.DeviceSystemInfoDTO);
    renderPage(<RemoteManagement />);
    await pickDevice(user);
    expect(await screen.findByRole("checkbox", { name: "以 PowerShell 执行" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "新建终端" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "查询" }));
    expect(remote.systemInfo).toHaveBeenCalledWith("a1", "c1");
    expect(await screen.findByText("WIN-LAB01")).toBeInTheDocument();
    expect(screen.getByText("8.0 GiB")).toBeInTheDocument();
  });

  it("SSH 设备：提供交互终端入口，不提供 PowerShell 与系统信息", async () => {
    const user = userEvent.setup();
    conns.get.mockResolvedValue(conn({ protocol: "ssh", port: 22 }));
    renderPage(<RemoteManagement />);
    await pickDevice(user);
    expect(await screen.findByRole("button", { name: "新建终端" })).toBeInTheDocument();
    expect(screen.queryByRole("checkbox", { name: "以 PowerShell 执行" })).toBeNull();
    expect(screen.queryByRole("button", { name: "查询" })).toBeNull();
    expect(screen.getByText("只有 WinRM 设备提供系统信息查询。")).toBeInTheDocument();
  });

  it("WinRM 命令：中文输出跨分片按 UTF-8 拼接，PowerShell 标记随请求发送", async () => {
    const user = userEvent.setup();
    conns.get.mockResolvedValue(conn({ protocol: "winrm" }));
    // 「中」的三个 UTF-8 字节被切在两个分片之间。
    remote.exec.mockImplementation(async (_dto: unknown, ch: Chan) => {
      ch.onmessage?.({ stream: "stdout", data: btoa(String.fromCharCode(0xe4, 0xb8)) });
      ch.onmessage?.({ stream: "stdout", data: btoa(String.fromCharCode(0xad, 0x0a)) });
      return { exitCode: 0 };
    });
    renderPage(<RemoteManagement />);
    await pickDevice(user);
    await user.type(await screen.findByLabelText("命令"), "echo 中文");
    await user.click(screen.getByRole("checkbox", { name: "以 PowerShell 执行" }));
    await user.click(screen.getByRole("button", { name: "执行" }));
    expect(remote.exec).toHaveBeenCalledWith({ assetId: "a1", credentialId: "c1", line: "echo 中文", powerShell: true }, expect.anything());
    expect(await screen.findByRole("log", { name: "命令输出" })).toHaveTextContent("中");
    expect((await screen.findAllByText("退出码 0")).length).toBeGreaterThan(0);
  });

  it("没有可选凭据且设备没有默认凭据：执行按钮禁用", async () => {
    const user = userEvent.setup();
    conns.get.mockResolvedValue(conn({ protocol: "winrm", defaultCredentialId: "" }));
    renderPage(<RemoteManagement />);
    await pickDevice(user);
    await user.type(await screen.findByLabelText("命令"), "hostname");
    expect(screen.getByRole("button", { name: "执行" })).toBeDisabled();
  });
});

describe("外部链接确认框", () => {
  it("取消时不打开链接", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    renderPage(<LinkConfirm url="https://example.com/a" onClose={onClose} />);
    expect(screen.getByText("https://example.com/a")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "取消" }));
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(system.openExternal).not.toHaveBeenCalled();
  });

  it("确认后才交给 SystemService.OpenExternal（协议校验在 Go 侧）", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    system.openExternal.mockResolvedValue(undefined);
    renderPage(<LinkConfirm url="https://example.com/a" onClose={onClose} />);
    await user.click(screen.getByRole("button", { name: "在浏览器中打开" }));
    expect(system.openExternal).toHaveBeenCalledWith("https://example.com/a");
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
  });
});

describe("终端会话的释放", () => {
  const matchMediaOrig = window.matchMedia;

  beforeEach(() => {
    // jsdom 没有 matchMedia 与 ResizeObserver；xterm 的 open() 会读取前者。
    Object.defineProperty(window, "matchMedia", {
      configurable: true,
      writable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: () => false,
      }),
    });
    vi.stubGlobal(
      "ResizeObserver",
      class {
        observe() {}
        unobserve() {}
        disconnect() {}
      },
    );
    // 远端会话保持运行，直到页面调用 terminalClose。
    remote.openTerminal.mockImplementation(() => new Promise(() => {}));
    remote.terminalClose.mockResolvedValue(undefined);
  });

  afterEach(() => {
    Object.defineProperty(window, "matchMedia", { configurable: true, writable: true, value: matchMediaOrig });
    vi.unstubAllGlobals();
  });

  async function openTerminals(user: ReturnType<typeof userEvent.setup>, count: number) {
    conns.get.mockResolvedValue(conn({ protocol: "ssh", port: 22 }));
    const page = renderPage(<RemoteManagement />);
    await pickDevice(user);
    for (let i = 0; i < count; i++) {
      await user.click(await screen.findByRole("button", { name: "新建终端" }));
    }
    await waitFor(() => expect(remote.openTerminal).toHaveBeenCalledTimes(count));
    const sessionIds = remote.openTerminal.mock.calls.map((c) => (c[0] as { sessionId: string }).sessionId);
    return { ...page, sessionIds };
  }

  it("关闭标签时结束该标签的远端会话；随后卸载页面不再重复关闭", async () => {
    const user = userEvent.setup();
    const { sessionIds, unmount } = await openTerminals(user, 1);
    await user.click(screen.getByRole("button", { name: "关闭 lab-win01 的终端" }));
    expect(remote.terminalClose).toHaveBeenCalledWith(sessionIds[0]);
    expect(screen.queryByRole("button", { name: "关闭 lab-win01 的终端" })).toBeNull();
    unmount();
    expect(remote.terminalClose).toHaveBeenCalledTimes(1);
  });

  it("卸载页面时结束全部仍在运行的远端会话", async () => {
    const user = userEvent.setup();
    const { sessionIds, unmount } = await openTerminals(user, 2);
    unmount();
    expect(remote.terminalClose).toHaveBeenCalledTimes(2);
    expect(new Set(remote.terminalClose.mock.calls.map((c) => c[0]))).toEqual(new Set(sessionIds));
  });
});
