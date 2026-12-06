import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const xtermCapture = vi.hoisted(() => ({
  linkHandlers: [] as Array<{ activate: (e: MouseEvent, text: string, range: never) => void }>,
}));

vi.mock("@xterm/xterm", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@xterm/xterm")>();
  class TrackedTerminal extends actual.Terminal {
    constructor(options?: ConstructorParameters<typeof actual.Terminal>[0]) {
      super(options);
      if (options?.linkHandler) {
        xtermCapture.linkHandlers.push(options.linkHandler as (typeof xtermCapture.linkHandlers)[number]);
      }
    }
  }
  return { ...actual, Terminal: TrackedTerminal };
});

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
import { RemoteManagement } from "./RemoteManagement";

type Mock = ReturnType<typeof vi.fn>;
type Chan = { onmessage?: (chunk: unknown) => void };
const assets = mygo.AssetService as unknown as Record<"list" | "scope" | "authorizePreview" | "setAuthorized", Mock>;
const access = mygo.AccessService as unknown as Record<"state", Mock>;
const creds = mygo.CredentialService as unknown as Record<"list", Mock>;
const conns = mygo.DeviceConnService as unknown as Record<"get" | "save" | "delete", Mock>;
const remoteSvc = mygo.RemoteService as unknown as Record<"sessions" | "disconnect", Mock>;
const remote = mygo.RemoteOpsService as unknown as Record<"exec" | "systemInfo" | "openTerminal" | "terminalClose", Mock>;
const system = mygo.SystemService as unknown as Record<"openExternal", Mock>;
const remoteEvents = mygo.events.remoteStatus as unknown as { emit: (p: unknown) => void };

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
  xtermCapture.linkHandlers = [];
  access.state.mockResolvedValue({ readOnly: false, distinctApprover: false, startReadOnly: true, defaultMinutes: 45, maxMinutes: 480 });
  assets.list.mockResolvedValue({ items: [asset], total: 1, offset: 0, limit: 200 });
  assets.scope.mockResolvedValue({ authorized: true, excluded: false, ruleKind: "ou", rulePattern: "ou=workstations,dc=corp,dc=example" });
  creds.list.mockResolvedValue([cred]);
  remoteSvc.sessions.mockResolvedValue([]);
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

describe("终端会话的释放与外部链接", () => {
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

  function linkHandler() {
    const handler = xtermCapture.linkHandlers[0];
    if (!handler) throw new Error("expected terminal linkHandler");
    return handler;
  }

  it("点击终端中的外链直接交给 SystemService.OpenExternal（走 Go 原生确认框），不弹页内对话框", async () => {
    const user = userEvent.setup();
    system.openExternal.mockResolvedValue(undefined);
    await openTerminals(user, 1);
    const handler = linkHandler();

    act(() => {
      handler.activate(new MouseEvent("click"), "javascript:alert(1)", {} as never);
    });
    expect(system.openExternal).not.toHaveBeenCalled();

    act(() => {
      handler.activate(new MouseEvent("click"), "https://example.com/a", {} as never);
    });
    await waitFor(() => expect(system.openExternal).toHaveBeenCalledWith("https://example.com/a"));
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("原生确认框取消外链时显示已取消提示，不显示错误态", async () => {
    const user = userEvent.setup();
    system.openExternal.mockRejectedValue(callError("access.confirm_declined"));
    await openTerminals(user, 1);
    const handler = linkHandler();

    act(() => {
      handler.activate(new MouseEvent("click"), "https://example.com/cancel", {} as never);
    });
    expect(await screen.findByText("已取消")).toBeInTheDocument();
    expect(screen.queryByText("无法打开外部链接")).toBeNull();
  });

  it("打开外链失败（非取消）时显示本地化错误提示", async () => {
    const user = userEvent.setup();
    system.openExternal.mockRejectedValue(callError("system.external_url.invalid"));
    await openTerminals(user, 1);
    const handler = linkHandler();

    act(() => {
      handler.activate(new MouseEvent("click"), "https://example.com/fail", {} as never);
    });
    expect(await screen.findByText("无法打开外部链接")).toBeInTheDocument();
    expect(screen.getByText("只允许打开 http/https 链接，且长度不能超过 2048 字节或包含控制字符")).toBeInTheDocument();
  });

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

  it("命令执行中切换设备：旧设备的在飞分片与结果不写入新设备，新设备可立即执行", async () => {
    const user = userEvent.setup();
    const other: mygo.Asset = { ...asset, id: "a2", hostname: "lab-win02", ip: "10.0.0.6" };
    assets.list.mockResolvedValue({ items: [asset, other], total: 2, offset: 0, limit: 200 });
    conns.get.mockImplementation(async (id: string) => conn({ assetId: id }));
    // 第一条命令保持在飞：先推送一个分片，切换设备后再推送迟到分片并结束 RPC。
    let chan: Chan = {};
    let finish: (r: { exitCode: number }) => void = () => {};
    remote.exec.mockImplementation(
      (_dto: unknown, ch: Chan) =>
        new Promise((resolve) => {
          chan = ch;
          finish = resolve;
        }),
    );

    renderPage(<RemoteManagement />);
    await pickDevice(user);
    await user.type(await screen.findByLabelText("命令"), "uptime");
    await user.click(screen.getByRole("button", { name: "执行" }));
    await waitFor(() => expect(remote.exec).toHaveBeenCalledTimes(1));
    act(() => chan.onmessage?.({ stream: "stdout", data: btoa("old-host\n") }));
    expect(await screen.findByRole("log", { name: "命令输出" })).toHaveTextContent("old-host");

    await user.selectOptions(screen.getByLabelText("设备"), "a2");
    await waitFor(() => expect(screen.queryByText(/old-host/)).toBeNull());
    // 切换后运行态随设备重置，新设备可以直接执行（旧命令仍在飞）
    expect(screen.getByRole("button", { name: "执行" })).toBeEnabled();

    // 旧命令的迟到分片与结果不得出现在新设备上
    act(() => chan.onmessage?.({ stream: "stdout", data: btoa("late-old\n") }));
    await act(async () => finish({ exitCode: 0 }));
    expect(screen.queryByText(/late-old/)).toBeNull();
    expect(screen.queryByText("退出码 0")).toBeNull();
  });
});

describe("远程管理页：授权状态、连接配置与会话同步", () => {
  it("展示设备授权原因、IP 来源与时间；只读模式下「授权…」禁用，「撤销授权」仍可用", async () => {
    const user = userEvent.setup();
    access.state.mockResolvedValue({ readOnly: true, distinctApprover: false, startReadOnly: true, defaultMinutes: 45, maxMinutes: 480 });
    assets.list.mockResolvedValue({
      items: [
        {
          ...asset,
          authorization: "unauthorized",
          fieldSources: { ip: { source: "probe", at: "2026-12-02T03:04:00Z" } },
        },
      ],
      total: 1,
      offset: 0,
      limit: 200,
    });
    assets.scope.mockResolvedValue({ authorized: false, excluded: false, reason: "域不在范围内" });
    conns.get.mockResolvedValue(conn({ configured: false, protocol: "", defaultCredentialId: "" }));

    const { unmount } = renderPage(<RemoteManagement />);
    await pickDevice(user);
    expect(await screen.findByText("未授权")).toBeInTheDocument();
    expect(screen.getByText("所在域尚未纳入远程管理范围")).toBeInTheDocument();
    expect(screen.getByText(/IP 10\.0\.0\.5（来源：探测/)).toBeInTheDocument();
    const authBtn = screen.getByRole("button", { name: "授权…" });
    expect(authBtn).toBeDisabled();
    expect(authBtn).toHaveAttribute("aria-describedby");
    unmount();

    // 已授权设备在只读模式下仍允许撤销授权（T4），并列出将断开的会话数。
    assets.list.mockResolvedValue({ items: [asset], total: 1, offset: 0, limit: 200 });
    assets.scope.mockResolvedValue({ authorized: true, excluded: false, ruleKind: "ou", rulePattern: "ou=workstations,dc=corp,dc=example" });
    assets.authorizePreview.mockResolvedValue({
      change: { op: "asset_set", assetId: "a1", authorized: false },
      relax: false,
      gained: [],
      lost: [{ id: "a1", hostname: "lab-win01", domain: "corp.example", ou: "OU=Workstations", ip: "10.0.0.5", isDc: false, enabled: true, source: "ldap" }],
      digest: "deadbeef12345678",
      risks: [],
      risksEn: [],
      sessions: 2,
      willDeny: true,
    });
    assets.setAuthorized.mockResolvedValue({ ...asset, authorization: "unauthorized" });

    renderPage(<RemoteManagement />);
    await pickDevice(user);
    await user.click(await screen.findByRole("button", { name: "撤销授权" }));
    expect(await screen.findByText("将立即断开 2 个远程会话，正在执行的命令会被中断。")).toBeInTheDocument();
    expect(screen.getByText("该设备仍被范围规则覆盖，撤销将同时添加一条显式排除规则使其移出范围。")).toBeInTheDocument();
    const revokeBtns = screen.getAllByRole("button", { name: "撤销授权" });
    await user.click(revokeBtns[revokeBtns.length - 1]!);
    await waitFor(() => expect(assets.setAuthorized).toHaveBeenCalledWith("a1", false, "deadbeef12345678"));
  });

  it("收到 remote:status 断开事件时刷新会话并提示断开原因", async () => {
    const user = userEvent.setup();
    conns.get.mockResolvedValue(conn({ protocol: "winrm" }));
    remoteSvc.sessions.mockResolvedValue([
      { assetId: "a1", credentialId: "c1", protocol: "winrm", state: "connected", generation: 1, at: "2026-12-05T00:00:00Z" },
    ]);
    renderPage(<RemoteManagement />);
    await pickDevice(user);
    expect(await screen.findByText("当前活动会话：1 个")).toBeInTheDocument();

    remoteSvc.sessions.mockResolvedValue([]);
    act(() => {
      remoteEvents.emit({
        assetId: "a1",
        credentialId: "c1",
        protocol: "winrm",
        state: "disconnected",
        reason: "授权已变更，已断开远程会话",
        generation: 1,
        at: "2026-12-05T00:01:00Z",
      });
    });
    expect(await screen.findByText("远程会话已断开：授权已变更，已断开远程会话")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText("当前活动会话：1 个")).toBeNull());
  });

  it("配置远程连接：保存成功刷新视图；skipVerify 取消原生确认时恢复勾选且不报错", async () => {
    const user = userEvent.setup();
    conns.get.mockResolvedValue(conn({ configured: false, protocol: "", defaultCredentialId: "" }));
    conns.save.mockRejectedValueOnce(callError("access.confirm_declined")).mockResolvedValueOnce(conn({ protocol: "winrm", port: 5986, https: true, winrmAuth: "kerberos" }));

    renderPage(<RemoteManagement />);
    await pickDevice(user);
    await user.click(await screen.findByRole("button", { name: "配置连接" }));
    await user.selectOptions(await screen.findByLabelText("协议"), "winrm");
    const skip = screen.getByLabelText("跳过 TLS 证书校验（高风险）");
    await user.click(skip);
    expect(skip).toBeChecked();
    await user.click(screen.getByRole("button", { name: "保存配置" }));
    expect(await screen.findByText("已取消")).toBeInTheDocument();
    expect(screen.getByLabelText("跳过 TLS 证书校验（高风险）")).not.toBeChecked();

    await user.selectOptions(screen.getByLabelText("认证方式"), "kerberos");
    await user.click(screen.getByRole("button", { name: "保存配置" }));
    await waitFor(() => expect(conns.save).toHaveBeenLastCalledWith(expect.objectContaining({ assetId: "a1", protocol: "winrm", https: true, winrmAuth: "kerberos", skipVerify: false })));
    expect(await screen.findByText("远程连接配置已保存。")).toBeInTheDocument();
  });

  it("远程执行返回 access.out_of_scope 时按原因给出明确说明与出路", async () => {
    const user = userEvent.setup();
    conns.get.mockResolvedValue(conn({ protocol: "winrm" }));
    remote.exec.mockRejectedValue(callError("access.out_of_scope", "地址不符：解析结果与登记的 IP 不一致"));
    renderPage(<RemoteManagement />);
    await pickDevice(user);
    await user.type(await screen.findByLabelText("命令"), "hostname");
    await user.click(screen.getByRole("button", { name: "执行" }));
    expect(await screen.findByText("设备已授权，但它现在解析到的地址不在授权范围内。")).toBeInTheDocument();
    expect(screen.getByText("请核对 DNS 解析结果，或更新台账里的 IP（更新后可能需要重新授权）。")).toBeInTheDocument();
  });

  it("会话总览可辨识全部 8 种连接状态机状态、协议、凭据名与单会话断开", async () => {
    const user = userEvent.setup();
    const now = new Date().toISOString();
    remoteSvc.sessions.mockResolvedValue([
      { assetId: "a1", credentialId: "c1", protocol: "ssh", state: "connecting", generation: 1, at: now },
      { assetId: "a1", credentialId: "c1", protocol: "winrm", state: "connected", generation: 2, at: now },
      { assetId: "a1", credentialId: "c1", protocol: "winrm", state: "degraded", reason: "重连中", generation: 3, at: now },
      { assetId: "a1", credentialId: "c1", protocol: "ssh", state: "auth_failed", code: "ssh.auth.failed", generation: 4, at: now },
      { assetId: "a1", credentialId: "c1", protocol: "winrm", state: "unreachable", generation: 5, at: now },
      { assetId: "a1", credentialId: "c1", protocol: "winrm", state: "tls_error", generation: 6, at: now },
      { assetId: "a1", credentialId: "c1", protocol: "ssh", state: "disconnected", generation: 7, at: now },
      { assetId: "a1", credentialId: "c1", protocol: "ssh", state: "idle", generation: 8, at: now },
    ]);
    remoteSvc.disconnect.mockResolvedValue(1);

    renderPage(<RemoteManagement />);
    expect(await screen.findByText("连接中")).toBeInTheDocument();
    expect(screen.getByText("已连接")).toBeInTheDocument();
    expect(screen.getByText("连接降级")).toBeInTheDocument();
    expect(screen.getByText("认证失败")).toBeInTheDocument();
    expect(screen.getByText("主机不可达")).toBeInTheDocument();
    expect(screen.getByText("TLS 错误")).toBeInTheDocument();
    expect(screen.getByText("已断开")).toBeInTheDocument();
    expect(screen.getByText("空闲")).toBeInTheDocument();
    expect(screen.getAllByText("lab-admin (Administrator)").length).toBeGreaterThan(0);

    // 断开单条会话调用 RemoteService.disconnect(assetId, credentialId)
    const connectedRow = screen.getByText("已连接").closest("tr")!;
    await user.click(within(connectedRow).getByRole("button", { name: "断开" }));
    await waitFor(() => expect(remoteSvc.disconnect).toHaveBeenCalledWith("a1", "c1"));
  });

  it("未授权设备即使已保存连接配置，新建终端、执行与系统信息查询入口均禁用并关联原因", async () => {
    const user = userEvent.setup();
    assets.list.mockResolvedValue({
      items: [{ ...asset, authorization: "unauthorized" }],
      total: 1,
      offset: 0,
      limit: 200,
    });
    assets.scope.mockResolvedValue({ authorized: false, excluded: false, reason: "域不在范围内" });
    conns.get.mockResolvedValue(conn({ protocol: "ssh", port: 22 }));

    renderPage(<RemoteManagement />);
    await pickDevice(user);
    expect(await screen.findByText("该设备不在授权范围内，终端、命令执行与系统信息入口已禁用。")).toBeInTheDocument();
    const newTermBtn = screen.getByRole("button", { name: "新建终端" });
    expect(newTermBtn).toBeDisabled();
    expect(newTermBtn).toHaveAttribute("aria-describedby");
    expect(screen.getByRole("button", { name: "执行" })).toBeDisabled();
  });

  it("支持从 ?assetId=... 路由直达目标设备并提供详情跳转链接", async () => {
    conns.get.mockResolvedValue(conn({ protocol: "winrm" }));
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <I18nProvider>
        <ThemeProvider>
          <QueryClientProvider client={client}>
            <MemoryRouter initialEntries={["/remote-management?assetId=a1"]}>
              <RemoteManagement />
            </MemoryRouter>
          </QueryClientProvider>
        </ThemeProvider>
      </I18nProvider>,
    );
    expect(await screen.findByRole("link", { name: "查看计算机详情" })).toHaveAttribute("href", "/computers/a1");
  });
});
