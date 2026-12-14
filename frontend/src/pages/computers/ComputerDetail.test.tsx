import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type XtermBuffer = { length: number; getLine(y: number): { translateToString(trim: boolean): string } | undefined };
// 记录页面创建过的 xterm 实例，用于断言终端输出缓冲区是否保留。
const xtermCapture = vi.hoisted(() => ({ terminals: [] as Array<{ buffer: { active: XtermBuffer } }> }));

vi.mock("@xterm/xterm", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@xterm/xterm")>();
  class TrackedTerminal extends actual.Terminal {
    constructor(options?: ConstructorParameters<typeof actual.Terminal>[0]) {
      super(options);
      xtermCapture.terminals.push(this);
    }
  }
  return { ...actual, Terminal: TrackedTerminal };
});

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());
vi.mock("@/lib/runtime", () => ({ hasRuntime: () => true }));
// Channel 只保存回调；测试里直接调用 onmessage 模拟后端推送终端分片。
vi.mock("mygo-runtime", () => ({
  isCallError: (e: unknown) => e instanceof Error && e.name === "CallError",
  isMyGo: () => true,
  Channel: class {
    constructor(public onmessage?: (v: unknown) => void) {}
  },
}));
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
import { ThemeProvider } from "@/lib/theme";
import * as mygo from "@/mygo";
import { ComputerDetail } from "./ComputerDetail";

type Mock = ReturnType<typeof vi.fn>;
const assets = mygo.AssetService as unknown as Record<string, Mock>;
const access = mygo.AccessService as unknown as Record<string, Mock>;
const conns = mygo.DeviceConnService as unknown as Record<string, Mock>;
const creds = mygo.CredentialService as unknown as Record<string, Mock>;
const remote = mygo.RemoteService as unknown as Record<string, Mock>;
const remoteOps = mygo.RemoteOpsService as unknown as Record<string, Mock>;
const objs = mygo.ObjectService as unknown as Record<string, Mock>;
const dir = mygo.DirectoryService as unknown as Record<string, Mock>;

const baseAsset: mygo.Asset = {
  id: "a1",
  source: "ldap",
  domainId: "d1",
  domainName: "corp.example",
  hostname: "SRV-APP01",
  fqdn: "srv-app01.corp.example",
  ip: "10.0.1.20",
  ou: "OU=Servers,DC=corp,DC=example",
  dn: "CN=SRV-APP01,OU=Servers,DC=corp,DC=example",
  os: "Windows Server 2022",
  authorization: "authorized",
  tags: ["tier1"],
  favorite: false,
  directory: { state: "present", enabled: true, isDc: false, syncedAt: "2026-12-05T08:00:00Z" },
  probe: {
    online: true,
    probedAt: "2026-12-05T09:15:00Z",
    address: "10.0.1.20",
    services: [{ name: "ssh", port: 22, state: "available", elapsedMs: 9 }],
  },
  fieldSources: { ip: { source: "probe", at: "2026-12-05T09:15:00Z" } },
  createdAt: "2026-12-01T00:00:00Z",
  updatedAt: "2026-12-05T09:15:00Z",
};

function callError(code: string, message = "m"): Error {
  const e = new Error(JSON.stringify({ code, message, retryable: false }));
  e.name = "CallError";
  return e;
}

/** 已配置 WinRM 且绑定默认凭据的连接；进程与服务标签页仅在 winrm 下才发起查询。 */
function winrmConn() {
  return {
    assetId: "a1",
    configured: true,
    protocol: "winrm",
    port: 5985,
    https: false,
    winrmAuth: "",
    skipVerify: false,
    caPem: "",
    defaultCredentialId: "c1",
  };
}

function renderDetail(url = "/computers/a1") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <I18nProvider>
      <ThemeProvider>
        <QueryClientProvider client={client}>
          <MemoryRouter initialEntries={[url]}>
            <Routes>
              <Route path="/computers/:assetId" element={<ComputerDetail />} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>
      </ThemeProvider>
    </I18nProvider>,
  );
}

const matchMediaOrig = window.matchMedia;

beforeEach(() => {
  vi.clearAllMocks();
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
  access.state!.mockResolvedValue({
    readOnly: false,
    distinctApprover: false,
    startReadOnly: true,
    defaultMinutes: 45,
    maxMinutes: 480,
  });
  assets.get!.mockResolvedValue(baseAsset);
  assets.scope!.mockResolvedValue({
    authorized: true,
    excluded: false,
    ruleKind: "ou",
    rulePattern: "ou=servers,dc=corp,dc=example",
  });
  conns.get!.mockResolvedValue({
    assetId: "a1",
    configured: true,
    protocol: "ssh",
    port: 22,
    https: false,
    winrmAuth: "",
    skipVerify: false,
    caPem: "",
    defaultCredentialId: "c1",
  });
  creds.list!.mockResolvedValue([{ id: "c1", name: "ssh-ops", kind: "password", username: "ops" }]);
  remote.sessions!.mockResolvedValue([]);
});

afterEach(() => {
  vi.useRealTimers();
  Object.defineProperty(window, "matchMedia", { configurable: true, writable: true, value: matchMediaOrig });
  vi.unstubAllGlobals();
});

/** 最近一个终端实例的缓冲区文本（写入是异步的，调用方需用 waitFor）。 */
function terminalText(): string {
  const term = xtermCapture.terminals.at(-1);
  if (!term) return "";
  const buf = term.buffer.active;
  const lines: string[] = [];
  for (let i = 0; i < buf.length; i++) lines.push(buf.getLine(i)?.translateToString(true) ?? "");
  return lines.join("\n");
}

describe("计算机详情多 Tab 框架", () => {
  it("Overview 展示目录/探测/授权三卡与最近探测时间，并可手动触发 Probe 与保存备注", async () => {
    const user = userEvent.setup();
    assets.probe!.mockResolvedValue([{ assetId: "a1", online: true, probedAt: "2026-12-05T10:00:00Z" }]);
    assets.setNote!.mockResolvedValue({ ...baseAsset, note: "核心应用节点" });

    renderDetail();
    expect(await screen.findByRole("heading", { name: "SRV-APP01" })).toBeInTheDocument();
    expect(screen.getByText(/最近探测：/)).toBeInTheDocument();
    const panel = screen.getByRole("tabpanel");
    expect(within(panel).getByText(/由规则「OU 子树：ou=servers,dc=corp,dc=example」放行/)).toBeInTheDocument();
    expect(within(panel).getByText(/SSH :22/)).toBeInTheDocument();

    // 手动 Probe
    await user.click(screen.getAllByRole("button", { name: "探测" })[0]!);
    await waitFor(() => expect(assets.probe).toHaveBeenCalledWith(["a1"]));

    // 保存备注
    await user.type(screen.getByLabelText("备注"), "核心应用节点");
    await user.click(screen.getByRole("button", { name: "保存备注" }));
    await waitFor(() => expect(assets.setNote).toHaveBeenCalledWith("a1", "核心应用节点"));
    expect(await screen.findByText("备注已更新。")).toBeInTheDocument();
  });

  it("Properties 展示实时目录属性与 LAPS 敏感属性遮蔽，点击查看走系统确认框且取消时只提示已取消", async () => {
    const user = userEvent.setup();
    objs.get!.mockResolvedValue({
      dn: baseAsset.dn,
      kind: "computer",
      name: "SRV-APP01",
      samAccountName: "SRV-APP01$",
      parentDn: baseAsset.ou,
      enabled: true,
      locked: false,
      memberOf: ["CN=AppServers,OU=Groups,DC=corp,DC=example"],
      memberCount: 0,
    });
    dir.entry!.mockResolvedValue({
      dn: baseAsset.dn,
      attributes: [
        { name: "ms-Mcs-AdmPwd", values: [{ raw: "", display: "已屏蔽", kind: "masked" }], masked: true, count: 1 },
      ],
    });
    dir.revealSecret!
      .mockRejectedValueOnce(callError("access.confirm_declined"))
      .mockResolvedValueOnce({
        dn: baseAsset.dn,
        attr: "ms-Mcs-AdmPwd",
        values: [{ raw: "Laps-Test-Val", display: "Laps-Test-Val", kind: "string" }],
      });

    renderDetail("/computers/a1?tab=properties");
    expect(await screen.findByText("SRV-APP01$")).toBeInTheDocument();
    expect(screen.getByText("CN=AppServers,OU=Groups,DC=corp,DC=example")).toBeInTheDocument();
    expect(await screen.findByText("ms-Mcs-AdmPwd")).toBeInTheDocument();
    expect(screen.getByText("已屏蔽")).toBeInTheDocument();

    // 取消原生确认框：提示已取消，不显示错误态
    await user.click(screen.getByRole("button", { name: /查看明文/ }));
    expect(await screen.findByText("已取消")).toBeInTheDocument();
    expect(screen.queryByText("Laps-Test-Val")).toBeNull();

    // 确认后显示明文，点击隐藏立即清除
    await user.click(screen.getByRole("button", { name: /查看明文/ }));
    expect(await screen.findByText("Laps-Test-Val")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "立即隐藏" }));
    expect(screen.queryByText("Laps-Test-Val")).toBeNull();
  });

  it("Terminal Tab：已授权 SSH 设备可新建交互终端并在卸载时释放；未授权设备禁用远程入口并说明原因", async () => {
    const user = userEvent.setup();
    remoteOps.openTerminal!.mockImplementation(() => new Promise(() => {}));
    remoteOps.terminalClose!.mockResolvedValue(undefined);

    const { unmount } = renderDetail("/computers/a1?tab=terminal");
    await user.click(await screen.findByRole("button", { name: "新建终端" }));
    await waitFor(() => expect(remoteOps.openTerminal).toHaveBeenCalledTimes(1));
    unmount();
    expect(remoteOps.terminalClose).toHaveBeenCalledTimes(1);

    // 未授权设备
    assets.get!.mockResolvedValue({ ...baseAsset, authorization: "unauthorized" });
    assets.scope!.mockResolvedValue({ authorized: false, excluded: false, reason: "域不在范围内" });
    renderDetail("/computers/a1?tab=terminal");
    expect(await screen.findByText("设备未授权，远程入口已禁用")).toBeInTheDocument();
    expect(within(screen.getByRole("tabpanel")).getByText("所在域尚未纳入远程管理范围")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "探测" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "终端" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "新建终端" })).toBeNull();
  });

  it("Terminal 切到概览或属性再回来：会话与输出保留，切换 Tab 不触发远端关闭", async () => {
    const user = userEvent.setup();
    remoteOps.openTerminal!.mockImplementation(() => new Promise(() => {}));
    remoteOps.terminalClose!.mockResolvedValue(undefined);
    objs.get!.mockResolvedValue({
      dn: baseAsset.dn,
      kind: "computer",
      name: "SRV-APP01",
      samAccountName: "SRV-APP01$",
      parentDn: baseAsset.ou,
      enabled: true,
      locked: false,
      memberOf: [],
      memberCount: 0,
    });
    dir.entry!.mockResolvedValue({ dn: baseAsset.dn, attributes: [] });

    const { unmount } = renderDetail("/computers/a1?tab=terminal");
    await user.click(await screen.findByRole("button", { name: "新建终端" }));
    await waitFor(() => expect(remoteOps.openTerminal).toHaveBeenCalledTimes(1));
    const channel = remoteOps.openTerminal!.mock.calls[0]![1] as { onmessage: (c: { data: string }) => void };
    act(() => channel.onmessage({ data: btoa("hello-output\r\n") }));
    await waitFor(() => expect(terminalText()).toContain("hello-output"));
    const xterm = document.querySelector(".xterm");
    expect(xterm).not.toBeNull();

    // 切到概览、属性：终端仍挂载（隐藏而非卸载），不结束远端会话
    await user.click(screen.getByRole("tab", { name: "概览" }));
    expect(xterm!.closest("[hidden]")).not.toBeNull();
    await user.click(screen.getByRole("tab", { name: "属性" }));
    expect(await screen.findByText("SRV-APP01$")).toBeInTheDocument();
    expect(xterm!.closest("[hidden]")).not.toBeNull();
    expect(remoteOps.terminalClose).not.toHaveBeenCalled();

    // 切回终端：同一个 xterm 节点，输出仍在缓冲区，会话没有重新打开
    await user.click(screen.getByRole("tab", { name: "终端" }));
    expect(xterm!.closest("[hidden]")).toBeNull();
    expect(document.querySelector(".xterm")).toBe(xterm);
    expect(terminalText()).toContain("hello-output");
    expect(remoteOps.openTerminal).toHaveBeenCalledTimes(1);
    expect(remoteOps.terminalClose).not.toHaveBeenCalled();

    // 离开详情页才结束远端会话
    unmount();
    expect(remoteOps.terminalClose).toHaveBeenCalledTimes(1);
  });

  it("同一台设备的多个敏感属性各自独立 30 秒后隐藏：后揭示的属性不会顺延先揭示的属性", async () => {
    objs.get!.mockResolvedValue({
      dn: baseAsset.dn,
      kind: "computer",
      name: "SRV-APP01",
      samAccountName: "SRV-APP01$",
      parentDn: baseAsset.ou,
      enabled: true,
      locked: false,
      memberOf: [],
      memberCount: 0,
    });
    const masked = (name: string) => ({
      name,
      values: [{ raw: "", display: "已屏蔽", kind: "masked" }],
      masked: true,
      count: 1,
    });
    dir.entry!.mockResolvedValue({
      dn: baseAsset.dn,
      attributes: [masked("ms-Mcs-AdmPwd"), masked("msFVE-RecoveryPassword")],
    });
    dir.revealSecret!.mockImplementation(async (_domainId: string, dn: string, attr: string) => ({
      dn,
      attr,
      values: [{ raw: `${attr}-secret`, display: `${attr}-secret`, kind: "string" }],
    }));

    renderDetail("/computers/a1?tab=properties");
    expect(await screen.findByText("msFVE-RecoveryPassword")).toBeInTheDocument();

    // 定时器改用 fake timers；揭示与按钮操作用 fireEvent，避免 userEvent 的内部定时等待。
    vi.useFakeTimers();
    const revealButtons = () => screen.getAllByRole("button", { name: /查看明文/ });
    fireEvent.click(revealButtons()[0]!); // t=0：揭示 ms-Mcs-AdmPwd
    await act(async () => {});
    expect(screen.getByText("ms-Mcs-AdmPwd-secret")).toBeInTheDocument();

    act(() => vi.advanceTimersByTime(20_000)); // t=20s：揭示 msFVE-RecoveryPassword（唯一剩下的「查看明文」）
    fireEvent.click(screen.getByRole("button", { name: /查看明文/ }));
    await act(async () => {});
    expect(screen.getByText("msFVE-RecoveryPassword-secret")).toBeInTheDocument();

    act(() => vi.advanceTimersByTime(10_000)); // t=30s：第一个属性到期，第二个不受影响
    expect(screen.queryByText("ms-Mcs-AdmPwd-secret")).toBeNull();
    expect(screen.getByText("msFVE-RecoveryPassword-secret")).toBeInTheDocument();

    act(() => vi.advanceTimersByTime(19_999)); // t=49.999s：第二个属性仍在有效期内
    expect(screen.getByText("msFVE-RecoveryPassword-secret")).toBeInTheDocument();
    act(() => vi.advanceTimersByTime(1)); // t=50s：第二个属性到期
    expect(screen.queryByText("msFVE-RecoveryPassword-secret")).toBeNull();
  });

  it("敏感属性的揭示请求在页面卸载后才返回：不展示，也不排定自动隐藏定时器", async () => {
    objs.get!.mockResolvedValue({
      dn: baseAsset.dn,
      kind: "computer",
      name: "SRV-APP01",
      samAccountName: "SRV-APP01$",
      parentDn: baseAsset.ou,
      enabled: true,
      locked: false,
      memberOf: [],
      memberCount: 0,
    });
    dir.entry!.mockResolvedValue({
      dn: baseAsset.dn,
      attributes: [{ name: "ms-Mcs-AdmPwd", values: [{ raw: "", display: "已屏蔽", kind: "masked" }], masked: true, count: 1 }],
    });
    let finishReveal!: (secret: unknown) => void;
    dir.revealSecret!.mockImplementation(
      () =>
        new Promise((resolve) => {
          finishReveal = resolve;
        }),
    );

    const { unmount } = renderDetail("/computers/a1?tab=properties");
    fireEvent.click(await screen.findByRole("button", { name: /查看明文/ }));
    expect(dir.revealSecret).toHaveBeenCalledTimes(1);
    const setTimeoutSpy = vi.spyOn(window, "setTimeout");
    unmount();
    await act(async () => {
      finishReveal({ dn: baseAsset.dn, attr: "ms-Mcs-AdmPwd", values: [{ raw: "late", display: "late", kind: "string" }] });
    });
    expect(setTimeoutSpy.mock.calls.some(([, ms]) => ms === 30_000)).toBe(false);
    setTimeoutSpy.mockRestore();
  });

  it("文件、事件日志与任务历史仍为占位标签页，明确标注所属 Phase，不展示假数据", async () => {
    const user = userEvent.setup();
    renderDetail();
    await screen.findByRole("heading", { name: "SRV-APP01" });

    const cases: Array<[RegExp, string, string]> = [
      [/^文件/, "Phase 4", "远程文件浏览与传输"],
      [/^事件日志/, "Phase 4", "Windows 事件日志"],
      [/^任务历史/, "Phase 5", "主机任务历史"],
    ];
    for (const [tabName, phase, heading] of cases) {
      await user.click(screen.getByRole("tab", { name: tabName }));
      expect(await screen.findByRole("heading", { name: heading })).toBeInTheDocument();
      expect(screen.getByText(phase)).toBeInTheDocument();
    }
  });

  it("进程与服务标签页接入真实查询：WinRM 设备加载列表，并按设备与凭据调用后端", async () => {
    const user = userEvent.setup();
    conns.get!.mockResolvedValue(winrmConn());
    remoteOps.processes!.mockResolvedValue({ collectedAt: "2026-12-07T05:00:00Z", items: [] });
    remoteOps.services!.mockResolvedValue({
      collectedAt: "2026-12-07T05:00:00Z",
      items: [
        {
          name: "Spooler",
          displayName: "Print Spooler",
          state: "Running",
          startType: "automatic",
          delayedAutoStart: false,
          runAs: "LocalSystem",
          protected: false,
        },
      ],
    });
    renderDetail();
    await screen.findByRole("heading", { name: "SRV-APP01" });

    await user.click(screen.getByRole("tab", { name: /^进程/ }));
    expect(await screen.findByText("没有进程数据。")).toBeInTheDocument();
    expect(remoteOps.processes).toHaveBeenCalledWith("a1", "c1");

    await user.click(screen.getByRole("tab", { name: /^服务/ }));
    expect(await screen.findByText("Spooler")).toBeInTheDocument();
    expect(remoteOps.services).toHaveBeenCalledWith("a1", "c1");
  });

  it("?tab=processes 直接打开进程标签页；SSH 设备显示协议不支持，且不调用后端", async () => {
    renderDetail("/computers/a1?tab=processes");
    await screen.findByRole("heading", { name: "SRV-APP01" });
    expect(await screen.findByText("该设备的远程协议（ssh）暂不支持进程与服务的结构化查询。")).toBeInTheDocument();
    expect(remoteOps.processes).not.toHaveBeenCalled();
  });

  it("?tab=services 直接打开服务标签页并加载 WinRM 设备的服务列表", async () => {
    conns.get!.mockResolvedValue(winrmConn());
    remoteOps.services!.mockResolvedValue({ collectedAt: "2026-12-07T05:00:00Z", items: [] });
    renderDetail("/computers/a1?tab=services");
    expect(await screen.findByText("没有服务数据。")).toBeInTheDocument();
    expect(remoteOps.services).toHaveBeenCalledWith("a1", "c1");
  });

  // 写操作结果由页面持有：切换 Tab 会卸载面板，在途操作在卸载期间返回，切回后告警仍须可见。
  it("服务操作在途时切走 Tab：审计不完整的告警在切回服务 Tab 后仍可见", async () => {
    const user = userEvent.setup();
    conns.get!.mockResolvedValue(winrmConn());
    remoteOps.services!.mockResolvedValue(serviceList());
    remoteOps.processes!.mockResolvedValue({ collectedAt: "2026-12-07T05:00:00Z", items: [] });
    let finish!: (r: { result: string; auditIncomplete: boolean }) => void;
    remoteOps.controlService!.mockReturnValueOnce(new Promise((resolve) => (finish = resolve)));
    renderDetail("/computers/a1?tab=services");
    await screen.findByText("Spooler");
    await user.click(within(rowOf("Spooler")).getByRole("button", { name: "停止" }));
    expect(remoteOps.controlService).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole("tab", { name: /^进程/ }));
    expect(await screen.findByText("没有进程数据。")).toBeInTheDocument();

    await act(async () => {
      finish({ result: "ok", auditIncomplete: true });
    });

    await user.click(screen.getByRole("tab", { name: /^服务/ }));
    expect(await screen.findByText("操作已执行，但审计记录不完整，请到审计页核对；请勿重复执行。")).toBeInTheDocument();
  });

  it("进程操作在途时切走 Tab：结果未知的告警在切回进程 Tab 后仍可见", async () => {
    const user = userEvent.setup();
    conns.get!.mockResolvedValue(winrmConn());
    remoteOps.processes!.mockResolvedValue(processList());
    remoteOps.services!.mockResolvedValue({ collectedAt: "2026-12-07T05:00:00Z", items: [] });
    let fail!: (e: Error) => void;
    remoteOps.killProcess!.mockReturnValueOnce(new Promise((_, reject) => (fail = reject)));
    renderDetail("/computers/a1?tab=processes");
    await screen.findByText("notepad.exe");
    await user.click(within(rowOf("notepad.exe")).getByRole("button", { name: "结束进程" }));
    expect(remoteOps.killProcess).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole("tab", { name: /^服务/ }));
    expect(await screen.findByText("没有服务数据。")).toBeInTheDocument();

    await act(async () => {
      fail(callError("remote.state_unknown"));
    });

    await user.click(screen.getByRole("tab", { name: /^进程/ }));
    expect(await screen.findByText("结果未知：操作可能已执行，请刷新核对，不要重复执行。")).toBeInTheDocument();
  });
});

/** 取服务或进程名所在的表格行（须在名称已渲染后调用）。 */
function rowOf(text: string): HTMLElement {
  const row = screen.getByText(text).closest('[role="row"]');
  if (!(row instanceof HTMLElement)) throw new Error(`找不到表格行：${text}`);
  return row;
}

function serviceList() {
  return {
    collectedAt: "2026-12-07T05:00:00Z",
    items: [
      {
        name: "Spooler",
        displayName: "Print Spooler",
        state: "Running",
        startType: "automatic",
        delayedAutoStart: false,
        runAs: "LocalSystem",
        protected: false,
      },
    ],
  };
}

function processList() {
  return {
    collectedAt: "2026-12-07T05:00:00Z",
    items: [
      {
        pid: 1234,
        name: "notepad.exe",
        user: "ops",
        cpuSeconds: 1,
        workingSetBytes: 1024,
        startedAt: "2026-12-01T00:00:00Z",
        commandLine: null,
        commandLineAvailable: false,
        protected: false,
      },
    ],
  };
}
