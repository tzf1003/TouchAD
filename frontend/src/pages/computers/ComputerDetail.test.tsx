import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());
vi.mock("@/lib/runtime", () => ({ hasRuntime: () => true }));
vi.mock("mygo-runtime", () => ({
  isCallError: (e: unknown) => e instanceof Error && e.name === "CallError",
  isMyGo: () => true,
  Channel: class {},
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
  Object.defineProperty(window, "matchMedia", { configurable: true, writable: true, value: matchMediaOrig });
  vi.unstubAllGlobals();
});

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

  it("Phase 4 与 Phase 5 的五个占位标签页明确标注所属 Phase，不展示假数据", async () => {
    const user = userEvent.setup();
    renderDetail();
    await screen.findByRole("heading", { name: "SRV-APP01" });

    const cases: Array<[RegExp, string, string]> = [
      [/^文件/, "Phase 4", "远程文件浏览与传输"],
      [/^进程/, "Phase 4", "远程进程管理"],
      [/^服务/, "Phase 4", "远程服务管理"],
      [/^事件日志/, "Phase 4", "Windows 事件日志"],
      [/^任务历史/, "Phase 5", "主机任务历史"],
    ];
    for (const [tabName, phase, heading] of cases) {
      await user.click(screen.getByRole("tab", { name: tabName }));
      expect(await screen.findByRole("heading", { name: heading })).toBeInTheDocument();
      expect(screen.getByText(phase)).toBeInTheDocument();
    }
  });
});
