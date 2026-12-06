import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());
vi.mock("@/lib/runtime", () => ({ hasRuntime: () => true }));
vi.mock("mygo-runtime", () => ({
  isCallError: (e: unknown) => e instanceof Error && e.name === "CallError",
  isMyGo: () => true,
  Channel: class {},
}));

import { I18nProvider } from "@/i18n";
import { ThemeProvider } from "@/lib/theme";
import * as mygo from "@/mygo";
import { Computers } from "./Computers";

type Mock = ReturnType<typeof vi.fn>;
const assets = mygo.AssetService as unknown as Record<string, Mock>;
const domains = mygo.DomainService as unknown as Record<string, Mock>;
const access = mygo.AccessService as unknown as Record<string, Mock>;
const syncEvents = mygo.events.assetSync as unknown as { emit: (p: unknown) => void };

function mkAsset(over: Partial<mygo.Asset>): mygo.Asset {
  return {
    id: "a1",
    source: "ldap",
    domainId: "d1",
    domainName: "corp.example",
    hostname: "WS-01",
    fqdn: "ws-01.corp.example",
    ip: "10.0.0.11",
    ou: "OU=Workstations,DC=corp,DC=example",
    os: "Windows 11",
    authorization: "authorized",
    tags: ["prod"],
    favorite: false,
    directory: { state: "present", enabled: true, isDc: false, syncedAt: "2026-12-05T08:00:00Z" },
    probe: {
      online: true,
      probedAt: "2026-12-05T09:30:00Z",
      address: "10.0.0.11",
      services: [{ name: "winrm_https", port: 5986, state: "available", elapsedMs: 12 }],
    },
    fieldSources: {},
    createdAt: "2026-12-01T00:00:00Z",
    updatedAt: "2026-12-05T09:30:00Z",
    ...over,
  };
}

function renderComputers() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <I18nProvider>
      <ThemeProvider>
        <QueryClientProvider client={client}>
          <MemoryRouter initialEntries={["/computers"]}>
            <Computers />
          </MemoryRouter>
        </QueryClientProvider>
      </ThemeProvider>
    </I18nProvider>,
  );
}

beforeEach(() => {
  window.localStorage.clear();
  vi.clearAllMocks();
  domains.list!.mockResolvedValue([{ id: "d1", name: "corp.example", baseDn: "DC=corp,DC=example" }]);
  access.state!.mockResolvedValue({
    readOnly: false,
    distinctApprover: false,
    startReadOnly: true,
    defaultMinutes: 45,
    maxMinutes: 480,
  });
  assets.list!.mockResolvedValue({
    items: [
      mkAsset({ id: "a1", hostname: "WS-01", authorization: "authorized" }),
      mkAsset({
        id: "a2",
        hostname: "WS-02",
        fqdn: "ws-02.corp.example",
        ip: "10.0.0.12",
        authorization: "unauthorized",
        directory: { state: "present", enabled: false, isDc: false },
        probe: undefined,
      }),
      mkAsset({
        id: "a3",
        source: "manual",
        domainId: undefined,
        domainName: undefined,
        hostname: "JUMP-01",
        fqdn: undefined,
        ip: "10.9.0.5",
        authorization: "unauthorized",
        directory: undefined,
        probe: { online: false, probedAt: "2026-12-05T08:00:00Z", address: "10.9.0.5" },
      }),
    ],
    total: 3,
    offset: 0,
    limit: 100,
  });
});

describe("Computers 资产台账页", () => {
  it("分列展示目录对象状态与在线状态、最近探测时间，并禁用未授权设备的探测与终端入口", async () => {
    const user = userEvent.setup();
    assets.probe!.mockResolvedValue([{ assetId: "a1", online: true, probedAt: "2026-12-05T10:00:00Z" }]);

    renderComputers();
    expect(await screen.findByText("WS-01")).toBeInTheDocument();

    // 目录对象状态与在线状态清晰分开（限定在表格 tbody 内断言）
    const tbody = screen.getByRole("table").querySelector("tbody")!;
    expect(within(tbody).getByText("目录已启用")).toBeInTheDocument();
    expect(within(tbody).getByText("目录已禁用")).toBeInTheDocument();
    expect(within(tbody).getByText("手工录入")).toBeInTheDocument();
    expect(within(tbody).getByText("在线")).toBeInTheDocument();
    expect(within(tbody).getByText("仅目录")).toBeInTheDocument();
    expect(within(tbody).getByText("离线")).toBeInTheDocument();
    expect(within(tbody).getByText("尚未探测")).toBeInTheDocument();
    expect(within(tbody).getByText("WinRM HTTPS")).toBeInTheDocument();

    // 未授权行（WS-02）的探测与终端入口禁用并带 aria-describedby
    const ws2Row = screen.getByText("WS-02").closest("tr")!;
    const ws2Probe = within(ws2Row).getByRole("button", { name: "探测" });
    const ws2Term = within(ws2Row).getByRole("button", { name: "终端" });
    expect(ws2Probe).toBeDisabled();
    expect(ws2Probe).toHaveAttribute("aria-describedby");
    expect(ws2Term).toBeDisabled();
    expect(ws2Term).toHaveAttribute("aria-describedby");

    // 已授权行（WS-01）可手动触发探测
    const ws1Row = screen.getByText("WS-01").closest("tr")!;
    await user.click(within(ws1Row).getByRole("button", { name: "探测" }));
    await waitFor(() => expect(assets.probe).toHaveBeenCalledWith(["a1"]));
    expect(await screen.findByText(/已完成 1 台设备的探测：在线 1/)).toBeInTheDocument();
  });

  it("支持搜索、筛选、分组、收藏与列配置持久化", async () => {
    const user = userEvent.setup();
    assets.groups!.mockResolvedValue([
      { key: "OU=Workstations,DC=corp,DC=example", count: 2 },
      { key: "", count: 1 },
    ]);
    assets.setFavorite!.mockResolvedValue(mkAsset({ id: "a1", favorite: true }));

    const { unmount } = renderComputers();
    await screen.findByText("WS-01");

    // 搜索
    await user.type(screen.getByPlaceholderText(/按主机名/), "WS-01");
    await user.click(screen.getByRole("button", { name: "搜索" }));
    await waitFor(() =>
      expect(assets.list!.mock.calls.at(-1)![0].filter).toMatchObject({ query: "WS-01" }),
    );

    // 收藏切换
    await user.click(screen.getByRole("button", { name: "收藏 WS-01" }));
    await waitFor(() => expect(assets.setFavorite).toHaveBeenCalledWith("a1", true));

    // 分组视图
    await user.selectOptions(screen.getByLabelText("分组"), "ou");
    await waitFor(() => expect(assets.groups).toHaveBeenCalledWith("ou", expect.any(Object)));
    await user.click(await screen.findByRole("button", { name: /OU=Workstations/ }));
    await waitFor(() =>
      expect(assets.list!.mock.calls.at(-1)![0].filter).toMatchObject({
        group: { by: "ou", key: "OU=Workstations,DC=corp,DC=example" },
      }),
    );

    // 列配置持久化：关闭「操作系统」列后重挂页面保持隐藏
    await user.click(screen.getByRole("button", { name: "列配置" }));
    await user.click(screen.getByLabelText("操作系统"));
    expect(screen.queryByRole("columnheader", { name: "操作系统" })).toBeNull();
    unmount();

    renderComputers();
    await screen.findByText("WS-01");
    expect(screen.queryByRole("columnheader", { name: "操作系统" })).toBeNull();
  });

  it("批量授权与批量撤销复用 ScopePlanDialog，并遵守 T4 只读口径", async () => {
    const user = userEvent.setup();
    access.state!.mockResolvedValue({
      readOnly: true,
      distinctApprover: false,
      startReadOnly: true,
      defaultMinutes: 45,
      maxMinutes: 480,
    });
    assets.authorizeBatchPreview!.mockResolvedValue({
      change: { op: "asset_batch_set", assetIds: ["a1"], authorized: false },
      relax: false,
      gained: [],
      lost: [{ id: "a1", hostname: "WS-01", domain: "corp.example", ou: "OU=Workstations", ip: "10.0.0.11", isDc: false, enabled: true, source: "ldap" }],
      digest: "batchrevokedigest1234",
      risks: [],
      risksEn: [],
      sessions: 1,
      willDeny: false,
    });
    assets.setAuthorizedBatch!.mockResolvedValue({
      plan: { digest: "batchrevokedigest1234" },
      closedSessions: 1,
    });

    const { unmount } = renderComputers();
    await screen.findByText("WS-01");

    await user.click(screen.getByLabelText("选择 WS-01"));
    await user.click(screen.getByLabelText("选择 WS-02"));

    // 批量条展示状态拆分与未授权警示
    expect(screen.getByText("已选 2 台")).toBeInTheDocument();
    expect(screen.getByText(/在线 1 · 离线 0 · 仅目录\/未知 1/)).toBeInTheDocument();
    expect(screen.getByText(/其中 1 台不在授权范围内/)).toBeInTheDocument();

    // 只读下「批量授权…」禁用，「批量撤销授权」仍可用（T4）
    const batchAuthBtn = screen.getByRole("button", { name: "批量授权…" });
    expect(batchAuthBtn).toBeDisabled();
    expect(batchAuthBtn).toHaveAttribute("aria-describedby");

    await user.click(screen.getByRole("button", { name: "批量撤销授权" }));
    await waitFor(() => expect(assets.authorizeBatchPreview).toHaveBeenCalledWith(["a1"], false));
    expect(await screen.findByText(/将立即断开 1 个远程会话/)).toBeInTheDocument();
    const dlg = screen.getByRole("alertdialog");
    await user.click(within(dlg).getByRole("button", { name: "撤销授权" }));
    await waitFor(() => expect(assets.setAuthorizedBatch).toHaveBeenCalledWith(["a1"], false, "batchrevokedigest1234"));
    unmount();

    // 写模式下「批量授权…」预览并提交未授权目标
    access.state!.mockResolvedValue({
      readOnly: false,
      distinctApprover: false,
      startReadOnly: true,
      defaultMinutes: 45,
      maxMinutes: 480,
    });
    assets.authorizeBatchPreview!.mockResolvedValue({
      change: { op: "asset_batch_set", assetIds: ["a2", "a3"], authorized: true },
      relax: true,
      gained: [
        { id: "a2", hostname: "WS-02", domain: "corp.example", ou: "OU=Workstations", ip: "10.0.0.12", isDc: false, enabled: false, source: "ldap" },
        { id: "a3", hostname: "JUMP-01", domain: "", ou: "", ip: "10.9.0.5", isDc: false, enabled: true, source: "manual" },
      ],
      lost: [],
      digest: "batchauthdigest5678",
      risks: ["授权后可对这些设备探测、建立远程会话并执行命令"],
      risksEn: [],
      sessions: 0,
    });
    assets.setAuthorizedBatch!.mockResolvedValue({ plan: { digest: "batchauthdigest5678" }, closedSessions: 0 });

    renderComputers();
    await screen.findByText("WS-02");
    await user.click(screen.getByLabelText("选择 WS-02"));
    await user.click(screen.getByLabelText("选择 JUMP-01"));
    await user.click(screen.getByRole("button", { name: "批量授权…" }));
    await waitFor(() => expect(assets.authorizeBatchPreview).toHaveBeenCalledWith(["a2", "a3"], true));
    const authDlg = await screen.findByRole("dialog");
    expect(within(authDlg).getByText(/批量显式授权 2 台设备/)).toBeInTheDocument();
    await user.click(within(authDlg).getByRole("button", { name: "授权…" }));
    await waitFor(() => expect(assets.setAuthorizedBatch).toHaveBeenCalledWith(["a2", "a3"], true, "batchauthdigest5678"));
  });

  it("CSV 导入预览与错误行跳过、导出以及目录同步进度均走真实 IPC", async () => {
    const user = userEvent.setup();
    assets.pickImportFile!.mockResolvedValue({ handle: "h-csv", name: "hosts.csv", size: 256 });
    assets.importPreview!.mockResolvedValue({
      digest: "csvdigest12345678",
      total: 2,
      create: 1,
      update: 0,
      unchanged: 0,
      invalid: 1,
      columns: ["hostname", "ip"],
      ignoredColumns: [],
      rows: [
        { line: 2, hostname: "NEW-01", action: "create" },
        { line: 3, hostname: "BAD", action: "error", errors: [{ code: "bad_ip", field: "ip", message: "IP 格式无效" }] },
      ],
      rowsTruncated: false,
    });
    assets.import!.mockResolvedValue({ created: 1, updated: 0, unchanged: 0, skipped: 1 });
    assets.releaseImportFile!.mockResolvedValue(undefined);
    assets.export!.mockResolvedValue({ cancelled: false, name: "assets.csv", count: 3 });
    assets.sync!.mockResolvedValue({
      domainId: "d1",
      mode: "incremental",
      fetched: 2,
      added: 1,
      adopted: 0,
      updated: 1,
      unchanged: 0,
      markedDeleted: 0,
      restored: 0,
      total: 3,
      partial: false,
      startedAt: "2026-12-05T10:00:00Z",
      finishedAt: "2026-12-05T10:00:02Z",
      authorizedByRule: 1,
    });

    renderComputers();
    await screen.findByText("WS-01");

    // 同步目录并接收进度事件
    await user.click(screen.getByRole("button", { name: "同步目录" }));
    act(() => {
      syncEvents.emit({ domainId: "d1", phase: "fetch", done: 1, total: 2 });
    });
    expect(await screen.findByText(/同步完成（incremental）：新增 1、更新 1/)).toBeInTheDocument();

    // CSV 导入：有错误行时确认按钮默认禁用，勾选跳过后提交
    await user.click(screen.getByRole("button", { name: "导入 CSV" }));
    await user.click(await screen.findByRole("button", { name: "选择 CSV 文件…" }));
    expect(await screen.findByText(/IP 格式无效/)).toBeInTheDocument();
    const confirmBtn = screen.getByRole("button", { name: "确认导入" });
    expect(confirmBtn).toBeDisabled();
    await user.click(screen.getByLabelText("跳过错误行，仅导入有效行"));
    expect(confirmBtn).toBeEnabled();
    await user.click(confirmBtn);
    await waitFor(() =>
      expect(assets.import).toHaveBeenCalledWith("h-csv", { expectDigest: "csvdigest12345678", skipInvalid: true }),
    );
    expect(await screen.findByText(/导入完成：新增 1/)).toBeInTheDocument();

    // 导出 CSV
    await user.click(screen.getByRole("button", { name: "导出 CSV" }));
    await waitFor(() => expect(assets.export).toHaveBeenCalledWith(expect.objectContaining({ format: "csv" })));
    expect(await screen.findByText("已导出 3 台设备到 assets.csv。")).toBeInTheDocument();
  });
});

describe("分组筛选按成员精确匹配", () => {
  // 与后端 store 的分组成员语义一致：域按域名、OU/OS 按整值（忽略大小写），标签按集合；键 "" 为「未设置」。
  function member(a: mygo.Asset, g: { by: string; key: string }): boolean {
    const eq = (v: string | undefined, key: string) => (v ?? "").toLowerCase() === key.toLowerCase();
    switch (g.by) {
      case "domain":
        return eq(a.domainName, g.key);
      case "ou":
        return eq(a.ou, g.key);
      case "os":
        return eq(a.os, g.key);
      case "tag":
        return g.key === "" ? a.tags.length === 0 : a.tags.some((t) => eq(t, g.key));
      default:
        return false;
    }
  }

  function groupKeys(by: string, items: mygo.Asset[]): string[] {
    const keys = new Set<string>();
    for (const a of items) {
      if (by === "tag") {
        if (a.tags.length === 0) keys.add("");
        a.tags.forEach((t) => keys.add(t));
      } else {
        keys.add((by === "domain" ? a.domainName : by === "ou" ? a.ou : a.os) ?? "");
      }
    }
    return [...keys];
  }

  let fixture: mygo.Asset[];
  beforeEach(() => {
    fixture = [
      mkAsset({ id: "a1", hostname: "WS-01", ou: "OU=Workstations,DC=corp,DC=example", os: "Windows 11", tags: ["prod"] }),
      mkAsset({
        id: "a2",
        hostname: "WS-02",
        fqdn: "ws-02.corp.example",
        ip: "10.0.0.12",
        ou: "OU=Servers,DC=corp,DC=example",
        os: "Windows Server 2022",
        tags: [],
        authorization: "unauthorized",
        probe: undefined,
      }),
      mkAsset({
        id: "a3",
        source: "manual",
        domainId: undefined,
        domainName: undefined,
        hostname: "JUMP-01",
        fqdn: undefined,
        ip: "10.9.0.5",
        ou: undefined,
        os: undefined,
        tags: ["prod"],
        directory: undefined,
        probe: { online: true, probedAt: "2026-12-05T08:00:00Z", address: "10.9.0.5" },
      }),
    ];
    // 列表按请求里的分组成员条件返回，分组计数由同一成员规则算出，保证两者口径一致。
    assets.list!.mockImplementation(async (req: { filter: mygo.Filter }) => {
      const items = fixture.filter((a) => !req.filter.group || member(a, req.filter.group));
      return { items, total: items.length, offset: 0, limit: 100 };
    });
    assets.groups!.mockImplementation(async (by: string) =>
      groupKeys(by, fixture).map((key) => ({ key, count: fixture.filter((a) => member(a, { by, key })).length })),
    );
    assets.probe!.mockResolvedValue([]);
  });

  const groupButton = (name: RegExp) => within(screen.getByRole("group", { name: "分组" })).getByRole("button", { name });

  it("域分组按域名精确筛选，「未设置」只含非域设备", async () => {
    const user = userEvent.setup();
    renderComputers();
    await screen.findByText("WS-01");

    await user.selectOptions(screen.getByLabelText("分组"), "domain");
    await user.click(groupButton(/^corp\.example/));
    await waitFor(() =>
      expect(assets.list!.mock.calls.at(-1)![0].filter.group).toEqual({ by: "domain", key: "corp.example" }),
    );
    expect(await screen.findByText("WS-02")).toBeInTheDocument();
    expect(screen.getByText("WS-01")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText("JUMP-01")).toBeNull());

    await user.click(groupButton(/^未设置/));
    await waitFor(() => expect(screen.queryByText("WS-01")).toBeNull());
    expect(screen.queryByText("WS-02")).toBeNull();
    expect(screen.getByText("JUMP-01")).toBeInTheDocument();
    expect(assets.list!.mock.calls.at(-1)![0].filter.group).toEqual({ by: "domain", key: "" });
  });

  it("OU「未设置」只列出未设置 OU 的设备，全选与批量探测只作用于该分组", async () => {
    const user = userEvent.setup();
    renderComputers();
    await screen.findByText("WS-01");

    await user.selectOptions(screen.getByLabelText("分组"), "ou");
    await user.click(groupButton(/^未设置/));
    await waitFor(() => expect(screen.queryByText("WS-01")).toBeNull());
    expect(screen.queryByText("WS-02")).toBeNull();
    expect(screen.getByText("JUMP-01")).toBeInTheDocument();
    expect(assets.list!.mock.calls.at(-1)![0].filter.group).toEqual({ by: "ou", key: "" });

    await user.click(screen.getByRole("checkbox", { name: "全选本页" }));
    expect(screen.getByText("已选 1 台")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "批量探测" }));
    await waitFor(() => expect(assets.probe).toHaveBeenCalledWith(["a3"]));

    // 切回「全部」：清空已选设备，并取消分组条件（null 即不过滤）
    await user.click(groupButton(/^全部/));
    await waitFor(() => expect(screen.queryByText("已选 1 台")).toBeNull());
    expect(assets.list!.mock.calls.at(-1)![0].filter.group).toBeNull();
    await waitFor(() => expect(screen.getByText("WS-02")).toBeInTheDocument());
  });
});
