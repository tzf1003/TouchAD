import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());
vi.mock("@/lib/runtime", () => ({ hasRuntime: () => true }));
vi.mock("mygo-runtime", () => ({
  isCallError: (e: unknown) => e instanceof Error && e.name === "CallError",
  isMyGo: () => true,
}));

import { ErrorState } from "@/components/ErrorState";
import { I18nProvider } from "@/i18n";
import { ThemeProvider } from "@/lib/theme";
import * as mygo from "@/mygo";
import { ScopeSection } from "./ScopeSection";

type Mock = ReturnType<typeof vi.fn>;
const access = mygo.AccessService as unknown as Record<
  "state" | "listScopes" | "previewScope" | "addScope" | "removeScope" | "setDomainScope",
  Mock
>;
const assets = mygo.AssetService as unknown as Record<"authorizePreview" | "setAuthorized", Mock>;

function callError(code: string, message = "m", hint?: string): Error {
  const e = new Error(JSON.stringify({ code, message, hint, retryable: false }));
  e.name = "CallError";
  return e;
}

function renderWithRouter(ui: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <MemoryRouter>
      <I18nProvider>
        <ThemeProvider>
          <QueryClientProvider client={client}>{ui}</QueryClientProvider>
        </ThemeProvider>
      </I18nProvider>
    </MemoryRouter>,
  );
}

const writableState: mygo.AccessStateDTO = {
  readOnly: false,
  distinctApprover: false,
  startReadOnly: true,
  defaultMinutes: 45,
  maxMinutes: 480,
};

const readOnlyState: mygo.AccessStateDTO = {
  ...writableState,
  readOnly: true,
};

const sampleScopes: mygo.ScopeState = {
  openDomainIds: ["d1"],
  domains: [
    { domainId: "d1", domainName: "corp.example", open: true, syncedCount: 120, authorizedCount: 14 },
    { domainId: "d2", domainName: "lab.example", open: false, syncedCount: 12, authorizedCount: 0 },
  ],
  rules: [
    {
      id: "r1",
      kind: "ou",
      effect: "allow",
      domainId: "d1",
      domainName: "corp.example",
      pattern: "ou=workstations,dc=corp,dc=example",
      note: "常规工作站",
      matchedCount: 14,
      createdBy: "local:op",
      createdAt: "2026-12-01T00:00:00Z",
    },
    {
      id: "r2",
      kind: "cidr",
      effect: "deny",
      pattern: "10.20.99.0/24",
      matchedCount: 3,
      createdBy: "local:op",
      createdAt: "2026-12-01T00:00:00Z",
    },
    {
      id: "r3",
      kind: "ou",
      effect: "allow",
      domainId: "d1",
      domainName: "corp.example",
      pattern: "ou=kiosks,dc=corp,dc=example",
      matchedCount: 0,
      createdBy: "local:op",
      createdAt: "2026-12-01T00:00:00Z",
    },
  ],
  explicitAssets: [
    {
      ruleId: "er1",
      assetId: "a1",
      hostname: "jump-01",
      ip: "10.9.0.10",
      effect: "allow",
      source: "manual",
      authorized: true,
      createdBy: "local:op",
      createdAt: "2026-12-01T00:00:00Z",
    },
  ],
};

beforeEach(() => {
  vi.clearAllMocks();
  access.state.mockResolvedValue(writableState);
  access.listScopes.mockResolvedValue(sampleScopes);
});

describe("设置 → 项目与范围（ScopeSection）", () => {
  it("空态：无域与无规则时给出清晰提示", async () => {
    access.listScopes.mockResolvedValue({ openDomainIds: [], domains: [], rules: [], explicitAssets: [] });
    renderWithRouter(<ScopeSection />);
    expect(await screen.findByText(/尚未配置域/)).toBeInTheDocument();
    expect(screen.getByText(/还没有范围规则/)).toBeInTheDocument();
  });

  it("展示域统计、规则命中数、0 命中 OU 警示与按资产显式条目", async () => {
    renderWithRouter(<ScopeSection />);
    expect((await screen.findAllByText("corp.example")).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("已同步 120 台 · 范围内 14 台")).toBeInTheDocument();
    expect(screen.getByText("lab.example")).toBeInTheDocument();
    expect(screen.getByText("没有设备命中：OU 可能已改名或移动，规则不会跟随。")).toBeInTheDocument();
    expect(screen.getByText("1 台设备")).toBeInTheDocument();
  });

  it("只读模式（T4）：纳入域与删除排除规则禁用并说明原因；取消纳入、删除允许规则与新增排除规则仍可用", async () => {
    const user = userEvent.setup();
    access.state.mockResolvedValue(readOnlyState);
    renderWithRouter(<ScopeSection />);

    const openBtn = await screen.findByRole("button", { name: "纳入…" });
    expect(openBtn).toBeDisabled();
    expect(openBtn).toHaveAttribute("aria-describedby");

    const delDenyBtn = screen.getByRole("button", { name: "删除 10.20.99.0/24" });
    expect(delDenyBtn).toBeDisabled();
    expect(delDenyBtn).toHaveAttribute("aria-describedby");

    const closeBtn = screen.getByRole("button", { name: "取消纳入" });
    expect(closeBtn).toBeEnabled();

    const delAllowBtn = screen.getByRole("button", { name: "删除 ou=workstations,dc=corp,dc=example" });
    expect(delAllowBtn).toBeEnabled();

    // 只读模式下点「新增规则」：允许单选禁用，默认选中排除，可以预览并提交排除规则。
    access.previewScope.mockResolvedValue({
      change: { op: "rule_add", kind: "cidr", effect: "deny", domainId: "", pattern: "10.20.1.0/24" },
      relax: false,
      gained: [],
      lost: [{ id: "a2", hostname: "WS-01", domain: "corp.example", ou: "OU=Workstations", ip: "10.20.1.5", isDc: false, enabled: true, source: "ldap" }],
      digest: "deny1234567890ab",
      risks: [],
      risksEn: [],
      sessions: 1,
    });
    access.addScope.mockResolvedValue({ plan: { digest: "deny1234567890ab" }, closedSessions: 1 });

    await user.click(screen.getByRole("button", { name: "新增规则" }));
    expect(await screen.findByRole("radio", { name: "允许" })).toBeDisabled();
    expect(screen.getByRole("radio", { name: "排除" })).toBeChecked();
    await user.selectOptions(screen.getByLabelText("类型"), "cidr");
    await user.type(screen.getByLabelText("匹配"), "10.20.1.0/24");
    await user.click(screen.getByRole("button", { name: "继续…" }));

    expect(await screen.findByRole("alertdialog")).toBeInTheDocument();
    expect(screen.getByText("将立即断开 1 个远程会话，正在执行的命令会被中断。")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "撤销授权" }));
    await waitFor(() =>
      expect(access.addScope).toHaveBeenCalledWith(
        expect.objectContaining({ op: "rule_add", kind: "cidr", effect: "deny", pattern: "10.20.1.0/24" }),
        "deny1234567890ab",
      ),
    );
    expect(await screen.findByText("授权范围已更新，已断开 1 个远程会话。")).toBeInTheDocument();
  });

  it("纳入域预览：列出因项目级规则自动获授权的设备与域控徽标，提交走 digest 并在 stale 时支持重新预览", async () => {
    const user = userEvent.setup();
    const stalePlan: mygo.ScopePlan = {
      change: { op: "domain_open", domainId: "d2" },
      domainName: "lab.example",
      relax: true,
      gained: [
        { id: "dc1", hostname: "LAB-DC01", domain: "lab.example", ou: "OU=Domain Controllers", ip: "10.30.0.10", isDc: true, enabled: true, source: "ldap", via: "project_rule" },
      ],
      lost: [],
      digest: "111111111111aaaa",
      risks: ["包含 1 台域控制器"],
      risksEn: ["Includes 1 domain controller(s)"],
      sessions: 0,
    };
    const freshPlan: mygo.ScopePlan = { ...stalePlan, digest: "222222222222bbbb" };

    access.previewScope.mockResolvedValueOnce(stalePlan).mockResolvedValueOnce(freshPlan);
    access.setDomainScope
      .mockRejectedValueOnce(callError("asset.scope_stale"))
      .mockResolvedValueOnce({ plan: freshPlan, closedSessions: 0 });

    renderWithRouter(<ScopeSection />);
    await user.click(await screen.findByRole("button", { name: "纳入…" }));

    expect(await screen.findByText("摘要：111111111111…")).toBeInTheDocument();
    expect(screen.getByText("其中 1 台设备将因已有的项目级规则自动获得授权。")).toBeInTheDocument();
    expect(screen.getByText("域控制器")).toBeInTheDocument();
    expect(screen.getByText("接下来会弹出两次系统原生确认框，确认后才会生效。")).toBeInTheDocument();

    // 首次提交返回 asset.scope_stale：留在原对话框并给出「重新预览」。
    await user.click(screen.getByRole("button", { name: "授权…" }));
    expect(await screen.findByText(/设备清单在预览后已变化/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "重新预览" }));
    expect(await screen.findByText("摘要：222222222222…")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "授权…" }));
    await waitFor(() => expect(access.setDomainScope).toHaveBeenLastCalledWith("d2", true, "222222222222bbbb"));
    expect(await screen.findByText("授权范围已更新。")).toBeInTheDocument();
  });

  it("原生确认取消时提示已取消，不显示错误态", async () => {
    const user = userEvent.setup();
    access.previewScope.mockResolvedValue({
      change: { op: "domain_open", domainId: "d2" },
      domainName: "lab.example",
      relax: true,
      gained: [],
      lost: [],
      digest: "abcdef1234567890",
      risks: [],
      risksEn: [],
      sessions: 0,
    });
    access.setDomainScope.mockRejectedValue(callError("access.confirm_declined"));

    renderWithRouter(<ScopeSection />);
    await user.click(await screen.findByRole("button", { name: "纳入…" }));
    await user.click(await screen.findByRole("button", { name: "授权…" }));
    expect(await screen.findByText("已取消（未在系统确认框中确认）")).toBeInTheDocument();
    expect(screen.queryByText("操作失败")).toBeNull();
  });

  it("按资产显式授权列表：查看并撤销单台设备授权", async () => {
    const user = userEvent.setup();
    assets.authorizePreview.mockResolvedValue({
      change: { op: "asset_set", assetId: "a1", authorized: false },
      relax: false,
      gained: [],
      lost: [{ id: "a1", hostname: "jump-01", domain: "", ou: "", ip: "10.9.0.10", isDc: false, enabled: true, source: "manual" }],
      digest: "assetrev12345678",
      risks: [],
      risksEn: [],
      sessions: 0,
    });
    assets.setAuthorized.mockResolvedValue({ id: "a1", authorization: "unauthorized" });

    renderWithRouter(<ScopeSection />);
    await user.click(await screen.findByRole("button", { name: "查看" }));
    expect(await screen.findByText("jump-01")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "撤销授权" }));
    expect(await screen.findByRole("alertdialog")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "撤销授权" }));
    await waitFor(() => expect(assets.setAuthorized).toHaveBeenCalledWith("a1", false, "assetrev12345678"));
  });

  it("列表加载失败时显示错误态", async () => {
    access.listScopes.mockRejectedValue(callError("internal", "db err"));
    renderWithRouter(<ScopeSection />);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.getByText("internal")).toBeInTheDocument();
  });
});

describe("ErrorState：access.out_of_scope 三种原因与出路", () => {
  it("未授权：给出前往「设置 → 项目与范围」的链接", () => {
    renderWithRouter(<ErrorState error={{ code: "access.out_of_scope", message: "未授权", retryable: false }} />);
    expect(screen.getByText(/这台设备没有被授权远程管理/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "前往「设置 → 项目与范围」授权" })).toHaveAttribute("href", "/settings");
  });

  it("地址不符：展示原因并提示核对 DNS 或更新台账 IP", () => {
    renderWithRouter(
      <ErrorState error={{ code: "access.out_of_scope", message: "地址不符：没有在范围内的地址", retryable: false }} />,
    );
    expect(screen.getByText("设备已授权，但它现在解析到的地址不在授权范围内。")).toBeInTheDocument();
    expect(screen.getByText("地址不符：没有在范围内的地址")).toBeInTheDocument();
    expect(screen.getByText("请核对 DNS 解析结果，或更新台账里的 IP（更新后可能需要重新授权）。")).toBeInTheDocument();
  });

  it("确认期间授权变化：提示操作未执行并建议重试", () => {
    renderWithRouter(
      <ErrorState error={{ code: "access.out_of_scope", message: "确认期间授权已变化，操作未执行", retryable: false }} />,
    );
    expect(screen.getByText("确认期间授权范围已变化，操作没有执行。")).toBeInTheDocument();
    expect(screen.getByText("请确认授权状态后重试。")).toBeInTheDocument();
  });
});
