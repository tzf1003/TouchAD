import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());
vi.mock("@/lib/runtime", () => ({ hasRuntime: () => true }));
// 把 {code,...} 单行 JSON 抛成 CallError 的形状，等价于真实 IPC 的线格式。
vi.mock("mygo-runtime", () => ({
  isCallError: (e: unknown) => e instanceof Error && e.name === "CallError",
  isMyGo: () => true,
  Channel: class {
    constructor(public onmessage?: (v: unknown) => void) {}
  },
}));

import { I18nProvider } from "@/i18n";
import * as mygo from "@/mygo";
import { ThemeProvider } from "@/lib/theme";
import { Audit, isUnknown, mergeRows } from "./Audit";
import { Domains } from "./Domains";
import { Settings } from "./Settings";

type Mock = ReturnType<typeof vi.fn>;
const m = mygo as unknown as Record<string, Record<string, Mock>>;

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

beforeEach(() => {
  window.localStorage.clear();
  vi.clearAllMocks();
});

function rec(over: Partial<mygo.AuditRecordDTO>): mygo.AuditRecordDTO {
  return { seq: 1, id: "i", requestId: "r1", phase: "decision", ts: "2026-11-30T00:00:00Z", actor: "local:op", action: "domain.create", targetType: "domain", targetId: "d1", domainId: "", result: "allowed", risk: "low", detail: "{}", ...over };
}

describe("审计页：两段式记录合并", () => {
  it("同一 requestId 的决定与结果合成一行；只有放行没有结果 → 结果未知；拒绝是终态", () => {
    const rows = mergeRows([
      rec({ seq: 1, requestId: "a", phase: "decision", result: "allowed" }),
      rec({ seq: 2, requestId: "a", phase: "outcome", result: "ok" }),
      rec({ seq: 3, requestId: "b", phase: "decision", result: "allowed" }),
      rec({ seq: 4, requestId: "c", phase: "decision", result: "denied" }),
    ]);
    expect(rows).toHaveLength(3);
    expect(rows.map(isUnknown)).toEqual([false, true, false]);
  });

  it("渲染时显示「结果未知」徽标，并带原因提示", async () => {
    m.AuditService!.list!.mockResolvedValue({ records: [rec({ requestId: "b" })], total: 1 });
    renderPage(<Audit />);
    expect(await screen.findByText("结果未知")).toBeInTheDocument();
  });
});

describe("域页：安全开关的原生确认被取消", () => {
  it("取消后开关回到安全默认并提示「已取消」，不当作错误", async () => {
    m.DomainService!.list!.mockResolvedValue([]);
    m.CredentialService!.list!.mockResolvedValue([]);
    m.DomainService!.create!.mockRejectedValue(callError("access.confirm_declined"));
    const user = userEvent.setup();
    renderPage(<Domains />);
    await user.click(await screen.findByRole("button", { name: /新建域/ }));
    await user.type(screen.getByLabelText("名称"), "lab");
    await user.type(screen.getByLabelText(/^服务器/), "dc1.lab.test");
    const plain = screen.getByLabelText(/允许明文绑定/);
    await user.click(plain);
    expect(plain).toBeChecked();
    await user.click(screen.getByRole("button", { name: "保存" }));
    await waitFor(() => expect(m.DomainService!.create).toHaveBeenCalled());
    expect(m.DomainService!.create!.mock.calls[0]![0]).toMatchObject({ allowPlaintextBind: true });
    expect(await screen.findByText("已取消")).toBeInTheDocument();
    expect(screen.getByLabelText(/允许明文绑定/)).not.toBeChecked();
    expect(screen.queryByText("操作失败")).toBeNull();
  });
});

describe("设置页", () => {
  const state = { readOnly: true, distinctApprover: false, defaultMinutes: 45, maxMinutes: 480 };
  it("开启写模式被取消：仍是只读，提示已取消", async () => {
    m.SettingsService!.list!.mockResolvedValue({});
    m.AccessService!.state!.mockResolvedValue(state);
    m.AccessService!.enableWriteMode!.mockRejectedValue(callError("access.confirm_declined"));
    const user = userEvent.setup();
    renderPage(<Settings />);
    await user.click(await screen.findByRole("button", { name: "开启写模式" }));
    expect(await screen.findByText("已取消")).toBeInTheDocument();
    expect(screen.getByText("只读：写操作会被拒绝")).toBeInTheDocument();
  });

  it("切换语言：界面立即变英文，并经 SettingsService 保存（不走安全设置通道）", async () => {
    m.SettingsService!.list!.mockResolvedValue({});
    m.SettingsService!.set!.mockResolvedValue(undefined);
    m.AccessService!.state!.mockResolvedValue(state);
    const user = userEvent.setup();
    renderPage(<Settings />);
    await user.selectOptions(await screen.findByLabelText("语言"), "en");
    expect(await screen.findByRole("heading", { name: "Settings" })).toBeInTheDocument();
    expect(m.SettingsService!.set).toHaveBeenCalledWith("ui.language", '"en"');
    expect(document.documentElement.lang).toBe("en");
  });
});
