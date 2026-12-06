import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());
vi.mock("mygo-runtime", () => ({
  isCallError: (e: unknown) => e instanceof Error && e.name === "CallError",
  isMyGo: () => true,
  Channel: class {},
}));

import { I18nProvider } from "@/i18n";
import * as mygo from "@/mygo";
import { LdifExportButton, LdifImportButton } from "./LdifDialogs";

type Mock = ReturnType<typeof vi.fn>;
const m = mygo as unknown as Record<string, Record<string, Mock>>;

const state = (readOnly: boolean) => ({ readOnly, distinctApprover: false, startReadOnly: true, writeUntil: readOnly ? "" : new Date(Date.now() + 600_000).toISOString() });

const plan: mygo.LdifPlanDTO = {
  domainId: "d1",
  digest: "abcdef0123456789",
  planDigest: "plan-1",
  bytes: 120,
  counts: { total: 3, add: 1, modify: 0, delete: 1, rename: 0, invalid: 1, skipped: 0, highRisk: 1 },
  items: [
    { index: 3, line: 12, dn: "", type: "", status: "invalid", reason: "第 12 行语法错误", highRisk: false, lines: [] },
    { index: 2, line: 7, dn: "CN=old,OU=Corp,DC=lab,DC=test", type: "delete", status: "ok", highRisk: true, lines: [] },
    { index: 1, line: 1, dn: "CN=new,OU=Corp,DC=lab,DC=test", type: "add", status: "ok", highRisk: false, lines: ["description: <b>x</b>"] },
  ],
  itemsTruncated: false,
  risks: [{ text: "删除对象", textEn: "Deleting objects", count: 1 }],
  secure: true,
  writable: true,
  highRiskLimit: 30,
};

function renderIt(ui: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <I18nProvider>
      <QueryClientProvider client={client}>{ui}</QueryClientProvider>
    </I18nProvider>,
  );
}

beforeEach(() => {
  window.localStorage.clear();
  vi.clearAllMocks();
  m.DirectoryService!.validateFilter!.mockResolvedValue({ ok: true });
});

describe("LDIF 导入对话框", () => {
  it("选择文件后先预览，只显示清单，不调用导入", async () => {
    m.AccessService!.state!.mockResolvedValue(state(false));
    m.LdifService!.pickFile!.mockResolvedValue({ handle: "h1", name: "a.ldif", size: 120 });
    m.LdifService!.preview!.mockResolvedValue(plan);
    renderIt(<LdifImportButton domainId="d1" />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "导入 LDIF…" }));
    await user.click(await screen.findByRole("button", { name: "选择 LDIF 文件…" }));
    expect(await screen.findByText("CN=old,OU=Corp,DC=lab,DC=test")).toBeTruthy();
    expect(m.LdifService!.preview).toHaveBeenCalledWith("d1", "h1");
    expect(m.LdifService!.import).not.toHaveBeenCalled();
    // 目标环境的内容只当文本：不会被解析成元素
    expect(screen.getByText(/<b>x<\/b>/)).toBeTruthy();
    expect(document.querySelector("b")).toBeNull();
    expect(screen.getByText(/删除对象/)).toBeTruthy();
  });

  it("有检查未通过的记录时，导入按钮要先勾选跳过；带上预览摘要导入", async () => {
    m.AccessService!.state!.mockResolvedValue(state(false));
    m.LdifService!.pickFile!.mockResolvedValue({ handle: "h1", name: "a.ldif", size: 120 });
    m.LdifService!.preview!.mockResolvedValue(plan);
    m.LdifService!.import!.mockResolvedValue({ digest: plan.digest, total: 3, succeeded: 2, failed: 0, skipped: 1, notExecuted: 0, stopped: false, auditFailed: 0, failures: [], failuresTruncated: false });
    renderIt(<LdifImportButton domainId="d1" />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "导入 LDIF…" }));
    await user.click(await screen.findByRole("button", { name: "选择 LDIF 文件…" }));
    await screen.findByText("CN=old,OU=Corp,DC=lab,DC=test");
    const run = screen.getByRole("button", { name: /^导入 2 条记录$/ }) as HTMLButtonElement;
    expect(run.disabled).toBe(true);
    await user.click(screen.getByRole("checkbox", { name: /跳过检查未通过/ }));
    expect(run.disabled).toBe(false);
    await user.click(run);
    await waitFor(() => expect(m.LdifService!.import).toHaveBeenCalledWith("d1", "h1", { planDigest: "plan-1", skipInvalid: true, continueOnError: false }));
    expect(await screen.findByText("导入完成")).toBeTruthy();
  });

  it("只读模式下可预览但不能导入", async () => {
    m.AccessService!.state!.mockResolvedValue(state(true));
    m.LdifService!.pickFile!.mockResolvedValue({ handle: "h1", name: "a.ldif", size: 120 });
    m.LdifService!.preview!.mockResolvedValue({ ...plan, writable: false, counts: { ...plan.counts, invalid: 0 }, items: plan.items.slice(1) });
    renderIt(<LdifImportButton domainId="d1" />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "导入 LDIF…" }));
    await user.click(await screen.findByRole("button", { name: "选择 LDIF 文件…" }));
    await screen.findByText("CN=old,OU=Corp,DC=lab,DC=test");
    const run = screen.getByRole("button", { name: /^导入 \d+ 条记录$/ }) as HTMLButtonElement;
    expect(run.disabled).toBe(true);
    expect(screen.getByText(/只读模式/)).toBeTruthy();
    expect(m.LdifService!.import).not.toHaveBeenCalled();
  });

  it("高风险记录超过单批上限时不能导入并说明原因", async () => {
    m.AccessService!.state!.mockResolvedValue(state(false));
    m.LdifService!.pickFile!.mockResolvedValue({ handle: "h1", name: "a.ldif", size: 120 });
    m.LdifService!.preview!.mockResolvedValue({ ...plan, counts: { ...plan.counts, invalid: 0, highRisk: 31 }, items: plan.items.slice(1) });
    renderIt(<LdifImportButton domainId="d1" />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "导入 LDIF…" }));
    await user.click(await screen.findByRole("button", { name: "选择 LDIF 文件…" }));
    await screen.findByText("CN=old,OU=Corp,DC=lab,DC=test");
    expect((screen.getByRole("button", { name: /^导入 \d+ 条记录$/ }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/高风险记录有 31 条，超过单批 30 条的上限/)).toBeTruthy();
    expect(m.LdifService!.import).not.toHaveBeenCalled();
  });

  it("失败与未执行都写明", async () => {
    m.AccessService!.state!.mockResolvedValue(state(false));
    m.LdifService!.pickFile!.mockResolvedValue({ handle: "h1", name: "a.ldif", size: 120 });
    m.LdifService!.preview!.mockResolvedValue({ ...plan, counts: { ...plan.counts, invalid: 0 }, items: plan.items.slice(1) });
    m.LdifService!.import!.mockResolvedValue({
      digest: plan.digest, total: 2, succeeded: 0, failed: 1, skipped: 0, notExecuted: 1, stopped: true, stopReason: "第 1 条记录失败，已按设置停止", auditFailed: 0,
      failures: [{ index: 1, line: 7, dn: "CN=old,OU=Corp,DC=lab,DC=test", type: "delete", code: "directory.write_failed", message: "没有权限" }],
      failuresTruncated: false,
    });
    renderIt(<LdifImportButton domainId="d1" />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "导入 LDIF…" }));
    await user.click(await screen.findByRole("button", { name: "选择 LDIF 文件…" }));
    await screen.findByText("CN=old,OU=Corp,DC=lab,DC=test");
    await user.click(screen.getByRole("button", { name: /^导入 \d+ 条记录$/ }));
    expect(await screen.findByText("导入未全部完成")).toBeTruthy();
    expect(screen.getByText(/未执行 1/)).toBeTruthy();
    expect(screen.getByText("没有权限")).toBeTruthy();
  });
});

describe("LDIF 导出对话框", () => {
  it("说明敏感属性被排除，并把条件交给 Go 侧弹保存对话框", async () => {
    m.AccessService!.state!.mockResolvedValue(state(true));
    m.LdifService!.export!.mockResolvedValue({ cancelled: false, name: "out.ldif", entries: 5, bytes: 100, excludedAttributes: ["ms-Mcs-AdmPwd"], truncated: false });
    renderIt(<LdifExportButton domainId="d1" defaultBase="OU=Corp,DC=lab,DC=test" defaultScope="sub" defaultFilter="(objectClass=*)" />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "导出 LDIF…" }));
    expect(await screen.findByText(/敏感属性.*默认不会导出/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "选择保存位置并导出…" }));
    await waitFor(() => expect(m.LdifService!.export).toHaveBeenCalled());
    const arg = m.LdifService!.export!.mock.calls[0]![0] as mygo.LdifExportDTO;
    expect(arg.baseDn).toBe("OU=Corp,DC=lab,DC=test");
    expect(arg.scope).toBe("sub");
    expect(await screen.findByText(/ms-Mcs-AdmPwd/)).toBeTruthy();
  });

  it("范围检索续取超限时显示该错误码的说明，而不是通用内部错误，且不返回部分结果", async () => {
    m.AccessService!.state!.mockResolvedValue(state(true));
    const e = new Error(JSON.stringify({ code: "ldap.range.too_many_rounds", message: "范围检索续取次数超限", retryable: false }));
    e.name = "CallError";
    m.LdifService!.export!.mockRejectedValue(e);
    renderIt(<LdifExportButton domainId="d1" defaultBase="OU=Corp,DC=lab,DC=test" defaultScope="sub" defaultFilter="(objectClass=*)" />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "导出 LDIF…" }));
    await user.click(screen.getByRole("button", { name: "选择保存位置并导出…" }));
    expect(await screen.findByText(/续取次数超过上限.*没有返回部分结果/)).toBeTruthy();
    expect(screen.queryByText(/内部错误/)).toBeNull();
    expect(screen.queryByRole("status")).toBeNull();
  });
});
