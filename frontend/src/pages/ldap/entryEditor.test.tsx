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
import { EntryActions, escapeRdnValue } from "./EntryEditor";

type Mock = ReturnType<typeof vi.fn>;
const m = mygo as unknown as Record<string, Record<string, Mock>>;

function callError(code: string): Error {
  const e = new Error(JSON.stringify({ code, message: "m", retryable: false }));
  e.name = "CallError";
  return e;
}

const val = (raw: string): mygo.ValueDTO => ({ raw, display: raw, kind: "string" });
const entry: mygo.DirEntryDTO = {
  dn: "CN=Alice,OU=Corp,DC=lab,DC=test",
  attributes: [
    { name: "description", values: [val("old")], count: 1 },
    { name: "whenChanged", values: [val("20260101000000.0Z")], count: 1 },
    { name: "uSNChanged", values: [val("42")], count: 1 },
  ],
};

function renderActions(onChanged = vi.fn()) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <I18nProvider>
      <QueryClientProvider client={client}>
        <EntryActions domainId="d1" entry={entry} onChanged={onChanged} />
      </QueryClientProvider>
    </I18nProvider>,
  );
  return onChanged;
}

const state = (readOnly: boolean) => ({ readOnly, distinctApprover: false, startReadOnly: true, writeUntil: readOnly ? "" : new Date(Date.now() + 600_000).toISOString() });

beforeEach(() => {
  window.localStorage.clear();
  vi.clearAllMocks();
  m.DirectoryService!.schema!.mockResolvedValue([{ name: "description", syntaxOid: "2.5.5.12", syntax: "Unicode String", singleValued: false, systemOnly: false, confidential: false }]);
});

describe("条目写操作入口", () => {
  it("只读模式下按钮置灰，且不会调用写接口", async () => {
    m.AccessService!.state!.mockResolvedValue(state(true));
    renderActions();
    const btn = (await screen.findByRole("button", { name: "删除" })) as HTMLButtonElement;
    await waitFor(() => expect(btn.disabled).toBe(true));
    expect(m.DirectoryService!.deleteEntry).not.toHaveBeenCalled();
  });

  it("编辑属性：带上 whenChanged / uSNChanged 作为乐观并发基线", async () => {
    const user = userEvent.setup();
    m.AccessService!.state!.mockResolvedValue(state(false));
    m.DirectoryService!.modifyEntry!.mockResolvedValue({ dn: entry.dn, risk: "low", changed: ["description"] });
    const onChanged = renderActions();
    const edit = (await screen.findByRole("button", { name: "编辑属性" })) as HTMLButtonElement;
    await waitFor(() => expect(edit.disabled).toBe(false));
    await user.click(edit);
    await user.type(await screen.findByLabelText("值"), "new");
    await user.click(screen.getByRole("button", { name: "应用修改" }));
    await waitFor(() => expect(m.DirectoryService!.modifyEntry).toHaveBeenCalled());
    expect(m.DirectoryService!.modifyEntry!.mock.calls[0]![0]).toEqual({
      domainId: "d1",
      dn: entry.dn,
      changes: [{ op: "replace", attr: "description", values: ["new"] }],
      expect: { whenChanged: "20260101000000.0Z", usnChanged: "42" },
    });
    await waitFor(() => expect(onChanged).toHaveBeenCalledWith("modify", expect.anything()));
  });

  it("写入已执行但结果审计失败：成功返回并把 auditFailed 交给上层（不是错误，避免重复提交）", async () => {
    const user = userEvent.setup();
    m.AccessService!.state!.mockResolvedValue(state(false));
    m.DirectoryService!.modifyEntry!.mockResolvedValue({ dn: entry.dn, risk: "low", changed: ["description"], auditFailed: true });
    const onChanged = renderActions();
    const edit = (await screen.findByRole("button", { name: "编辑属性" })) as HTMLButtonElement;
    await waitFor(() => expect(edit.disabled).toBe(false));
    await user.click(edit);
    await user.type(await screen.findByLabelText("值"), "new");
    await user.click(screen.getByRole("button", { name: "应用修改" }));
    await waitFor(() => expect(onChanged).toHaveBeenCalledWith("modify", expect.objectContaining({ auditFailed: true })));
    expect(m.DirectoryService!.modifyEntry).toHaveBeenCalledTimes(1);
  });

  it("在系统确认框里取消：显示中性提示，不显示错误", async () => {
    const user = userEvent.setup();
    m.AccessService!.state!.mockResolvedValue(state(false));
    m.DirectoryService!.deleteEntry!.mockRejectedValue(callError("access.confirm_declined"));
    const onChanged = renderActions();
    const del = (await screen.findByRole("button", { name: "删除" })) as HTMLButtonElement;
    await waitFor(() => expect(del.disabled).toBe(false));
    await user.click(del);
    const dialog = await screen.findByRole("dialog");
    await user.click(Array.from(dialog.querySelectorAll("button")).find((b) => b.textContent === "删除")!);
    expect(await screen.findByText("已取消，没有做任何修改。")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(onChanged).not.toHaveBeenCalled();
  });

  it("写冲突：展示本地化文案并提供重新载入", async () => {
    const user = userEvent.setup();
    m.AccessService!.state!.mockResolvedValue(state(false));
    m.DirectoryService!.renameEntry!.mockRejectedValue(callError("directory.write_conflict"));
    renderActions();
    const btn = (await screen.findByRole("button", { name: "重命名" })) as HTMLButtonElement;
    await waitFor(() => expect(btn.disabled).toBe(false));
    await user.click(btn);
    const input = await screen.findByLabelText("新名称");
    await user.clear(input);
    await user.type(input, "Alicia");
    const dialog = screen.getByRole("dialog");
    await user.click(Array.from(dialog.querySelectorAll("button")).find((b) => b.textContent === "重命名")!);
    expect(await screen.findByText(/已被别处修改/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "重新载入条目" })).toBeTruthy();
    expect(m.DirectoryService!.renameEntry!.mock.calls[0]![0]).toMatchObject({ newRdn: "CN=Alicia" });
  });
});

describe("escapeRdnValue", () => {
  it("按 RFC 4514 转义特殊字符与首尾空白", () => {
    expect(escapeRdnValue("Smith, Bob")).toBe("Smith\\, Bob");
    expect(escapeRdnValue("#x")).toBe("\\#x");
    expect(escapeRdnValue("a ")).toBe("a\\ ");
    expect(escapeRdnValue("a+b=c")).toBe("a\\+b\\=c");
  });
});
