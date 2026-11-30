import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());
vi.mock("@/lib/runtime", () => ({ hasRuntime: () => true }));
vi.mock("mygo-runtime", () => ({
  isCallError: (e: unknown) => e instanceof Error && e.name === "CallError",
  isMyGo: () => true,
  Channel: class {},
}));

import { I18nProvider } from "@/i18n";
import * as mygo from "@/mygo";
import { ThemeProvider } from "@/lib/theme";
import { LdapExplorer } from "./LdapExplorer";
import { attrOf, classKind, mergeConn, parseAttrList, rdnName } from "./ldap/helpers";

type Mock = ReturnType<typeof vi.fn>;
const m = mygo as unknown as Record<string, Record<string, Mock>>;

function callError(code: string, message = "m"): Error {
  const e = new Error(JSON.stringify({ code, message, retryable: false }));
  e.name = "CallError";
  return e;
}

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <I18nProvider>
      <ThemeProvider>
        <QueryClientProvider client={client}>
          <LdapExplorer />
        </QueryClientProvider>
      </ThemeProvider>
    </I18nProvider>,
  );
}

const val = (raw: string, over: Partial<mygo.ValueDTO> = {}): mygo.ValueDTO => ({ raw, display: raw, kind: "string", ...over });
const entry = (dn: string, attrs: Record<string, mygo.ValueDTO[]>): mygo.DirEntryDTO => ({
  dn,
  attributes: Object.entries(attrs).map(([name, values]) => ({ name, values, count: values.length })),
});

const BASE = "DC=lab,DC=touchad,DC=test";
const conn: mygo.DirConnectionDTO = {
  domainId: "d1",
  state: "connected",
  server: "dc1.lab.touchad.test",
  secure: true,
  defaultNamingContext: BASE,
  configurationNamingContext: `CN=Configuration,${BASE}`,
  schemaNamingContext: `CN=Schema,CN=Configuration,${BASE}`,
  supportsPaging: true,
  supportsSort: true,
  generation: 1,
};
const alice = entry(`CN=Alice,OU=Corp,${BASE}`, { name: [val("Alice")], objectClass: [val("top"), val("user")], sAMAccountName: [val("alice")] });

beforeEach(() => {
  window.localStorage.clear();
  vi.clearAllMocks();
  m.DomainService!.list!.mockResolvedValue([{ id: "d1", name: "lab", baseDn: BASE } as mygo.DomainDTO]);
  m.DirectoryService!.connect!.mockResolvedValue(conn);
  m.DirectoryService!.children!.mockResolvedValue({ entries: [], done: true, returned: 0, elapsedMs: 1, baseDn: BASE });
  m.DirectoryService!.validateFilter!.mockResolvedValue({ ok: true, reads: "任意对象" });
  m.DirectoryService!.listQueries!.mockResolvedValue([]);
  m.DirectoryService!.closeCursor!.mockResolvedValue(undefined);
});

describe("LDAP 浏览器：辅助函数", () => {
  it("rdnName 处理转义逗号；classKind 取最具体类", () => {
    expect(rdnName(`CN=Smith\\, Bob,OU=x,${BASE}`)).toBe("Smith, Bob");
    expect(classKind(alice)).toBe("user");
    expect(attrOf(alice, "SAMACCOUNTNAME")?.values[0]?.raw).toBe("alice");
    expect(parseAttrList("mail, cn  sAMAccountName,,")).toEqual(["mail", "cn", "sAMAccountName"]);
  });
});

describe("LDAP 浏览器：连接状态合并", () => {
  const ev = { domainId: "d1", state: "disconnected", reason: "连接已断开", secure: true, supportsPaging: true, supportsSort: true, generation: 1 } as mygo.DirConnectionDTO;
  it("事件只覆盖状态字段，保留服务器与命名上下文", () => {
    const merged = mergeConn(conn, ev)!;
    expect(merged.state).toBe("disconnected");
    expect(merged.reason).toBe("连接已断开");
    expect(merged.server).toBe("dc1.lab.touchad.test");
    expect(merged.defaultNamingContext).toBe(BASE);
  });
  it("比 connect 结果旧的代际的事件被忽略；只有事件时原样返回", () => {
    expect(mergeConn({ ...conn, generation: 3 }, { ...ev, generation: 2 })!.state).toBe("connected");
    expect(mergeConn(undefined, ev)).toBe(ev);
    expect(mergeConn(conn, undefined)).toBe(conn);
  });
});

describe("LDAP 浏览器页面", () => {
  it("连接事件到达后目录树与服务器名保留，并出现重新连接入口", async () => {
    const user = userEvent.setup();
    renderPage();
    expect(await screen.findByText("dc1.lab.touchad.test")).toBeTruthy();
    await waitFor(() => expect(m.DirectoryService!.children).toHaveBeenCalled());
    act(() => {
      (mygo.events.domainConnection as unknown as { emit: (p: unknown) => void }).emit({ domainId: "d1", state: "disconnected", reason: "连接已断开", secure: true, supportsPaging: true, supportsSort: true, generation: 1 });
    });
    expect(screen.getByText("dc1.lab.touchad.test")).toBeTruthy();
    expect(screen.getByRole("button", { name: "刷新" })).toBeTruthy(); // 目录树面板仍在，没有被事件冲掉
    const btn = await screen.findByRole("button", { name: "重新连接" });
    const before = m.DirectoryService!.connect!.mock.calls.length;
    await user.click(btn);
    await waitFor(() => expect(m.DirectoryService!.connect!.mock.calls.length).toBe(before + 1));
  });

  it("空闲回收后（idle）仍可运行搜索，并有重新连接入口", async () => {
    const user = userEvent.setup();
    m.DirectoryService!.search!.mockResolvedValue({ entries: [alice], done: true, returned: 1, elapsedMs: 3, baseDn: BASE });
    renderPage();
    expect(await screen.findByText("dc1.lab.touchad.test")).toBeTruthy();
    act(() => {
      (mygo.events.domainConnection as unknown as { emit: (p: unknown) => void }).emit({ domainId: "d1", state: "idle", reason: "空闲超时，已回收连接", secure: true, supportsPaging: true, supportsSort: true, generation: 1 });
    });
    expect(await screen.findByText("空闲")).toBeTruthy();
    expect(screen.getByRole("button", { name: "重新连接" })).toBeTruthy();
    const run = screen.getByRole("button", { name: "运行" });
    expect(run).toBeEnabled();
    await user.click(run);
    expect((await screen.findAllByText("Alice")).length).toBeGreaterThan(0);
  });

  it("过滤器语法错误：显示位置并禁用运行，不发搜索请求", async () => {
    m.DirectoryService!.validateFilter!.mockResolvedValue({ ok: false, issue: { pos: 4, code: "filter.syntax", message: "括号不匹配" } });
    renderPage();
    expect(await screen.findByText(/括号不匹配/)).toBeInTheDocument();
    expect(screen.getByText(/第 5 个字符/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "运行" })).toBeDisabled();
    expect(m.DirectoryService!.search).not.toHaveBeenCalled();
  });

  it("运行搜索：渲染结果；有截断标志时显示上限提示", async () => {
    m.DirectoryService!.search!.mockResolvedValue({ entries: [alice], done: true, truncated: true, truncatedReason: "max_results", returned: 1, elapsedMs: 12, baseDn: BASE });
    renderPage();
    const run = await screen.findByRole("button", { name: "运行" });
    await waitFor(() => expect(run).toBeEnabled());
    await userEvent.click(run);
    expect((await screen.findAllByText("Alice")).length).toBeGreaterThan(0);
    expect(screen.getByText(/达到 10000 条上限/)).toBeInTheDocument();
    const req = m.DirectoryService!.search!.mock.calls[0]![0] as mygo.DirSearchDTO;
    expect(req.domainId).toBe("d1");
    expect(req.pageSize).toBe(500);
    expect(req.maxResults).toBe(10000);
  });

  it("后端拒绝（只读之外的权限/超时）以错误态展示，不伪造结果", async () => {
    m.DirectoryService!.search!.mockRejectedValue(callError("directory.access_denied", "denied"));
    renderPage();
    const run = await screen.findByRole("button", { name: "运行" });
    await waitFor(() => expect(run).toBeEnabled());
    await userEvent.click(run);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.queryByText("Alice")).not.toBeInTheDocument();
  });

  it("机密属性默认遮蔽；取消原生确认后不显示明文；确认后才显示且不进入查询缓存", async () => {
    const pc = entry(`CN=pc1,${BASE}`, { name: [val("pc1")], objectClass: [val("computer")] });
    pc.attributes.push({ name: "ms-Mcs-AdmPwd", values: [val("已屏蔽", { kind: "masked" })], masked: true, count: 1 });
    m.DirectoryService!.search!.mockResolvedValue({ entries: [pc], done: true, returned: 1, elapsedMs: 3, baseDn: BASE });
    m.DirectoryService!.entry!.mockResolvedValue(pc);
    renderPage();
    const run = await screen.findByRole("button", { name: "运行" });
    await waitFor(() => expect(run).toBeEnabled());
    await userEvent.click(run);
    await userEvent.click((await screen.findAllByText("pc1"))[0]!);
    expect(await screen.findByText("ms-Mcs-AdmPwd")).toBeInTheDocument();
    expect(screen.queryByText("S3cret!")).not.toBeInTheDocument();

    m.DirectoryService!.revealSecret!.mockRejectedValueOnce(callError("access.confirm_declined"));
    await userEvent.click(screen.getByRole("button", { name: /显示/ }));
    expect(await screen.findByText(/已取消/)).toBeInTheDocument();
    expect(screen.queryByText("S3cret!")).not.toBeInTheDocument();

    m.DirectoryService!.revealSecret!.mockResolvedValueOnce({ dn: pc.dn, attr: "ms-Mcs-AdmPwd", values: [val("S3cret!")] });
    await userEvent.click(screen.getByRole("button", { name: /显示/ }));
    expect(await screen.findByText("S3cret!")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /隐藏/ }));
    expect(screen.queryByText("S3cret!")).not.toBeInTheDocument();
  });

  it("卸载页面时放弃未读完的分页游标", async () => {
    m.DirectoryService!.search!.mockResolvedValue({ entries: [alice], done: false, cursor: "cur-1", returned: 1, elapsedMs: 3, baseDn: BASE });
    m.DirectoryService!.closeCursor!.mockResolvedValue(undefined);
    const { unmount } = renderPage();
    const run = await screen.findByRole("button", { name: "运行" });
    await waitFor(() => expect(run).toBeEnabled());
    await userEvent.click(run);
    expect((await screen.findAllByText("Alice")).length).toBeGreaterThan(0);
    unmount();
    expect(m.DirectoryService!.closeCursor).toHaveBeenCalledWith("cur-1");
  });

  it("复制明文后如实提示自行清除剪贴板，页面不自动清除", async () => {
    const writes: string[] = [];
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: (x: string) => (writes.push(x), Promise.resolve()) } });
    const pc = entry(`CN=pc1,${BASE}`, { name: [val("pc1")], objectClass: [val("computer")] });
    pc.attributes.push({ name: "ms-Mcs-AdmPwd", values: [val("已屏蔽", { kind: "masked" })], masked: true, count: 1 });
    m.DirectoryService!.search!.mockResolvedValue({ entries: [pc], done: true, returned: 1, elapsedMs: 3, baseDn: BASE });
    m.DirectoryService!.entry!.mockResolvedValue(pc);
    m.DirectoryService!.revealSecret!.mockResolvedValue({ dn: pc.dn, attr: "ms-Mcs-AdmPwd", values: [val("S3cret!")] });
    const { unmount } = renderPage();
    const run = await screen.findByRole("button", { name: "运行" });
    await waitFor(() => expect(run).toBeEnabled());
    await userEvent.click(run);
    await userEvent.click((await screen.findAllByText("pc1"))[0]!);
    await userEvent.click(await screen.findByRole("button", { name: /显示/ }));
    await screen.findByText("S3cret!");
    await userEvent.click(screen.getByRole("button", { name: /复制/ }));
    await waitFor(() => expect(writes).toEqual(["S3cret!"]));
    expect(await screen.findByText(/请自行清除剪贴板/)).toBeTruthy();
    unmount(); // 离开页面也不碰剪贴板：不核对内容的清除会抹掉用户后来复制的东西
    expect(writes).toEqual(["S3cret!"]);
  });

  it("保存查询：调用 SaveQuery 并带上当前过滤器/范围", async () => {
    m.DirectoryService!.saveQuery!.mockResolvedValue({ id: "q1", domainId: "d1", name: "禁用账号", baseDn: BASE, scope: "sub", filter: "(adminCount=1)", attributes: [], updatedAt: "" });
    renderPage();
    const filter = await screen.findByLabelText("过滤器");
    await userEvent.clear(filter);
    await userEvent.type(filter, "(adminCount=1)");
    await userEvent.type(screen.getByLabelText("查询名称"), "禁用账号");
    await userEvent.click(screen.getByRole("button", { name: "保存当前查询" }));
    await waitFor(() => expect(m.DirectoryService!.saveQuery).toHaveBeenCalled());
    const dto = m.DirectoryService!.saveQuery!.mock.calls[0]![0] as mygo.SavedQueryInputDTO;
    expect(dto).toMatchObject({ domainId: "d1", name: "禁用账号", filter: "(adminCount=1)", scope: "sub" });
  });
});
