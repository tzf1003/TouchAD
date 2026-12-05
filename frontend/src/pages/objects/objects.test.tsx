import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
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
import { Users } from "../Users";
import { accountState, ouTree, splitDn } from "./config";
import { ObjectsPage } from "./ObjectsPage";

type Mock = ReturnType<typeof vi.fn>;
const m = mygo as unknown as Record<string, Record<string, Mock>>;

const BASE = "DC=lab,DC=touchad,DC=test";

function callError(code: string, message = "m"): Error {
  const e = new Error(JSON.stringify({ code, message, retryable: false }));
  e.name = "CallError";
  return e;
}

function renderPage(ui: React.ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <I18nProvider>
      <ThemeProvider>
        <QueryClientProvider client={client}>{ui}</QueryClientProvider>
      </ThemeProvider>
    </I18nProvider>,
  );
}

const obj = (over: Partial<mygo.DirObject>): mygo.DirObject => ({
  dn: `CN=Alice,OU=Users,OU=Corp,${BASE}`,
  kind: "user",
  name: "Alice",
  samAccountName: "alice",
  parentDn: `OU=Users,OU=Corp,${BASE}`,
  enabled: true,
  locked: false,
  ...over,
});

const page = (objects: mygo.DirObject[], over: Partial<mygo.ObjectPage> = {}): mygo.ObjectPage => ({
  objects,
  done: true,
  returned: objects.length,
  elapsedMs: 1,
  baseDn: BASE,
  filter: "(objectClass=user)",
  ...over,
});

const accessState = (readOnly: boolean) => ({ readOnly, distinctApprover: false, startReadOnly: true, defaultMinutes: 45, maxMinutes: 480 });

beforeEach(() => {
  window.localStorage.clear();
  vi.clearAllMocks();
  m.DomainService!.list!.mockResolvedValue([{ id: "d1", name: "lab", baseDn: BASE } as mygo.DomainDTO]);
  m.AccessService!.state!.mockResolvedValue(accessState(false));
});

describe("类型化页面：辅助函数", () => {
  it("splitDn 处理转义逗号；accountState 区分禁用/锁定", () => {
    expect(splitDn(`CN=Smith\\, Bob,OU=x,${BASE}`)).toEqual(["CN=Smith\\, Bob", "OU=x", "DC=lab", "DC=touchad", "DC=test"]);
    expect(accountState(obj({ enabled: false }))).toBe("disabled");
    expect(accountState(obj({ locked: true }))).toBe("locked");
    expect(accountState(obj({}))).toBe("enabled");
  });
  it("ouTree 把子 OU 排在父 OU 之后并带深度", () => {
    const rows = [
      obj({ kind: "ou", name: "Users", dn: `OU=Users,OU=Corp,${BASE}`, parentDn: `OU=Corp,${BASE}` }),
      obj({ kind: "ou", name: "Corp", dn: `OU=Corp,${BASE}`, parentDn: BASE }),
      obj({ kind: "ou", name: "Other", dn: `OU=Other,${BASE}`, parentDn: BASE }),
    ];
    const t = ouTree(rows, BASE).map((r) => [r.row.name, r.depth]);
    expect(t).toEqual([
      ["Corp", 0],
      ["Users", 1],
      ["Other", 0],
    ]);
  });
});

describe("用户页", () => {
  it("列出用户、状态筛选走服务端请求，选中后打开详情", async () => {
    const user = userEvent.setup();
    m.ObjectService!.list!.mockResolvedValue(page([obj({}), obj({ dn: `CN=Bob,OU=Users,${BASE}`, name: "Bob", samAccountName: "bob", enabled: false })]));
    m.ObjectService!.get!.mockResolvedValue({ ...obj({}), memberOf: [`CN=IT-Admins,OU=Groups,OU=Corp,${BASE}`], memberOfTruncated: false, membersTruncated: false, memberCount: 0 });
    renderPage(<Users />);
    expect(await screen.findByText("alice")).toBeInTheDocument();
    expect(screen.getByText("bob")).toBeInTheDocument();
    expect(m.ObjectService!.list!.mock.calls[0]![0]).toMatchObject({ domainId: "d1", kind: "user" });

    await user.selectOptions(screen.getByLabelText("账号状态"), "disabled");
    await waitFor(() => expect(m.ObjectService!.list!.mock.calls.at(-1)![0]).toMatchObject({ status: "disabled" }));

    await user.click(screen.getAllByRole("button", { name: "Alice" })[0]!);
    await waitFor(() => expect(m.ObjectService!.get).toHaveBeenCalledWith("d1", obj({}).dn, "user"));
    expect(await screen.findByRole("button", { name: "重置口令" })).toBeEnabled();
  });

  it("只读模式下新建按钮不可用", async () => {
    m.AccessService!.state!.mockResolvedValue(accessState(true));
    m.ObjectService!.list!.mockResolvedValue(page([obj({})]));
    renderPage(<Users />);
    await screen.findByText("alice");
    await waitFor(() => expect(screen.getByRole("button", { name: "新建用户" })).toBeDisabled());
  });

  it("重置口令：口令只出现在请求里；操作员取消时显示已取消", async () => {
    const user = userEvent.setup();
    m.ObjectService!.list!.mockResolvedValue(page([obj({})]));
    m.ObjectService!.get!.mockResolvedValue({ ...obj({}), memberOf: [], memberOfTruncated: false, membersTruncated: false, memberCount: 0 });
    m.ObjectService!.resetPassword!.mockRejectedValue(callError("access.confirm_declined"));
    renderPage(<Users />);
    await user.click((await screen.findAllByRole("button", { name: "Alice" }))[0]!);
    await user.click(await screen.findByRole("button", { name: "重置口令" }));
    const dlg = await screen.findByRole("dialog");
    const fields = within(dlg).getAllByLabelText(/口令/);
    await user.type(fields[0]!, "Sup3r-Secret-pw!");
    await user.type(fields[1]!, "Sup3r-Secret-pw!");
    await user.click(within(dlg).getByRole("button", { name: "重置口令" }));
    await waitFor(() => expect(m.ObjectService!.resetPassword).toHaveBeenCalled());
    expect(m.ObjectService!.resetPassword!.mock.calls[0]![0]).toMatchObject({ domainId: "d1", dn: obj({}).dn, password: "Sup3r-Secret-pw!" });
    expect(await within(dlg).findByText(/已取消/)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("Sup3r-Secret-pw!");
  });
});

describe("目录对象视图：计算机", () => {
  it("说明这里是目录对象而不是在线设备", async () => {
    m.ObjectService!.list!.mockResolvedValue(page([obj({ kind: "computer", name: "WS01", dn: `CN=WS01,${BASE}`, samAccountName: "WS01$", dnsHostName: "ws01.lab.touchad.test" })]));
    renderPage(<ObjectsPage kind="computer" />);
    expect(await screen.findByText("ws01.lab.touchad.test")).toBeInTheDocument();
    expect(screen.getByText(/不代表主机在线/)).toBeInTheDocument();
  });
});
