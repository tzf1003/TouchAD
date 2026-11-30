import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());
vi.mock("@/lib/runtime", () => ({ hasRuntime: () => true }));
vi.mock("mygo-runtime", () => ({
  isCallError: (e: unknown) => e instanceof Error && e.name === "CallError",
  isMyGo: () => true,
  Channel: class {},
}));

import { TrustPanel } from "@/components/TrustPanel";
import { I18nProvider } from "@/i18n";
import { ThemeProvider } from "@/lib/theme";
import * as mygo from "@/mygo";
import { GroupPolicies } from "./GroupPolicies";
import { AclPanel } from "./ldap/AclPanel";

type Mock = ReturnType<typeof vi.fn>;
const m = mygo as unknown as Record<string, Record<string, Mock>>;

function wrap(ui: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <I18nProvider>
      <ThemeProvider>
        <QueryClientProvider client={client}>{ui}</QueryClientProvider>
      </ThemeProvider>
    </I18nProvider>,
  );
}

const XSS = '<img src=x onerror="window.__pwned=1">';
const BASE = "DC=lab,DC=touchad,DC=test";

beforeEach(() => {
  window.localStorage.clear();
  vi.clearAllMocks();
  m.DomainService!.list!.mockResolvedValue([{ id: "d1", name: "lab", baseDn: BASE } as mygo.DomainDTO]);
});

describe("ACL 标签页", () => {
  const acl: mygo.ACLResult = {
    dn: `OU=Corp,${BASE}`,
    owner: { sid: "S-1-5-21-1-2-3-512", name: "Domain Admins", kind: "group" },
    group: { sid: "S-1-5-21-1-2-3-512", name: "Domain Admins", kind: "group" },
    daclPresent: true,
    protected: false,
    autoInherited: true,
    aceTotal: 2,
    sddl: "O:DAG:DAD:AI(A;;GA;;;SY)",
    unresolved: 1,
    aces: [
      {
        index: 0, type: "Allow", allow: true, principal: { sid: "S-1-5-18", name: "SYSTEM", kind: "wellknown" }, mask: 0xf01ff,
        rights: [{ name: "DS_READ_PROP", code: "RP" }], flags: [], appliesTo: "this_only", inherited: false, sddl: "(A;;GA;;;SY)",
      },
      {
        index: 1, type: "Allow (object)", allow: true, principal: { sid: "S-1-5-21-1-2-3-9999", name: XSS, kind: "user" }, mask: 0x10,
        rights: [{ name: "DS_READ_PROP", code: "RP" }], objectType: { guid: "g", name: XSS, kind: "property-set" }, flags: ["INHERITED"],
        appliesTo: "children_all", inherited: true, sddl: "(OA;;RP;g;;S)",
      },
    ],
  };

  it("显示所有者、ACE 与继承来源；来自目录的字符串按纯文本渲染", async () => {
    m.DirectoryService!.acl!.mockResolvedValue(acl);
    const { container } = wrap(<AclPanel domainId="d1" dn={acl.dn} />);
    await waitFor(() => expect(m.DirectoryService!.acl).toHaveBeenCalledWith("d1", acl.dn));
    expect((await screen.findAllByText("Domain Admins")).length).toBeGreaterThan(0);
    expect(await screen.findAllByText(XSS)).not.toHaveLength(0);
    expect(container.querySelector("img")).toBeNull();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });

  it("读取失败时显示错误态而不是空表", async () => {
    const e = new Error(JSON.stringify({ code: "directory.acl_denied", message: "拒绝", retryable: false }));
    e.name = "CallError";
    m.DirectoryService!.acl!.mockRejectedValue(e);
    wrap(<AclPanel domainId="d1" dn={acl.dn} />);
    expect((await screen.findAllByText(/directory\.acl_denied|拒绝/)).length).toBeGreaterThan(0);
  });
});

describe("信任关系", () => {
  it("点开后读取并显示方向与属性位；无信任时给出空态", async () => {
    m.DirectoryService!.trusts!.mockResolvedValue({
      domain: BASE,
      trusts: [{
        dn: `CN=corp.example,CN=System,${BASE}`, partner: "corp.example", flatName: "CORP", direction: 3, directionName: "bidirectional", type: 2,
        typeName: "uplevel", attributes: 8, attributeFlags: ["FOREST_TRANSITIVE"], kind: "forest", transitive: true, sidFilter: "on", selectiveAuth: false,
      }],
    });
    wrap(<TrustPanel domainId="d1" />);
    expect(m.DirectoryService!.trusts).not.toHaveBeenCalled(); // 点开才查询
    await userEvent.click(screen.getByRole("button", { name: /信任|trust/i }));
    expect(await screen.findByText("corp.example")).toBeTruthy();
    expect(screen.getByText("FOREST_TRANSITIVE")).toBeTruthy();
    // 林信任在林边界默认做 SID 筛选：显示「已筛选」徽章，不能出现「未启用 SID 筛选」告警，也不能出现硬编码英文。
    expect(screen.queryByText(/未启用 SID 筛选|SID filtering off/)).toBeNull();
    expect(screen.queryByText("no SID filtering")).toBeNull();
    expect(screen.getByText(/^(SID 筛选|SID filtering)$/)).toBeTruthy();
    expect(screen.getByText(/^(可传递|Transitive)$/)).toBeTruthy();
  });

  it("外部信任缺少 QUARANTINED 位时给出本地化的告警，且不可传递；AAD 与不校验认证目标也有文案", async () => {
    m.DirectoryService!.trusts!.mockResolvedValue({
      domain: BASE,
      trusts: [
        { dn: `CN=ext.example,CN=System,${BASE}`, partner: "ext.example", direction: 3, directionName: "bidirectional", type: 2, typeName: "uplevel",
          attributes: 0x1000, attributeFlags: ["DISABLE_AUTH_TARGET_VALIDATION"], kind: "external", transitive: false, sidFilter: "off", selectiveAuth: false, authTargetValidationOff: true },
        { dn: `CN=tenant,CN=System,${BASE}`, partner: "tenant.onmicrosoft.com", direction: 2, directionName: "outbound", type: 5, typeName: "aad",
          attributes: 0, attributeFlags: [], kind: "aad", transitive: false, sidFilter: "n/a", selectiveAuth: false },
      ],
    });
    wrap(<TrustPanel domainId="d1" />);
    await userEvent.click(screen.getByRole("button", { name: /信任|trust/i }));
    expect(await screen.findByText("ext.example")).toBeTruthy();
    expect(screen.getByText(/^(未启用 SID 筛选|SID filtering off)$/)).toBeTruthy();
    expect(screen.getByText(/^(不校验认证目标|Auth target validation disabled)$/)).toBeTruthy();
    expect(screen.getAllByText(/^(不可传递|Non-transitive)$/).length).toBe(2);
    expect(screen.getByText(/^(Entra ID 信任|Entra ID trust)$/)).toBeTruthy();
    expect(screen.queryByText("non-transitive")).toBeNull();
  });

  it("没有信任关系时显示空态", async () => {
    m.DirectoryService!.trusts!.mockResolvedValue({ domain: BASE, trusts: [] });
    wrap(<TrustPanel domainId="d1" />);
    await userEvent.click(screen.getByRole("button", { name: /信任|trust/i }));
    expect(await screen.findByText(/没有信任关系|no trusts/i)).toBeTruthy();
  });
});

describe("组策略页", () => {
  const gpo: mygo.GPO = {
    dn: `CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,${BASE}`, id: "{31B2F340-016D-11D2-945F-00C04FB984F9}",
    displayName: XSS, versionNumber: 65537, userVersion: 1, computerVersion: 1, flags: 0, userEnabled: true, computerEnabled: true,
    fileSysPath: "\\\\lab\\sysvol\\x", wmiFilter: { id: "{W}", name: "Win10", query: "SELECT * FROM Win32_OperatingSystem", found: true },
    links: [{ targetDn: `OU=Corp,${BASE}`, targetKind: "ou", targetName: "Corp", disabled: false, enforced: true, order: 1, index: 0 }],
  };

  it("列出 GPO、版本与 WMI 过滤器，详情只读且名称按纯文本渲染", async () => {
    m.DirectoryService!.gpOs!.mockResolvedValue({
      gpos: [gpo],
      targets: [{ dn: `OU=Corp,${BASE}`, name: "Corp", kind: "ou", blockInheritance: true, links: [{ gpoId: gpo.id, gpoName: "Default", disabled: false, enforced: true, order: 1, index: 0 }] }],
    });
    const { container } = wrap(<GroupPolicies />);
    expect(await screen.findByText(XSS)).toBeTruthy();
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText("1/1")).toBeTruthy();
    await userEvent.click(screen.getByText(XSS));
    expect(await screen.findByText("SELECT * FROM Win32_OperatingSystem")).toBeTruthy();
    await userEvent.click(screen.getByRole("tab", { name: /链接位置|Link locations/ }));
    expect(await screen.findByText(/阻止继承|Block inheritance/)).toBeTruthy();
    // 只读：页面上没有任何修改类按钮。
    expect(screen.queryByRole("button", { name: /新建|删除|编辑|create|delete|edit/i })).toBeNull();
  });
});
