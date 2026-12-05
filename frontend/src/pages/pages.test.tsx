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
import { Overview } from "./Overview";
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

const pin = (over: Record<string, unknown> = {}) => ({
  host: "dc1.lab.test", spkiSha256: "ab".repeat(32), certSha256: "cd".repeat(32), subject: "CN=dc1.lab.test", issuer: "CN=Lab CA",
  notBefore: "2026-01-01T00:00:00Z", notAfter: "2027-01-01T00:00:00Z", pinnedAt: "2026-06-01T00:00:00Z", expiry: "ok", ...over,
});
const dom = (over: Record<string, unknown> = {}) => ({
  id: "d1", name: "lab", dnsName: "lab.test", baseDn: "", netbiosName: "", servers: [{ host: "dc1.lab.test" }], port: 0, effectivePort: 636, transport: "ldaps",
  useGc: false, authType: "simple", credentialId: "", realm: "", kdcs: [], tlsCaPem: "", timeoutSec: 10, tlsSkipVerify: false, allowPlaintextBind: false,
  readOnly: true, namingContexts: [], lastTestStatus: "", lastTestError: "", tlsPins: [], createdAt: "", updatedAt: "", ...over,
});

describe("域页：证书固定", () => {
  it("同钥换发过证书：显示「证书已换发，公钥未变」；没换发过则不显示", async () => {
    m.DomainService!.list!.mockResolvedValue([dom({ tlsPins: [pin({ reissuedAt: "2026-09-01T00:00:00Z" })] })]);
    const { unmount } = renderPage(<Domains />);
    expect(await screen.findByText(/证书已换发，公钥未变（2026-09-01 起记录已刷新）/)).toBeInTheDocument();
    unmount();
    m.DomainService!.list!.mockResolvedValue([dom({ tlsPins: [pin()] })]);
    renderPage(<Domains />);
    await screen.findByText("当前");
    expect(screen.queryByText(/证书已换发/)).toBeNull();
  });

  it("未固定：点击后只传主机与模式（指纹不经页面），取消原生确认只提示「已取消」", async () => {
    m.DomainService!.list!.mockResolvedValue([dom()]);
    m.DomainService!.pinCertificate!.mockRejectedValue(callError("access.confirm_declined"));
    const user = userEvent.setup();
    renderPage(<Domains />);
    await user.click(await screen.findByRole("button", { name: "按指纹固定当前证书" }));
    await waitFor(() => expect(m.DomainService!.pinCertificate).toHaveBeenCalledWith("d1", "dc1.lab.test", "replace"));
    expect(await screen.findByText("已取消")).toBeInTheDocument();
    expect(screen.queryByText("操作失败")).toBeNull();
  });

  it("已固定：显示当前/备用与到期提示；可加备用与移除；已有 2 个时不再给「加为备用」", async () => {
    m.DomainService!.list!.mockResolvedValue([dom({ tlsPins: [pin({ expiry: "soon" }), pin({ spkiSha256: "ef".repeat(32) })] })]);
    m.DomainService!.unpinCertificate!.mockResolvedValue(dom());
    const user = userEvent.setup();
    renderPage(<Domains />);
    expect(await screen.findByText("当前")).toBeInTheDocument();
    expect(screen.getByText("备用")).toBeInTheDocument();
    expect(screen.getByText("30 天内到期")).toBeInTheDocument();
    expect(screen.getAllByText("AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB").length).toBe(1);
    expect(screen.queryByRole("button", { name: "加为备用" })).toBeNull();
    await user.click(screen.getAllByRole("button", { name: "移除" })[1]!);
    await waitFor(() => expect(m.DomainService!.unpinCertificate).toHaveBeenCalledWith("d1", "dc1.lab.test", "ef".repeat(32)));
  });

  it("连接状态 tls_error 有独立徽标", async () => {
    m.DomainService!.list!.mockResolvedValue([dom({ lastTestStatus: "tls_error", tlsPins: [pin()] })]);
    renderPage(<Domains />);
    expect(await screen.findByText("证书不符")).toBeInTheDocument();
  });

  it("pin 不符的诊断卡：并排显示，只有「核对后替换」，没有跳过校验的建议", async () => {
    m.DomainService!.list!.mockResolvedValue([dom({ tlsPins: [pin()] })]);
    m.DomainService!.test!.mockResolvedValue({
      ok: false, secure: false, elapsedMs: 5, stages: [], server: "dc1.lab.test",
      error: { code: "ldap.tls.pin_mismatch", message: "m", hint: "h", retryable: false },
      pinMismatch: { host: "dc1.lab.test", pinned: [pin()], peer: { spkiSha256: "12".repeat(32), certSha256: "34".repeat(32), certSha1: "", subject: "CN=other", issuer: "CN=other", notBefore: "2026-01-01T00:00:00Z", notAfter: "2027-01-01T00:00:00Z" } },
    });
    m.DomainService!.pinCertificate!.mockResolvedValue(dom());
    const user = userEvent.setup();
    renderPage(<Domains />);
    await user.click(await screen.findByRole("button", { name: /测试/ }));
    expect(await screen.findByText("dc1.lab.test 出示的证书与已固定的不一致")).toBeInTheDocument();
    expect(screen.getByText("已固定")).toBeInTheDocument();
    expect(screen.getByText("服务器这次出示")).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/跳过证书校验|跳过校验：|关闭证书校验/);
    expect(screen.queryByRole("button", { name: /跳过/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: "核对后替换 pin" }));
    await waitFor(() => expect(m.DomainService!.pinCertificate).toHaveBeenCalledWith("d1", "dc1.lab.test", "replace"));
  });

  it("TLS 不被信任（非 pin 不符）：诊断里给出「按指纹固定」", async () => {
    m.DomainService!.list!.mockResolvedValue([dom()]);
    m.DomainService!.test!.mockResolvedValue({
      ok: false, secure: false, elapsedMs: 5, stages: [], server: "dc1.lab.test",
      error: { code: "ldap.tls.unknown_authority", message: "x", hint: "", retryable: false },
    });
    const user = userEvent.setup();
    renderPage(<Domains />);
    await user.click(await screen.findByRole("button", { name: /测试/ }));
    expect((await screen.findAllByRole("button", { name: "按指纹固定 dc1.lab.test 的证书" })).length).toBe(1);
  });

  it("明文 LDAP 的域不显示固定入口", async () => {
    m.DomainService!.list!.mockResolvedValue([dom({ transport: "ldap" })]);
    renderPage(<Domains />);
    await screen.findByText("lab");
    expect(screen.queryByText("已固定的服务器证书")).toBeNull();
  });
});

describe("总览：固定证书到期提示", () => {
  it("有 pin 临近到期时给出提示，列出域与主机", async () => {
    m.SystemService!.info!.mockResolvedValue({ version: "x", os: "linux", arch: "amd64", dev: true, dataDir: "/d", operator: "op" });
    m.SystemService!.health!.mockResolvedValue({ status: "ok", components: [] });
    m.DomainService!.list!.mockResolvedValue([dom({ tlsPins: [pin({ expiry: "expired", notAfter: "2026-01-01T00:00:00Z" })] })]);
    renderPage(<Overview />);
    expect(await screen.findByText(/lab · dc1.lab.test · 已过期 \(2026-01-01\)/)).toBeInTheDocument();
  });

  it("没有到期问题时不出现提示", async () => {
    m.SystemService!.info!.mockResolvedValue({ version: "x", os: "linux", arch: "amd64", dev: true, dataDir: "/d", operator: "op" });
    m.SystemService!.health!.mockResolvedValue({ status: "ok", components: [] });
    m.DomainService!.list!.mockResolvedValue([dom({ tlsPins: [pin()] })]);
    renderPage(<Overview />);
    await screen.findByText("linux/amd64");
    expect(screen.queryByText(/到期/)).toBeNull();
  });

  it("展示真实的资产总数、已授权数、在线/离线探测数与活动会话数（不造假）", async () => {
    m.SystemService!.info!.mockResolvedValue({ version: "x", os: "linux", arch: "amd64", dev: true, dataDir: "/d", operator: "op" });
    m.SystemService!.health!.mockResolvedValue({ status: "ok", components: [] });
    m.DomainService!.list!.mockResolvedValue([dom()]);
    m.AssetService!.list!.mockImplementation(async (req: mygo.AssetListRequest) => {
      if (req.filter.authorization === "authorized") return { items: [], total: 4, offset: 0, limit: 1 };
      if (req.filter.online === "online") return { items: [], total: 3, offset: 0, limit: 1 };
      if (req.filter.online === "offline") return { items: [], total: 2, offset: 0, limit: 1 };
      return { items: [], total: 10, offset: 0, limit: 1 };
    });
    m.RemoteService!.sessions!.mockResolvedValue([
      { assetId: "a1", credentialId: "c1", protocol: "ssh", state: "connected", generation: 1, at: "2026-12-05T00:00:00Z" },
      { assetId: "a2", credentialId: "c1", protocol: "winrm", state: "disconnected", generation: 1, at: "2026-12-05T00:00:00Z" },
    ]);
    renderPage(<Overview />);
    expect(await screen.findByText("10")).toBeInTheDocument();
    expect(screen.getByText("4")).toBeInTheDocument();
    expect(screen.getByText("3")).toBeInTheDocument();
    expect(screen.getByText("离线 2 · 未探测/未知 5")).toBeInTheDocument();
    expect(screen.getByText("已配置域 1 个")).toBeInTheDocument();
  });
});

describe("设置页", () => {
  const state = { readOnly: true, distinctApprover: false, defaultMinutes: 45, maxMinutes: 480 };
  const emptyScopes = { openDomainIds: [], domains: [], rules: [], explicitAssets: [] };
  it("开启写模式被取消：仍是只读，提示已取消", async () => {
    m.SettingsService!.list!.mockResolvedValue({});
    m.AccessService!.state!.mockResolvedValue(state);
    m.AccessService!.listScopes!.mockResolvedValue(emptyScopes);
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
    m.AccessService!.listScopes!.mockResolvedValue(emptyScopes);
    const user = userEvent.setup();
    renderPage(<Settings />);
    await user.selectOptions(await screen.findByLabelText("语言"), "en");
    expect(await screen.findByRole("heading", { name: "Settings" })).toBeInTheDocument();
    expect(m.SettingsService!.set).toHaveBeenCalledWith("ui.language", '"en"');
    expect(document.documentElement.lang).toBe("en");
  });
});
