import { Terminal } from "@xterm/xterm";
import * as mygo from "@/mygo";
import { beforeAll, beforeEach, describe, expect, it, vi, type Mock } from "vitest";

const state = vi.hoisted(() => ({ webgl: true }));

vi.mock("@xterm/addon-webgl", () => ({
  WebglAddon: class {
    constructor() {
      if (!state.webgl) throw new Error("WebGL2 not supported");
    }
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
vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());
vi.mock("mygo-runtime", () => ({
  isCallError: () => false,
  isMyGo: () => true,
  Channel: class {
    constructor(public onmessage?: (m: unknown) => void) {}
  },
}));

import { makeLinkHandler, silenceOsc, TerminalSession, webLinkURL } from "./terminalSession";

type RemoteMocks = Record<"openTerminal" | "terminalWrite" | "terminalClose", Mock>;
const remote = mygo.RemoteOpsService as unknown as RemoteMocks;
const flush = () => new Promise((r) => setTimeout(r, 0));
const writeTerm = (term: Terminal, data: string) => new Promise<void>((r) => term.write(data, r));

describe("OSC 处理", () => {
  it("对照：未屏蔽时 OSC 0/2 会改标题（下面的断言因此有效）", async () => {
    const term = new Terminal();
    const titles: string[] = [];
    term.onTitleChange((t) => titles.push(t));
    await writeTerm(term, "\x1b]0;evil\x07\x1b]2;evil2\x07");
    expect(titles).toEqual(["evil", "evil2"]);
    term.dispose();
  });

  it("屏蔽后 OSC 0/2 不改标题", async () => {
    const term = new Terminal();
    silenceOsc(term);
    const titles: string[] = [];
    term.onTitleChange((t) => titles.push(t));
    await writeTerm(term, "\x1b]0;evil\x07\x1b]2;evil2\x07");
    expect(titles).toEqual([]);
    term.dispose();
  });

  it("OSC 52 不写剪贴板，载荷也不显示在屏幕上", async () => {
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const term = new Terminal();
    silenceOsc(term);
    await writeTerm(term, "\x1b]52;c;SGVsbG8=\x07AB");
    expect(writeText).not.toHaveBeenCalled();
    expect(term.buffer.active.getLine(0)?.translateToString(true)).toBe("AB");
    term.dispose();
  });
});

describe("链接策略", () => {
  it("只接受 http(s)，并返回规范化地址", () => {
    expect(webLinkURL("https://example.com/a")).toBe("https://example.com/a");
    expect(webLinkURL("HTTP://EXAMPLE.com")).toBe("http://example.com/");
    expect(webLinkURL("javascript:alert(1)")).toBeNull();
    expect(webLinkURL("file:///etc/passwd")).toBeNull();
    expect(webLinkURL("ftp://example.com/")).toBeNull();
    expect(webLinkURL("not a url")).toBeNull();
  });

  it("超长或含控制/双向格式字符的地址不交给确认框", () => {
    expect(webLinkURL(`https://example.com/${"a".repeat(2100)}`)).toBeNull();
    expect(webLinkURL("https://example.com/a\nb")).toBeNull();
    expect(webLinkURL("https://example.com/\u202eevil")).toBeNull();
  });

  it("点击链接只调用 onLink（进入确认流），不打开新窗口", () => {
    const onLink = vi.fn();
    const open = vi.spyOn(window, "open").mockImplementation(() => null);
    const handler = makeLinkHandler(onLink);
    handler.activate(new MouseEvent("click"), "https://example.com/x", {} as never);
    handler.activate(new MouseEvent("click"), "javascript:alert(1)", {} as never);
    expect(onLink).toHaveBeenCalledTimes(1);
    expect(onLink).toHaveBeenCalledWith("https://example.com/x");
    expect(open).not.toHaveBeenCalled();
    open.mockRestore();
  });
});

describe("TerminalSession", () => {
  beforeAll(() => {
    // jsdom 没有 matchMedia；xterm 的 open() 会读取它来处理 DPR 变化。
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
  });

  beforeEach(() => {
    state.webgl = true;
    vi.resetAllMocks();
  });

  function newSession() {
    const onChange = vi.fn();
    const onFinish = vi.fn();
    const session = new TerminalSession({ assetId: "a1", credentialId: "c1", label: "lab", onChange, onFinish });
    return { session, onChange, onFinish };
  }

  function host(): HTMLElement {
    const el = document.createElement("div");
    document.body.appendChild(el);
    return el;
  }

  /** 让 openTerminal 挂起，返回它的 Channel 与结束函数。 */
  function pendingOpen() {
    const box: { channel?: { onmessage: (c: { data: string }) => void }; finish?: (v: { exitCode: number }) => void } = {};
    remote.openTerminal.mockImplementation((_dto: unknown, ch: unknown) => {
      box.channel = ch as typeof box.channel;
      return new Promise((resolve) => {
        box.finish = resolve;
      });
    });
    return box;
  }

  it("WebGL 不可用：直接失败，不打开远端会话（不回退到 DOM 渲染器）", () => {
    state.webgl = false;
    const { session, onFinish } = newSession();
    session.attach(host());
    expect(session.status).toMatchObject({ kind: "failed", error: { code: "remote.webgl_unavailable" } });
    expect(remote.openTerminal).not.toHaveBeenCalled();
    expect(onFinish).toHaveBeenCalledTimes(1);
  });

  it("首段输出进入已连接；连接中的键入在首段输出后补发；远端结束只回调一次", async () => {
    const box = pendingOpen();
    remote.terminalWrite.mockResolvedValue(undefined);
    const { session, onFinish } = newSession();
    session.attach(host());
    expect(session.status.kind).toBe("connecting");
    expect(remote.openTerminal).toHaveBeenCalledWith(
      expect.objectContaining({ sessionId: session.id, assetId: "a1", credentialId: "c1" }),
      expect.anything(),
    );

    session.sendInput("ls\r");
    expect(remote.terminalWrite).not.toHaveBeenCalled();

    box.channel?.onmessage({ data: btoa("hello\r\n") });
    expect(session.status.kind).toBe("open");
    expect(remote.terminalWrite).toHaveBeenCalledWith(session.id, "ls\r");

    box.finish?.({ exitCode: 0 });
    await flush();
    expect(session.status).toEqual({ kind: "closed", exitCode: 0 });
    expect(onFinish).toHaveBeenCalledTimes(1);
    expect(session.finished).toBe(true);
  });

  it("close 只请求一次远端关闭；远端已结束后不再请求", async () => {
    const box = pendingOpen();
    remote.terminalClose.mockResolvedValue(undefined);
    const { session } = newSession();
    session.attach(host());
    box.channel?.onmessage({ data: btoa("$ ") });
    session.close();
    session.close();
    expect(remote.terminalClose).toHaveBeenCalledTimes(1);
    expect(remote.terminalClose).toHaveBeenCalledWith(session.id);

    box.finish?.({ exitCode: 130 });
    await flush();
    session.close();
    expect(remote.terminalClose).toHaveBeenCalledTimes(1);
  });

  it("dispose 释放 DOM 并请求远端关闭", () => {
    pendingOpen();
    remote.terminalClose.mockResolvedValue(undefined);
    const { session } = newSession();
    const el = host();
    session.attach(el);
    expect(el.childElementCount).toBe(1);
    session.dispose();
    expect(el.childElementCount).toBe(0);
    expect(remote.terminalClose).toHaveBeenCalledWith(session.id);
  });
});
