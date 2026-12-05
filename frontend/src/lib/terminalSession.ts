import { FitAddon } from "@xterm/addon-fit";
import { WebglAddon } from "@xterm/addon-webgl";
import { Terminal, type ITerminalOptions, type ITheme } from "@xterm/xterm";
import { Channel } from "mygo-runtime";
import { toAppError, type AppError } from "@/lib/errors";
import { decodeBase64 } from "@/lib/remoteOutput";
import { RemoteOpsService, type TerminalChunkDTO } from "@/mygo";

/**
 * 交互终端的页面侧会话（不依赖 React）。远端会话由 RemoteOpsService.OpenTerminal 承载：
 * 输出以 base64 原始字节推送并只写入 xterm（不进 DOM 文本），键入以原始文本写回，尺寸变化经 TerminalResize 同步。
 * 终端输出来自目标设备，不可信：不加载剪贴板、图像等插件，OSC 0/2/52 被吞掉，链接经 Go 侧原生确认框打开（ARCHITECTURE.md §10）。
 */

type LinkHandler = NonNullable<ITerminalOptions["linkHandler"]>;

/** 超长地址无法让操作员核对，直接拒绝。 */
const MAX_LINK_LENGTH = 2048;
/** 控制字符与不可见格式字符（含双向文本控制符）：避免确认框里展示的地址与实际打开的不一致。 */
const UNSAFE_URL_CHARS = /[\p{Cc}\p{Cf}]/u;

/** 返回可以交给 Go 侧原生确认框的规范化 http(s) 地址；其他协议、含控制字符、超长或无法解析的文本返回 null。 */
export function webLinkURL(text: string): string | null {
  if (text.length > MAX_LINK_LENGTH || UNSAFE_URL_CHARS.test(text)) return null;
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  return url.protocol === "http:" || url.protocol === "https:" ? url.href : null;
}

/**
 * OSC 8 超链接的点击处理：只把合法的 http(s) 地址交给 onLink（由 Go 侧原生确认框展示完整地址并确认后再在系统浏览器打开）。
 * 这里不调用 window.open，也不改变 location：窗口不导航。
 */
export function makeLinkHandler(onLink: (url: string) => void): LinkHandler {
  return {
    allowNonHttpProtocols: false,
    activate: (_event, text) => {
      const url = webLinkURL(text);
      if (url !== null) onLink(url);
    },
  };
}

/** 吞掉远端的 OSC 0/2（改标题）与 OSC 52（写剪贴板）：处理函数返回 true 即阻止 xterm 的默认处理。 */
export function silenceOsc(term: Pick<Terminal, "parser">): void {
  for (const ident of [0, 2, 52]) term.parser.registerOscHandler(ident, () => true);
}

/**
 * connecting：已发出打开请求，等待第一段输出；open：可以键入；
 * closed：远端已结束（带退出码）；failed：出错（含 WebGL 不可用、渲染丢失）。
 */
export type TerminalState =
  | { kind: "connecting" }
  | { kind: "open" }
  | { kind: "closed"; exitCode: number }
  | { kind: "failed"; error: AppError };

export interface TerminalSessionOptions {
  assetId: string;
  credentialId: string;
  /** 仅用于界面显示（设备主机名）。 */
  label: string;
  /** 状态变化时调用，页面据此重绘。 */
  onChange: () => void;
  /** 进入终态（closed 或 failed）时调用一次，用于记录本次历史。 */
  onFinish?: (state: TerminalState) => void;
  /** 终端里的 http(s) 链接被点击时调用，交由 Go 侧原生确认框确认后在系统浏览器打开。 */
  onLink?: (url: string) => void;
}

const FONT_SIZE = 13;
const SCROLLBACK = 5000;
/** 挂载前拿不到实际尺寸时发给远端的兜底值。 */
const DEFAULT_COLS = 80;
const DEFAULT_ROWS = 24;
/** 连接中缓存的键入上限（字符），超出的部分丢弃。 */
const MAX_PENDING_INPUT = 4096;

type ColorKey = "background" | "foreground" | "cursor" | "selectionBackground" | "black" | "red" | "green" | "yellow" | "blue" | "magenta" | "cyan" | "white";

/** xterm 不读 CSS 类，颜色要以 --term-* 令牌的值直接交给它（DESIGN.md §2.2）。 */
const THEME_TOKENS: ReadonlyArray<readonly [ColorKey, string]> = [
  ["background", "--term-background"],
  ["foreground", "--term-foreground"],
  ["cursor", "--term-cursor"],
  ["selectionBackground", "--term-selection"],
  ["black", "--term-black"],
  ["red", "--term-red"],
  ["green", "--term-green"],
  ["yellow", "--term-yellow"],
  ["blue", "--term-blue"],
  ["magenta", "--term-magenta"],
  ["cyan", "--term-cyan"],
  ["white", "--term-white"],
];

function readToken(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function readTheme(): ITheme {
  const theme: ITheme = {};
  for (const [key, token] of THEME_TOKENS) {
    const value = readToken(token);
    if (value !== "") theme[key] = value;
  }
  return theme;
}

/** 页面自己发现的错误用 remote.* 的码登记，展示时与后端错误走同一套文案查表。 */
function localError(code: string): AppError {
  return { code, message: "", retryable: false };
}

/** 32 位十六进制会话 ID（不用 crypto.randomUUID：它只在安全上下文中可用）。 */
function newSessionId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
}

export class TerminalSession {
  /** 远端会话 ID：页面生成，之后用它写入、调整大小与关闭。 */
  readonly id = newSessionId();
  readonly label: string;
  private readonly assetId: string;
  private readonly credentialId: string;
  private readonly onChange: () => void;
  private readonly onFinish: ((state: TerminalState) => void) | undefined;
  private readonly onLink: ((url: string) => void) | undefined;
  private readonly container = document.createElement("div");
  private state: TerminalState = { kind: "connecting" };
  private term: Terminal | null = null;
  private fit: FitAddon | null = null;
  private resizeObserver: ResizeObserver | null = null;
  /** xterm 已创建（只创建一次；严格模式的二次挂载直接复用）。 */
  private mounted = false;
  /** 远端 OpenTerminal 已发出（只发出一次）。 */
  private remoteStarted = false;
  /** 远端已返回，会话已结束。 */
  private remoteEnded = false;
  private closeRequested = false;
  /** 连接中（尚未收到输出）缓存的键入。 */
  private pendingInput = "";
  /** 已进入终态（closed 或 failed）；之后状态不再变化，也不再回调 onFinish。 */
  private finalized = false;
  private cols = 0;
  private rows = 0;
  /** 远端最近一次知道的尺寸（OpenTerminal 的参数或 TerminalResize）。 */
  private sentCols = 0;
  private sentRows = 0;

  constructor(opts: TerminalSessionOptions) {
    this.assetId = opts.assetId;
    this.credentialId = opts.credentialId;
    this.label = opts.label;
    this.onChange = opts.onChange;
    this.onFinish = opts.onFinish;
    this.onLink = opts.onLink;
  }

  get status(): TerminalState {
    return this.state;
  }

  /** 会话是否已进入终态（closed 或 failed）。 */
  get finished(): boolean {
    return this.finalized;
  }

  /**
   * 把会话挂到 host 下。首次挂载时创建 xterm 并打开远端会话；之后再挂载只移动 DOM 并刷新尺寸。
   * React 严格模式会成对调用 effect，所以这里必须幂等。
   */
  attach(host: HTMLElement): void {
    host.appendChild(this.container);
    this.resizeObserver?.disconnect();
    this.resizeObserver = new ResizeObserver(() => this.refit());
    this.resizeObserver.observe(host);
    if (this.mounted) {
      this.refit();
      this.term?.focus();
      return;
    }
    this.mounted = true;
    if (!this.mountTerminal()) return;
    this.refit();
    this.term?.focus();
    void this.openRemote();
  }

  /** 从页面摘下（不影响远端会话）。 */
  detach(): void {
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
    this.container.remove();
  }

  /** 请求远端结束会话。远端已结束或已请求过时不做任何事。 */
  close(): void {
    if (this.closeRequested || !this.remoteStarted || this.remoteEnded) return;
    this.closeRequested = true;
    RemoteOpsService.terminalClose(this.id).catch((e: unknown) => {
      // 关闭失败时允许再次请求；远端仍在运行，页面上要能看到原因。
      this.closeRequested = false;
      this.set({ kind: "failed", error: toAppError(e) });
    });
  }

  /** 释放 xterm 与 DOM，并结束仍在运行的远端会话。 */
  dispose(): void {
    this.close();
    this.detach();
    this.term?.dispose();
    this.term = null;
  }

  /**
   * 创建 xterm、适配器与 WebGL 渲染器。WebGL 不可用时直接失败，不回退到 DOM 渲染器：
   * DOM 渲染器靠 <style> 注入样式，会被 index.html 的 CSP（style-src 'self'）挡掉，颜色与字体都会丢。
   */
  private mountTerminal(): boolean {
    const term = new Terminal({
      cursorBlink: true,
      fontFamily: readToken("--font-family-mono"),
      fontSize: FONT_SIZE,
      scrollback: SCROLLBACK,
      theme: readTheme(),
      linkHandler: makeLinkHandler((url) => this.onLink?.(url)),
    });
    this.term = term;
    silenceOsc(term);
    term.open(this.container);
    const fit = new FitAddon();
    term.loadAddon(fit);
    this.fit = fit;
    term.onData((data) => this.sendInput(data));
    try {
      const webgl = new WebglAddon();
      webgl.onContextLoss(() => this.renderLost());
      term.loadAddon(webgl);
    } catch {
      this.setFinal({ kind: "failed", error: localError("remote.webgl_unavailable") });
      return false;
    }
    return true;
  }

  private async openRemote(): Promise<void> {
    const cols = this.cols || DEFAULT_COLS;
    const rows = this.rows || DEFAULT_ROWS;
    this.remoteStarted = true;
    this.sentCols = cols;
    this.sentRows = rows;
    const channel = new Channel<TerminalChunkDTO>((chunk) => this.output(chunk));
    try {
      const done = await RemoteOpsService.openTerminal(
        { sessionId: this.id, assetId: this.assetId, credentialId: this.credentialId, cols, rows },
        channel,
      );
      this.remoteEnded = true;
      this.setFinal({ kind: "closed", exitCode: done.exitCode });
    } catch (e) {
      this.remoteEnded = true;
      this.setFinal({ kind: "failed", error: toAppError(e) });
    }
  }

  private output(chunk: TerminalChunkDTO): void {
    // 字节直接交给 xterm：它的解码器跨写入保留未完成的 UTF-8 序列。
    this.term?.write(decodeBase64(chunk.data));
    if (this.state.kind === "connecting") {
      // 第一段输出说明远端会话已注册，此后才能安全写入；连接中键入的内容在此补发。
      this.set({ kind: "open" });
      this.syncSize();
      const early = this.pendingInput;
      this.pendingInput = "";
      if (early !== "") this.sendInput(early);
    }
  }

  /** 键入（xterm onData）：连接中先缓存，已连接时经 RemoteOpsService.terminalWrite 写入，其余状态丢弃。 */
  sendInput(data: string): void {
    if (this.state.kind === "connecting") {
      // WriteTerminal 在会话注册前会报 remote.terminal_not_found：先缓存，首段输出后补发。
      if (this.pendingInput.length < MAX_PENDING_INPUT) this.pendingInput += data;
      return;
    }
    if (this.state.kind !== "open") return;
    RemoteOpsService.terminalWrite(this.id, data).catch((e: unknown) => {
      this.set({ kind: "failed", error: toAppError(e) });
    });
  }

  private renderLost(): void {
    this.setFinal({ kind: "failed", error: localError("remote.render_lost") });
    this.close();
  }

  private refit(): void {
    if (!this.term || !this.fit) return;
    this.fit.fit();
    this.cols = this.term.cols;
    this.rows = this.term.rows;
    this.syncSize();
  }

  /** 会话已打开且尺寸与远端已知的不同时，把新尺寸发给远端。 */
  private syncSize(): void {
    if (this.state.kind !== "open" || this.cols === 0) return;
    if (this.cols === this.sentCols && this.rows === this.sentRows) return;
    this.sentCols = this.cols;
    this.sentRows = this.rows;
    // 尺寸同步失败不影响输入输出；下一次尺寸变化会再次发送。
    RemoteOpsService.terminalResize(this.id, this.cols, this.rows).catch(() => undefined);
  }

  private set(next: TerminalState): void {
    if (this.finalized) return;
    this.state = next;
    this.onChange();
  }

  private setFinal(next: TerminalState): void {
    if (this.finalized) return;
    this.finalized = true;
    this.state = next;
    this.onFinish?.(next);
    this.onChange();
  }
}
