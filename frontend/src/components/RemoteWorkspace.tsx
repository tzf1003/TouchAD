import { useMutation } from "@tanstack/react-query";
import { Play, Plus, RefreshCw, X } from "lucide-react";
import { useEffect, useId, useReducer, useRef, useState } from "react";
import { Channel } from "mygo-runtime";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { TerminalView } from "@/components/TerminalView";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Check, Field, TextInput } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import { appendCapped, decodeBase64, StreamDecoder } from "@/lib/remoteOutput";
import { TerminalSession, type TerminalState } from "@/lib/terminalSession";
import {
  RemoteOpsService,
  SystemService,
  type DeviceConnDTO,
  type DeviceSystemInfoDTO,
  type ExecChunkDTO,
} from "@/mygo";

/** 执行记录只保存在内存里，条数有上限。 */
const HISTORY_MAX = 50;

const STATE_VARIANT: Record<TerminalState["kind"], "info" | "success" | "secondary" | "destructive"> = {
  connecting: "info",
  open: "success",
  closed: "secondary",
  failed: "destructive",
};

interface HistoryEntry {
  id: number;
  line: string;
  powerShell: boolean;
  exitCode?: number;
  error?: AppError;
}

function formatGiB(bytes: number): string {
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}

export function DeviceSysInfoGrid({ info }: { info: DeviceSystemInfoDTO }) {
  const { t } = useI18n();
  const none = t("common.none");
  const rows: Array<[string, string]> = [
    [t("rm.sysinfo.field.computerName"), info.computerName],
    [t("rm.sysinfo.field.os"), info.osCaption],
    [t("rm.sysinfo.field.osVersion"), info.osVersion],
    [t("rm.sysinfo.field.build"), info.osBuild],
    [t("rm.sysinfo.field.servicePack"), info.servicePack],
    [t("rm.sysinfo.field.updateRevision"), String(info.updateRevision)],
    [t("rm.sysinfo.field.lastBoot"), info.lastBoot],
    [t("rm.sysinfo.field.manufacturer"), info.manufacturer],
    [t("rm.sysinfo.field.model"), info.model],
    [t("rm.sysinfo.field.memory"), formatGiB(info.memoryBytes)],
    [t("rm.sysinfo.field.cpu"), info.cpuName],
    [t("rm.sysinfo.field.cores"), String(info.cpuCores)],
  ];
  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm">
      {rows.map(([k, v]) => (
        <div key={k} className="flex gap-2">
          <dt className="w-28 shrink-0 text-muted-foreground">{k}</dt>
          {/* 目标环境的原始数据按纯文本显示，不翻译。 */}
          <dd className="selectable min-w-0 break-all">{v === "" ? none : v}</dd>
        </div>
      ))}
    </dl>
  );
}

export interface RemoteWorkspaceProps {
  assetId: string;
  hostname: string;
  credentialId: string;
  conn?: DeviceConnDTO;
  isAuthorized: boolean;
  /** 外部控制的未授权说明元素 ID；未传时本组件内部渲染说明并关联。 */
  unauthorizedReasonId?: string;
}

/**
 * 可复用的远程工作区（交互终端 + 命令执行 + WinRM 系统信息）：
 * 由 RemoteManagement 页与计算机详情的 Terminal Tab 共用，避免平行实现。
 * 未授权设备的远程入口禁用并经 aria-describedby 关联原因；真正拦截仍由 Go 侧 Guard 完成。
 */
export function RemoteWorkspace({
  assetId,
  hostname,
  credentialId,
  conn,
  isAuthorized,
  unauthorizedReasonId,
}: RemoteWorkspaceProps) {
  const { t, errorText } = useI18n();
  const localUnauthId = useId();
  const unauthId = unauthorizedReasonId ?? localUnauthId;

  const configured = conn?.configured === true && conn.assetId === assetId;
  const isSsh = configured && conn?.protocol === "ssh";
  const isWinrm = configured && conn?.protocol === "winrm";

  // 终端输出里的外链交由 Go 侧 SystemService.OpenExternal 处理：由 access.Confirmer 弹系统原生确认框展示完整地址。
  const [linkCancelled, setLinkCancelled] = useState(false);
  const openLink = useMutation({
    mutationFn: async (url: string) => {
      setLinkCancelled(false);
      await SystemService.openExternal(url);
    },
    onError: (e) => {
      if (toAppError(e).code === "access.confirm_declined") setLinkCancelled(true);
    },
  });
  const linkError =
    openLink.error && toAppError(openLink.error).code !== "access.confirm_declined"
      ? toAppError(openLink.error)
      : null;

  // 终端会话：标签页状态在 React 里，远端会话的生命周期由 registry 统一兜底（卸载时全部释放）。
  const [registry] = useState(() => new Map<string, TerminalSession>());
  const [tabs, setTabs] = useState<TerminalSession[]>([]);
  const [activeId, setActiveId] = useState("");
  const [, rerender] = useReducer((n: number) => n + 1, 0);
  useEffect(() => () => registry.forEach((s) => s.dispose()), [registry]);
  const active = tabs.find((s) => s.id === activeId);

  function openTab() {
    if (!isAuthorized || !isSsh || assetId === "" || credentialId === "") return;
    const session = new TerminalSession({
      assetId,
      credentialId,
      label: hostname,
      onChange: () => rerender(),
      onLink: (url) => openLink.mutate(url),
    });
    registry.set(session.id, session);
    setTabs((prev) => [...prev, session]);
    setActiveId(session.id);
  }

  function closeTab(id: string) {
    registry.get(id)?.dispose();
    registry.delete(id);
    const rest = tabs.filter((s) => s.id !== id);
    setTabs(rest);
    setActiveId((cur) => (cur === id ? (rest[rest.length - 1]?.id ?? "") : cur));
  }

  // 命令执行与执行记录（仅内存）。切换目标设备时重置当次输出与错误。
  const [line, setLine] = useState("");
  const [powerShell, setPowerShell] = useState(false);
  const [running, setRunning] = useState(false);
  const [output, setOutput] = useState("");
  const [truncated, setTruncated] = useState(false);
  const [exitCode, setExitCode] = useState<number | null>(null);
  const [execError, setExecError] = useState<AppError | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const historySeq = useRef(0);
  const prevAssetRef = useRef(assetId);
  // 代次：切换目标设备时递增。在飞命令的分片与结果只在代次未变时写入界面，旧设备的输出不会串到新设备上。
  const generation = useRef(0);

  const sysinfo = useMutation({
    mutationFn: (): Promise<DeviceSystemInfoDTO> => RemoteOpsService.systemInfo(assetId, credentialId),
  });

  useEffect(() => {
    if (prevAssetRef.current === assetId) return;
    prevAssetRef.current = assetId;
    generation.current += 1;
    setRunning(false);
    setOutput("");
    setTruncated(false);
    setExitCode(null);
    setExecError(null);
    setLinkCancelled(false);
    openLink.reset();
    sysinfo.reset();
  }, [assetId, openLink, sysinfo]);

  async function run() {
    const cmd = line.trim();
    if (!isAuthorized || cmd === "" || running || !configured || credentialId === "") return;
    const usePS = isWinrm && powerShell;
    historySeq.current += 1;
    const id = historySeq.current;
    // 本次命令所属的代次：切换设备后代次变化，之后到达的分片、结果与错误都不再写入界面。
    const gen = generation.current;
    const live = () => gen === generation.current;
    setRunning(true);
    setExecError(null);
    setExitCode(null);
    setOutput("");
    setTruncated(false);
    // stdout 与 stderr 各自一个解码器：UTF-8 字符可能被切在分片中间。
    const stdout = new StreamDecoder();
    const stderr = new StreamDecoder();
    let text = "";
    let cut = false;
    const append = (piece: string) => {
      if (piece === "") return;
      const r = appendCapped(text, piece);
      text = r.text;
      cut = cut || r.dropped;
      setOutput(text);
      setTruncated(cut);
    };
    const channel = new Channel<ExecChunkDTO>((c) => {
      if (!live()) return;
      append((c.stream === "stderr" ? stderr : stdout).push(decodeBase64(c.data)));
    });
    try {
      const res = await RemoteOpsService.exec({ assetId, credentialId, line: cmd, powerShell: usePS }, channel);
      if (!live()) return;
      append(stdout.flush());
      append(stderr.flush());
      setExitCode(res.exitCode);
      setHistory((h) => [{ id, line: cmd, powerShell: usePS, exitCode: res.exitCode }, ...h].slice(0, HISTORY_MAX));
    } catch (e) {
      if (!live()) return;
      const err = toAppError(e);
      setExecError(err);
      setHistory((h) => [{ id, line: cmd, powerShell: usePS, error: err }, ...h].slice(0, HISTORY_MAX));
    } finally {
      // 已切换设备时运行态已由重置清除；此时不能把新设备上另起的命令标记为结束。
      if (live()) setRunning(false);
    }
  }

  function stateLabel(s: TerminalState): string {
    switch (s.kind) {
      case "connecting":
        return t("rm.state.connecting");
      case "open":
        return t("rm.state.open");
      case "closed":
        return t("rm.state.closed", { code: s.exitCode });
      case "failed":
        return t("rm.state.failed");
    }
  }

  if (!configured) return null;

  return (
    <div className="space-y-4">
      {!isAuthorized && !unauthorizedReasonId ? (
        <Notice tone="warning">
          <span id={localUnauthId}>{t("rm.unauthorizedDisabled")}</span>
        </Notice>
      ) : null}

      {isSsh ? (
        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <CardTitle>{t("rm.terminal.title")}</CardTitle>
            <Button
              size="sm"
              onClick={openTab}
              disabled={!isAuthorized || credentialId === ""}
              aria-describedby={!isAuthorized ? unauthId : undefined}
            >
              <Plus />
              {t("rm.terminal.new")}
            </Button>
          </CardHeader>
          <CardContent className="space-y-3">
            {tabs.length === 0 ? <p className="text-sm text-muted-foreground">{t("rm.terminal.empty")}</p> : null}
            {tabs.length > 0 ? (
              <div role="tablist" className="flex flex-wrap gap-1">
                {tabs.map((s) => (
                  <div key={s.id} className="flex items-center gap-1 rounded-md border px-2 py-1 text-sm">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={s.id === activeId}
                      className={s.id === activeId ? "font-medium" : "text-muted-foreground"}
                      onClick={() => setActiveId(s.id)}
                    >
                      {s.label}
                    </button>
                    <Badge variant={STATE_VARIANT[s.status.kind]}>{stateLabel(s.status)}</Badge>
                    <button
                      type="button"
                      aria-label={t("rm.terminal.close", { name: s.label })}
                      className="text-muted-foreground hover:text-foreground"
                      onClick={() => closeTab(s.id)}
                    >
                      <X className="size-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            ) : null}
            {active ? <TerminalView key={active.id} session={active} /> : null}
            {linkCancelled ? <Notice>{t("common.cancelled")}</Notice> : null}
            {linkError ? <ErrorState error={linkError} title={t("rm.link.failed")} /> : null}
            {active && active.status.kind === "failed" ? (
              <ErrorState error={active.status.error} title={t("rm.terminal.failed")} />
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t("rm.exec.title")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <Notice>{t("rm.exec.confirmNote")}</Notice>
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              void run();
            }}
          >
            <div className="flex items-end gap-2">
              <div className="min-w-0 flex-1">
                <Field id="rm-line" label={t("rm.exec.line")}>
                  <TextInput
                    id="rm-line"
                    className="font-mono"
                    placeholder={t("rm.exec.placeholder")}
                    value={line}
                    disabled={running || !isAuthorized}
                    aria-describedby={!isAuthorized ? unauthId : undefined}
                    onChange={(e) => setLine(e.target.value)}
                  />
                </Field>
              </div>
              <Button
                type="submit"
                disabled={!isAuthorized || running || line.trim() === "" || credentialId === ""}
                aria-describedby={!isAuthorized ? unauthId : undefined}
              >
                <Play />
                {running ? t("rm.exec.running") : t("rm.exec.run")}
              </Button>
            </div>
            {isWinrm ? (
              <Check
                id="rm-ps"
                label={t("rm.exec.powerShell")}
                checked={powerShell}
                disabled={running || !isAuthorized}
                onChange={setPowerShell}
              />
            ) : null}
          </form>
          {execError ? <ErrorState error={execError} title={t("common.opFailed")} /> : null}
          {truncated ? <Notice tone="warning">{t("rm.exec.truncated")}</Notice> : null}
          <pre
            role="log"
            aria-label={t("rm.exec.output")}
            className="selectable max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-md bg-term p-3 font-mono text-xs text-term-foreground"
          >
            {output}
          </pre>
          {exitCode !== null ? (
            <p className="text-sm text-muted-foreground">{t("rm.exec.exitCode", { code: exitCode })}</p>
          ) : null}
          {history.length > 0 ? (
            <div className="space-y-1">
              <h3 className="text-sm font-medium">{t("rm.history.title")}</h3>
              <p className="text-xs text-muted-foreground">{t("rm.history.note")}</p>
              <ul className="divide-y text-sm">
                {history.map((h) => (
                  <li key={h.id} className="flex flex-wrap items-center gap-2 py-1">
                    <code className="selectable font-mono">{h.line}</code>
                    {h.powerShell ? <Badge variant="outline">PowerShell</Badge> : null}
                    {h.error ? (
                      <span className="text-danger">{errorText(h.error.code) ?? h.error.message}</span>
                    ) : (
                      <span className="text-muted-foreground">{t("rm.exec.exitCode", { code: h.exitCode ?? "" })}</span>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex-row items-center justify-between space-y-0">
          <CardTitle>{t("rm.sysinfo.title")}</CardTitle>
          {isWinrm ? (
            <Button
              size="sm"
              variant="outline"
              onClick={() => sysinfo.mutate()}
              disabled={!isAuthorized || sysinfo.isPending || credentialId === ""}
              aria-describedby={!isAuthorized ? unauthId : undefined}
            >
              <RefreshCw />
              {t("rm.sysinfo.query")}
            </Button>
          ) : null}
        </CardHeader>
        <CardContent className="space-y-3">
          {isWinrm ? null : <Notice>{t("rm.sysinfo.winrmOnly")}</Notice>}
          {sysinfo.isError ? <ErrorState error={toAppError(sysinfo.error)} title={t("common.opFailed")} /> : null}
          {sysinfo.data ? <DeviceSysInfoGrid info={sysinfo.data} /> : null}
        </CardContent>
      </Card>
    </div>
  );
}
