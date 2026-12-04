import { useMutation, useQuery } from "@tanstack/react-query";
import { ExternalLink, Play, Plus, RefreshCw, X } from "lucide-react";
import { useEffect, useReducer, useRef, useState } from "react";
import { Channel } from "mygo-runtime";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { TerminalView } from "@/components/TerminalView";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  DialogFooter,
  DialogHeader,
} from "@/components/ui/dialog";
import { Check, Field, Select, TextInput } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import { appendCapped, decodeBase64, StreamDecoder } from "@/lib/remoteOutput";
import { TerminalSession, type TerminalState } from "@/lib/terminalSession";
import {
  AssetService,
  CredentialService,
  DeviceConnService,
  RemoteOpsService,
  SystemService,
  type AssetListRequest,
  type DeviceConnDTO,
  type DeviceSystemInfoDTO,
  type ExecChunkDTO,
} from "@/mygo";

/** 设备列表只取目录中存在的对象；能否操作由后端授权检查决定，页面不做范围判断。 */
const DEVICE_LIST: AssetListRequest = {
  filter: {
    query: "",
    domainId: "",
    noDomain: false,
    ou: "",
    os: "",
    tag: "",
    favoriteOnly: false,
    source: "",
    dirState: "present",
    online: "",
    authorization: "",
  },
  sort: "hostname",
  desc: false,
  offset: 0,
  limit: 200,
};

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

/**
 * 外部链接确认框：终端输出里的链接来自目标环境、地址未经验证，必须先显示完整地址再由用户确认。
 * 这是页面内的普通确认（不回传任何凭证，也不新增 IPC）；打开动作本身由 SystemService.OpenExternal 校验协议。
 */
export function LinkConfirm({ url, onClose }: { url: string | null; onClose: () => void }) {
  const { t } = useI18n();
  const open = useMutation({ mutationFn: (u: string) => SystemService.openExternal(u) });
  return (
    <AlertDialog
      open={url !== null}
      onOpenChange={(o) => {
        if (!o) onClose();
      }}
    >
      <AlertDialogContent>
        <DialogHeader>
          <AlertDialogTitle>{t("rm.link.title")}</AlertDialogTitle>
          <AlertDialogDescription>{t("rm.link.desc")}</AlertDialogDescription>
        </DialogHeader>
        <p className="break-all rounded-md border p-2 font-mono text-xs">{url}</p>
        {open.isError ? <ErrorState error={toAppError(open.error)} title={t("common.opFailed")} /> : null}
        <DialogFooter>
          <AlertDialogCancel asChild>
            <Button variant="outline">{t("common.cancel")}</Button>
          </AlertDialogCancel>
          <Button
            disabled={open.isPending}
            onClick={() => {
              if (url !== null) open.mutate(url, { onSuccess: onClose });
            }}
          >
            <ExternalLink />
            {t("rm.link.open")}
          </Button>
        </DialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function SysInfo({ info }: { info: DeviceSystemInfoDTO }) {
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
          <dd className="min-w-0 break-all">{v === "" ? none : v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function RemoteManagement() {
  const { t, errorText } = useI18n();
  const assets = useQuery({ queryKey: ["remote", "assets"], queryFn: () => AssetService.list(DEVICE_LIST) });
  const creds = useQuery({ queryKey: ["credentials"], queryFn: () => CredentialService.list() });

  const [assetId, setAssetId] = useState("");
  const [pickedCred, setPickedCred] = useState("");
  const conn = useQuery({
    queryKey: ["remote", "conn", assetId],
    queryFn: () => DeviceConnService.get(assetId),
    enabled: assetId !== "",
  });
  // 只信任与当前所选设备一致的结果，避免切换设备时短暂显示上一台的状态。
  const cfg: DeviceConnDTO | undefined = conn.data?.assetId === assetId ? conn.data : undefined;
  const configured = cfg?.configured === true;
  const isSsh = configured && cfg?.protocol === "ssh";
  const isWinrm = configured && cfg?.protocol === "winrm";
  // 没有手选凭据时用设备的默认凭据；两者都没有则由后端以 remote.credential_required 拒绝。
  const credentialId = pickedCred !== "" ? pickedCred : (cfg?.defaultCredentialId ?? "");
  const hostname = assets.data?.items.find((a) => a.id === assetId)?.hostname ?? assetId;

  const [pendingLink, setPendingLink] = useState<string | null>(null);

  // 终端会话：标签页状态在 React 里，远端会话的生命周期由 registry 统一兜底（卸载时全部释放）。
  const [registry] = useState(() => new Map<string, TerminalSession>());
  const [tabs, setTabs] = useState<TerminalSession[]>([]);
  const [activeId, setActiveId] = useState("");
  const [, rerender] = useReducer((n: number) => n + 1, 0);
  useEffect(() => () => registry.forEach((s) => s.dispose()), [registry]);
  const active = tabs.find((s) => s.id === activeId);

  function openTab() {
    if (!isSsh || assetId === "" || credentialId === "") return;
    const session = new TerminalSession({
      assetId,
      credentialId,
      label: hostname,
      onChange: () => rerender(),
      onLink: (url) => setPendingLink(url),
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

  // 命令执行与执行记录（仅内存）。
  const [line, setLine] = useState("");
  const [powerShell, setPowerShell] = useState(false);
  const [running, setRunning] = useState(false);
  const [output, setOutput] = useState("");
  const [truncated, setTruncated] = useState(false);
  const [exitCode, setExitCode] = useState<number | null>(null);
  const [execError, setExecError] = useState<AppError | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const historySeq = useRef(0);

  async function run() {
    const cmd = line.trim();
    if (cmd === "" || running || !configured || credentialId === "") return;
    const usePS = isWinrm && powerShell;
    historySeq.current += 1;
    const id = historySeq.current;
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
      append((c.stream === "stderr" ? stderr : stdout).push(decodeBase64(c.data)));
    });
    try {
      const res = await RemoteOpsService.exec({ assetId, credentialId, line: cmd, powerShell: usePS }, channel);
      append(stdout.flush());
      append(stderr.flush());
      setExitCode(res.exitCode);
      setHistory((h) => [{ id, line: cmd, powerShell: usePS, exitCode: res.exitCode }, ...h].slice(0, HISTORY_MAX));
    } catch (e) {
      const err = toAppError(e);
      setExecError(err);
      setHistory((h) => [{ id, line: cmd, powerShell: usePS, error: err }, ...h].slice(0, HISTORY_MAX));
    } finally {
      setRunning(false);
    }
  }

  const sysinfo = useMutation({
    mutationFn: (): Promise<DeviceSystemInfoDTO> => RemoteOpsService.systemInfo(assetId, credentialId),
  });

  function pickDevice(id: string) {
    setAssetId(id);
    setPickedCred("");
    setOutput("");
    setTruncated(false);
    setExitCode(null);
    setExecError(null);
    sysinfo.reset();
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

  return (
    <div className="mx-auto max-w-5xl space-y-4">
      <div className="space-y-1">
        <h1 className="text-xl font-semibold">{t("rm.title")}</h1>
        <p className="text-sm text-muted-foreground">{t("rm.lead")}</p>
      </div>

      {assets.isError ? <ErrorState error={toAppError(assets.error)} /> : null}

      <Card>
        <CardHeader>
          <CardTitle>{t("rm.target")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-2 gap-4">
            <Field id="rm-device" label={t("rm.device")}>
              <Select id="rm-device" value={assetId} onChange={(e) => pickDevice(e.target.value)}>
                <option value="">{t("rm.device.placeholder")}</option>
                {(assets.data?.items ?? []).map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname}
                    {a.ip ? ` (${a.ip})` : ""}
                  </option>
                ))}
              </Select>
            </Field>
            <Field id="rm-cred" label={t("rm.credential")}>
              <Select
                id="rm-cred"
                value={credentialId}
                disabled={assetId === ""}
                onChange={(e) => setPickedCred(e.target.value)}
              >
                <option value="">{t("rm.credential.placeholder")}</option>
                {(creds.data ?? []).map((c) => (
                  <option key={c.id} value={c.id}>
                    {`${c.name} (${c.username})`}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          {creds.isError ? <ErrorState error={toAppError(creds.error)} /> : null}
          {assets.data?.items.length === 0 ? <Notice>{t("rm.noDevices")}</Notice> : null}
          {creds.data?.length === 0 ? <Notice>{t("rm.noCredentials")}</Notice> : null}
          {conn.isError ? <ErrorState error={toAppError(conn.error)} /> : null}
          {assetId !== "" && conn.isSuccess && !configured ? <Notice tone="warning">{t("rm.notConfigured")}</Notice> : null}
          {isWinrm ? <Notice>{t("rm.winrmNote")}</Notice> : null}
        </CardContent>
      </Card>

      {isSsh ? (
        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <CardTitle>{t("rm.terminal.title")}</CardTitle>
            <Button size="sm" onClick={openTab} disabled={credentialId === ""}>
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
            {active && active.status.kind === "failed" ? (
              <ErrorState error={active.status.error} title={t("rm.terminal.failed")} />
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      {configured ? (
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
                      disabled={running}
                      onChange={(e) => setLine(e.target.value)}
                    />
                  </Field>
                </div>
                <Button type="submit" disabled={running || line.trim() === "" || credentialId === ""}>
                  <Play />
                  {running ? t("rm.exec.running") : t("rm.exec.run")}
                </Button>
              </div>
              {isWinrm ? (
                <Check
                  id="rm-ps"
                  label={t("rm.exec.powerShell")}
                  checked={powerShell}
                  disabled={running}
                  onChange={setPowerShell}
                />
              ) : null}
            </form>
            {execError ? <ErrorState error={execError} title={t("common.opFailed")} /> : null}
            {truncated ? <Notice tone="warning">{t("rm.exec.truncated")}</Notice> : null}
            <pre
              role="log"
              aria-label={t("rm.exec.output")}
              className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-md bg-term p-3 font-mono text-xs text-term-foreground"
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
                      <code className="font-mono">{h.line}</code>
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
      ) : null}

      {configured ? (
        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <CardTitle>{t("rm.sysinfo.title")}</CardTitle>
            {isWinrm ? (
              <Button size="sm" variant="outline" onClick={() => sysinfo.mutate()} disabled={sysinfo.isPending}>
                <RefreshCw />
                {t("rm.sysinfo.query")}
              </Button>
            ) : null}
          </CardHeader>
          <CardContent className="space-y-3">
            {isWinrm ? null : <Notice>{t("rm.sysinfo.winrmOnly")}</Notice>}
            {sysinfo.isError ? <ErrorState error={toAppError(sysinfo.error)} title={t("common.opFailed")} /> : null}
            {sysinfo.data ? <SysInfo info={sysinfo.data} /> : null}
          </CardContent>
        </Card>
      ) : null}

      <LinkConfirm url={pendingLink} onClose={() => setPendingLink(null)} />
    </div>
  );
}
