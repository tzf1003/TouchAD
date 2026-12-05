import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Play, Plus, RefreshCw, Settings2, ShieldAlert, ShieldCheck, Unplug, X } from "lucide-react";
import { useEffect, useId, useReducer, useRef, useState } from "react";
import { Channel } from "mygo-runtime";
import { DeviceConnDialog } from "@/components/DeviceConnDialog";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { ScopePlanDialog } from "@/components/ScopePlanDialog";
import { TerminalView } from "@/components/TerminalView";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Check, Field, Select, TextInput } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { useAccessState } from "@/lib/access";
import { toAppError, type AppError } from "@/lib/errors";
import { appendCapped, decodeBase64, StreamDecoder } from "@/lib/remoteOutput";
import { formatIpSourceMeta, scopeVerdictSummary } from "@/lib/scopeError";
import { TerminalSession, type TerminalState } from "@/lib/terminalSession";
import {
  AssetService,
  CredentialService,
  DeviceConnService,
  events,
  RemoteOpsService,
  RemoteService,
  SystemService,
  type AssetListRequest,
  type DeviceConnDTO,
  type DeviceSystemInfoDTO,
  type ExecChunkDTO,
  type RemoteStatusDTO,
  type ScopePlan,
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
  const { t, lang, errorText } = useI18n();
  const qc = useQueryClient();
  const roReasonId = useId();
  const accessState = useAccessState();
  const readOnly = accessState.data?.readOnly ?? true;

  const assets = useQuery({ queryKey: ["remote", "assets"], queryFn: () => AssetService.list(DEVICE_LIST) });
  const creds = useQuery({ queryKey: ["credentials"], queryFn: () => CredentialService.list() });
  const sessions = useQuery({ queryKey: ["remote", "sessions"], queryFn: () => RemoteService.sessions() });

  const [assetId, setAssetId] = useState("");
  const [pickedCred, setPickedCred] = useState("");
  const [connDialogOpen, setConnDialogOpen] = useState(false);
  const [authPlan, setAuthPlan] = useState<{ plan: ScopePlan; authorized: boolean } | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<AppError | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const conn = useQuery({
    queryKey: ["remote", "conn", assetId],
    queryFn: () => DeviceConnService.get(assetId),
    enabled: assetId !== "",
  });
  const scopeQ = useQuery({
    queryKey: ["asset", "scope", assetId],
    queryFn: () => AssetService.scope(assetId),
    enabled: assetId !== "",
  });
  // 只信任与当前所选设备一致的结果，避免切换设备时短暂显示上一台的状态。
  const cfg: DeviceConnDTO | undefined = conn.data?.assetId === assetId ? conn.data : undefined;
  const configured = cfg?.configured === true;
  const isSsh = configured && cfg?.protocol === "ssh";
  const isWinrm = configured && cfg?.protocol === "winrm";
  // 没有手选凭据时用设备的默认凭据；两者都没有则由后端以 remote.credential_required 拒绝。
  const credentialId = pickedCred !== "" ? pickedCred : (cfg?.defaultCredentialId ?? "");
  const selectedAsset = assets.data?.items.find((a) => a.id === assetId);
  const hostname = selectedAsset?.hostname ?? assetId;
  const verdict = scopeQ.data;
  const isAuthorized = verdict ? verdict.authorized : selectedAsset?.authorization === "authorized";
  const isExcluded = verdict?.excluded === true;
  const activeSessions = (sessions.data ?? []).filter(
    (s) => s.assetId === assetId && s.state !== "disconnected" && s.state !== "idle",
  );
  const ipMeta = selectedAsset ? formatIpSourceMeta(t, lang, selectedAsset.ip ?? "", selectedAsset.fieldSources?.ip) : null;

  // 订阅后端远程会话状态事件：撤销授权或断开连接后，立即刷新会话与设备授权态。
  useEffect(() => {
    const off = events.remoteStatus.on((st: RemoteStatusDTO) => {
      void qc.invalidateQueries({ queryKey: ["remote", "sessions"] });
      if (st.state === "disconnected") {
        void qc.invalidateQueries({ queryKey: ["remote", "assets"] });
        if (st.assetId === assetId) {
          void qc.invalidateQueries({ queryKey: ["asset", "scope", assetId] });
          if (st.reason) {
            setStatusNotice(t("rm.sessions.disconnected", { reason: st.reason }));
          }
        }
      }
    });
    return () => off();
  }, [qc, assetId, t]);

  async function startAuthToggle(authorize: boolean) {
    if (assetId === "" || authBusy) return;
    setAuthBusy(true);
    setAuthError(null);
    setStatusNotice(null);
    try {
      const plan = await AssetService.authorizePreview(assetId, authorize);
      setAuthPlan({ plan, authorized: authorize });
    } catch (e) {
      setAuthError(toAppError(e));
    } finally {
      setAuthBusy(false);
    }
  }

  const disconnectAll = useMutation({
    mutationFn: () => RemoteService.disconnect(assetId, ""),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["remote", "sessions"] });
    },
    onError: (e) => setAuthError(toAppError(e)),
  });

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
  const linkError = openLink.error && toAppError(openLink.error).code !== "access.confirm_declined" ? toAppError(openLink.error) : null;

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
    setAuthPlan(null);
    setAuthError(null);
    setStatusNotice(null);
    setOutput("");
    setTruncated(false);
    setExitCode(null);
    setExecError(null);
    setLinkCancelled(false);
    openLink.reset();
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
          {assetId !== "" && selectedAsset ? (
            <div className="space-y-2 rounded-md border bg-sunken p-3 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-medium text-muted-foreground">{t("rm.auth.status")}</span>
                  {isAuthorized ? (
                    <Badge variant="success">
                      <ShieldCheck />
                      {t("rm.auth.inScope")}
                    </Badge>
                  ) : isExcluded ? (
                    <Badge variant="destructive">
                      <ShieldAlert />
                      {t("rm.auth.excluded")}
                    </Badge>
                  ) : (
                    <Badge variant="secondary">
                      <ShieldAlert />
                      {t("rm.auth.outOfScope")}
                    </Badge>
                  )}
                  {configured && cfg ? (
                    <Badge variant="outline">
                      {t("rm.conn.summary", {
                        protocol: cfg.protocol.toUpperCase(),
                        port: cfg.port || (cfg.protocol === "ssh" ? 22 : cfg.https ? 5986 : 5985),
                      })}
                    </Badge>
                  ) : null}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {isAuthorized ? (
                    <Button
                      size="sm"
                      variant="destructive-outline"
                      disabled={authBusy}
                      onClick={() => void startAuthToggle(false)}
                    >
                      {t("rm.auth.revoke")}
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={readOnly || authBusy}
                      aria-describedby={readOnly ? roReasonId : undefined}
                      onClick={() => void startAuthToggle(true)}
                    >
                      {t("rm.auth.authorize")}
                    </Button>
                  )}
                  <Button size="sm" variant="outline" onClick={() => setConnDialogOpen(true)}>
                    <Settings2 />
                    {configured ? t("rm.conn.edit") : t("rm.conn.configure")}
                  </Button>
                </div>
              </div>
              {verdict ? <p className="text-xs text-muted-foreground">{scopeVerdictSummary(t, verdict)}</p> : null}
              {ipMeta ? <p className="selectable font-mono text-xs text-muted-foreground">{ipMeta}</p> : null}
              {!isAuthorized && readOnly ? (
                <p id={roReasonId} className="text-xs text-muted-foreground">
                  {t("scope.readOnlyHint")}
                </p>
              ) : null}
              {activeSessions.length > 0 ? (
                <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-2 text-xs">
                  <span className="text-muted-foreground">
                    {t("rm.sessions.active", { count: activeSessions.length })}
                  </span>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={disconnectAll.isPending}
                    onClick={() => disconnectAll.mutate()}
                  >
                    <Unplug />
                    {t("rm.sessions.disconnect")}
                  </Button>
                </div>
              ) : null}
            </div>
          ) : null}
          {statusNotice ? <Notice>{statusNotice}</Notice> : null}
          {authError ? <ErrorState error={authError} title={t("common.opFailed")} /> : null}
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
            {linkCancelled ? <Notice>{t("common.cancelled")}</Notice> : null}
            {linkError ? <ErrorState error={linkError} title={t("rm.link.failed")} /> : null}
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
      <ScopePlanDialog
        plan={authPlan?.plan ?? null}
        readOnly={readOnly}
        onClose={() => setAuthPlan(null)}
        onRefresh={async () => {
          if (!authPlan || assetId === "") return;
          const fresh = await AssetService.authorizePreview(assetId, authPlan.authorized);
          setAuthPlan((cur) => (cur ? { ...cur, plan: fresh } : null));
        }}
        onSubmit={async (plan) => {
          if (!authPlan || assetId === "") return;
          await AssetService.setAuthorized(assetId, authPlan.authorized, plan.digest);
          setAuthPlan(null);
          setStatusNotice(
            !plan.relax && plan.sessions > 0
              ? t("scope.updatedClosed", { count: plan.sessions })
              : t("scope.updated"),
          );
          await Promise.all([
            qc.invalidateQueries({ queryKey: ["remote", "assets"] }),
            qc.invalidateQueries({ queryKey: ["asset", "scope", assetId] }),
            qc.invalidateQueries({ queryKey: ["access", "scopes"] }),
            qc.invalidateQueries({ queryKey: ["remote", "sessions"] }),
          ]);
        }}
      />

      {assetId !== "" ? (
        <DeviceConnDialog
          open={connDialogOpen}
          assetId={assetId}
          hostname={hostname}
          current={cfg}
          credentials={creds.data ?? []}
          readOnly={readOnly}
          onClose={() => setConnDialogOpen(false)}
          onSaved={async () => {
            setConnDialogOpen(false);
            setStatusNotice(t("devconn.saved"));
            await Promise.all([
              qc.invalidateQueries({ queryKey: ["remote", "conn", assetId] }),
              qc.invalidateQueries({ queryKey: ["remote", "sessions"] }),
            ]);
          }}
          onDeleted={async () => {
            setConnDialogOpen(false);
            setStatusNotice(t("devconn.deleted"));
            await Promise.all([
              qc.invalidateQueries({ queryKey: ["remote", "conn", assetId] }),
              qc.invalidateQueries({ queryKey: ["remote", "sessions"] }),
            ]);
          }}
        />
      ) : null}
    </div>
  );
}
