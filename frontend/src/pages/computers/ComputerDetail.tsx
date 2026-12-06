import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  Construction,
  ExternalLink,
  Eye,
  EyeOff,
  Pencil,
  Radar,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Star,
  Terminal,
  Unplug,
} from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Link, useInRouterContext, useNavigate, useParams, useSearchParams } from "react-router";
import {
  AuthorizationBadge,
  DirectoryStatusBadge,
  OnlineStatusDot,
  RemoteSessionStateBadge,
} from "@/components/AssetStatus";
import { DeleteButton } from "@/components/DeleteButton";
import { DeviceConnDialog } from "@/components/DeviceConnDialog";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { RemoteWorkspace } from "@/components/RemoteWorkspace";
import { ScopePlanDialog } from "@/components/ScopePlanDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, Select, TextArea, TextInput } from "@/components/ui/field";
import { useI18n, type MessageKey } from "@/i18n";
import { useAccessState } from "@/lib/access";
import { toAppError, type AppError } from "@/lib/errors";
import {
  formatDurationSince,
  formatShortTimestamp,
  isActiveRemoteSession,
  probeServiceLabel,
  probeServiceStateKey,
  probeServiceVariant,
} from "@/lib/remoteStatus";
import { formatIpSourceMeta, scopeVerdictSummary } from "@/lib/scopeError";
import {
  AssetService,
  CredentialService,
  DeviceConnService,
  DirectoryService,
  events,
  ObjectService,
  RemoteService,
  type Asset,
  type DeviceConnDTO,
  type ProbeOutcome,
  type RemoteStatusDTO,
  type ScopePlan,
  type SecretDTO,
} from "@/mygo";
import { ManualAssetDialog } from "./AssetDialogs";

type DetailTab =
  | "overview"
  | "properties"
  | "terminal"
  | "files"
  | "processes"
  | "services"
  | "event-logs"
  | "task-history";

interface TabDef {
  id: DetailTab;
  labelKey: MessageKey;
  futurePhase?: 4 | 5;
}

const TABS: readonly TabDef[] = [
  { id: "overview", labelKey: "computerDetail.tab.overview" },
  { id: "properties", labelKey: "computerDetail.tab.properties" },
  { id: "terminal", labelKey: "computerDetail.tab.terminal" },
  { id: "files", labelKey: "computerDetail.tab.files", futurePhase: 4 },
  { id: "processes", labelKey: "computerDetail.tab.processes", futurePhase: 4 },
  { id: "services", labelKey: "computerDetail.tab.services", futurePhase: 4 },
  { id: "event-logs", labelKey: "computerDetail.tab.eventLogs", futurePhase: 4 },
  { id: "task-history", labelKey: "computerDetail.tab.taskHistory", futurePhase: 5 },
];

const SECRET_AUTO_HIDE_MS = 30_000;

function isValidTab(v: string | null): v is DetailTab {
  return Boolean(v && TABS.some((tab) => tab.id === v));
}

function KvRow({ k, v, mono = false }: { k: string; v?: string | number | null; mono?: boolean }) {
  const { t } = useI18n();
  const display = v === undefined || v === null || v === "" ? t("common.none") : String(v);
  return (
    <div className="grid grid-cols-[8.5rem_1fr] gap-2 py-1 text-xs">
      <dt className="text-muted-foreground">{k}</dt>
      <dd className={`selectable min-w-0 break-all ${mono ? "font-mono" : ""}`}>{display}</dd>
    </div>
  );
}

/** Phase 4 / Phase 5 占位标签页：明确标注所属 Phase，不展示任何假数据。 */
function FutureTabPanel({ tab }: { tab: "files" | "processes" | "services" | "event-logs" | "task-history" }) {
  const { t } = useI18n();
  const map: Record<typeof tab, { phase: 4 | 5; title: MessageKey; desc: MessageKey }> = {
    files: { phase: 4, title: "computerDetail.future.files.title", desc: "computerDetail.future.files.desc" },
    processes: { phase: 4, title: "computerDetail.future.processes.title", desc: "computerDetail.future.processes.desc" },
    services: { phase: 4, title: "computerDetail.future.services.title", desc: "computerDetail.future.services.desc" },
    "event-logs": { phase: 4, title: "computerDetail.future.eventLogs.title", desc: "computerDetail.future.eventLogs.desc" },
    "task-history": { phase: 5, title: "computerDetail.future.taskHistory.title", desc: "computerDetail.future.taskHistory.desc" },
  };
  const info = map[tab];
  return (
    <Card>
      <CardContent className="flex flex-col items-center justify-center gap-3 py-12 text-center">
        <Construction className="size-8 text-muted-foreground" />
        <Badge variant="outline">{t("computerDetail.future.badge", { phase: info.phase })}</Badge>
        <h2 className="text-base font-semibold">{t(info.title)}</h2>
        <p className="max-w-md text-sm text-muted-foreground">{t(info.desc)}</p>
      </CardContent>
    </Card>
  );
}

/** 计算机属性 Tab：目录同步对象展示实时目录属性、所属组与 LAPS 等敏感属性（经原生确认限时查看）；手工设备仅展示台账字段。 */
function PropertiesTab({ asset }: { asset: Asset }) {
  const { t, lang } = useI18n();
  const canQueryDirectory = Boolean(
    asset.source === "ldap" && asset.domainId && asset.dn && asset.directory?.state !== "deleted",
  );

  const objQ = useQuery({
    queryKey: ["computer-detail", "obj", asset.domainId, asset.dn],
    queryFn: () => ObjectService.get(asset.domainId!, asset.dn!, "computer"),
    enabled: canQueryDirectory,
  });

  const entryQ = useQuery({
    queryKey: ["computer-detail", "entry", asset.domainId, asset.dn],
    queryFn: () => DirectoryService.entry(asset.domainId!, asset.dn!, []),
    enabled: canQueryDirectory,
  });

  // 敏感属性明文只存在本地组件状态中，绝不放进 React Query 缓存。每个属性各自一个 30 秒定时器：
  // 互不续期，到期只隐藏该属性；立即隐藏与卸载时清理对应定时器。
  const [revealed, setRevealed] = useState<Record<string, SecretDTO>>({});
  const hideTimers = useRef(new Map<string, number>());
  const mounted = useRef(false);
  const [revealingAttr, setRevealingAttr] = useState<string | null>(null);
  const [revealNotice, setRevealNotice] = useState<string | null>(null);
  const [revealErr, setRevealErr] = useState<AppError | null>(null);

  useEffect(() => {
    mounted.current = true;
    const timers = hideTimers.current;
    return () => {
      mounted.current = false;
      timers.forEach((timer) => window.clearTimeout(timer));
      timers.clear();
    };
  }, []);

  function hideAttr(attr: string) {
    const timer = hideTimers.current.get(attr);
    if (timer !== undefined) window.clearTimeout(timer);
    hideTimers.current.delete(attr);
    setRevealed((prev) => {
      const next = { ...prev };
      delete next[attr];
      return next;
    });
  }

  function showAttr(attr: string, secret: SecretDTO) {
    // 揭示请求可能在页面卸载后才返回：此时不展示，也不排定定时器（否则定时器会在卸载之后残留）。
    if (!mounted.current) return;
    const old = hideTimers.current.get(attr);
    if (old !== undefined) window.clearTimeout(old);
    hideTimers.current.set(attr, window.setTimeout(() => hideAttr(attr), SECRET_AUTO_HIDE_MS));
    setRevealed((prev) => ({ ...prev, [attr]: secret }));
  }

  async function revealAttr(attr: string) {
    if (!asset.domainId || !asset.dn || revealingAttr) return;
    setRevealingAttr(attr);
    setRevealErr(null);
    setRevealNotice(null);
    try {
      const secret = await DirectoryService.revealSecret(asset.domainId, asset.dn, attr);
      showAttr(attr, secret);
    } catch (e) {
      const appErr = toAppError(e);
      if (appErr.code === "access.confirm_declined") {
        setRevealNotice(t("common.cancelled"));
      } else {
        setRevealErr(appErr);
      }
    } finally {
      setRevealingAttr(null);
    }
  }

  if (!canQueryDirectory) {
    return (
      <div className="space-y-4">
        <Notice>
          {asset.source === "manual" ? t("computerDetail.props.manualNote") : t("computerDetail.props.deletedNote")}
        </Notice>
        <Card>
          <CardHeader>
            <CardTitle>{t("computerDetail.props.general")}</CardTitle>
          </CardHeader>
          <CardContent>
            <dl className="divide-y">
              <KvRow k={t("computers.col.hostname")} v={asset.hostname} mono />
              <KvRow k={t("computers.manual.fqdn")} v={asset.fqdn} mono />
              <KvRow k={t("computers.col.ip")} v={asset.ip} mono />
              <KvRow k={t("computerDetail.overview.domain")} v={asset.domainName} />
              <KvRow k={t("computerDetail.overview.ou")} v={asset.ou} mono />
              <KvRow k={t("computerDetail.overview.os")} v={[asset.os, asset.osVersion].filter(Boolean).join(" ")} />
              <KvRow k={t("computerDetail.overview.note")} v={asset.note} />
            </dl>
          </CardContent>
        </Card>
      </div>
    );
  }

  const obj = objQ.data;
  const maskedAttrs = (entryQ.data?.attributes ?? []).filter((a) => a.masked);

  return (
    <div className="space-y-4">
      {objQ.isError ? <ErrorState error={toAppError(objQ.error)} /> : null}
      {objQ.isPending ? <p className="text-sm text-muted-foreground">{t("common.loading")}</p> : null}

      {obj ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>{t("computerDetail.props.general")}</CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="divide-y">
                <KvRow k={t("obj.col.name")} v={obj.name} mono />
                <KvRow k={t("obj.col.sam")} v={obj.samAccountName} mono />
                <KvRow k={t("obj.col.dnsHostName")} v={obj.dnsHostName} mono />
                <KvRow k={t("computerDetail.overview.dn")} v={obj.dn} mono />
                <KvRow k={t("obj.col.os")} v={[obj.operatingSystem, obj.operatingSystemVersion].filter(Boolean).join(" ")} />
                <KvRow k={t("obj.col.location")} v={obj.location} />
                <KvRow k={t("obj.col.description")} v={obj.description} />
                <KvRow k={t("obj.col.managedBy")} v={obj.managedBy} mono />
                <KvRow k={t("obj.col.sid")} v={obj.sid} mono />
              </dl>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>{t("computerDetail.props.accountControl")}</CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="divide-y">
                <KvRow
                  k={t("obj.filter.status")}
                  v={obj.enabled ? t("obj.status.enabled") : t("obj.status.disabled")}
                />
                <KvRow k={t("obj.col.uac")} v={obj.userAccountControl} mono />
                <KvRow
                  k={t("obj.col.pwdLastSet")}
                  v={obj.passwordLastSet ? formatShortTimestamp(obj.passwordLastSet, lang) : undefined}
                />
                <KvRow
                  k={t("obj.col.lastLogon")}
                  v={obj.lastLogonTimestamp ? formatShortTimestamp(obj.lastLogonTimestamp, lang) : undefined}
                />
                <KvRow
                  k={t("obj.col.created")}
                  v={obj.whenCreated ? formatShortTimestamp(obj.whenCreated, lang) : undefined}
                />
                <KvRow
                  k={t("obj.col.changed")}
                  v={obj.whenChanged ? formatShortTimestamp(obj.whenChanged, lang) : undefined}
                />
              </dl>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>{t("computerDetail.props.memberOf", { count: obj.memberOf.length })}</CardTitle>
            </CardHeader>
            <CardContent>
              {obj.memberOf.length === 0 ? (
                <p className="text-xs text-muted-foreground">{t("common.none")}</p>
              ) : (
                <ul className="max-h-52 space-y-1 overflow-auto font-mono text-xs">
                  {obj.memberOf.map((g) => (
                    <li key={g} className="selectable break-all border-b pb-1 last:border-b-0">
                      {g}
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>{t("computerDetail.props.secrets")}</CardTitle>
              <CardDescription>{t("computerDetail.props.secretsNote")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2.5">
              {entryQ.isError ? <ErrorState error={toAppError(entryQ.error)} /> : null}
              {revealNotice ? <Notice>{revealNotice}</Notice> : null}
              {revealErr ? <ErrorState error={revealErr} title={t("common.opFailed")} /> : null}
              {entryQ.isSuccess && maskedAttrs.length === 0 ? (
                <p className="text-xs text-muted-foreground">{t("computerDetail.props.noSecrets")}</p>
              ) : null}
              {maskedAttrs.map((a) => {
                const secret = revealed[a.name];
                return (
                  <div key={a.name} className="space-y-1.5 rounded-md border bg-sunken p-2.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="selectable font-mono font-medium">{a.name}</span>
                      {secret ? (
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => hideAttr(a.name)}
                        >
                          <EyeOff />
                          {t("computerDetail.props.hide")}
                        </Button>
                      ) : (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={revealingAttr === a.name}
                          onClick={() => void revealAttr(a.name)}
                        >
                          <Eye />
                          {t("computerDetail.props.reveal")}
                        </Button>
                      )}
                    </div>
                    {secret ? (
                      <div className="selectable break-all rounded-sm border bg-card px-2 py-1 font-mono text-xs">
                        {secret.values.map((v) => v.display || v.raw).join("\n")}
                      </div>
                    ) : (
                      <Badge variant="secondary">{t("computerDetail.props.masked")}</Badge>
                    )}
                  </div>
                );
              })}
            </CardContent>
          </Card>
        </div>
      ) : null}
    </div>
  );
}

function RouterComputerDetail({ assetIdProp }: { assetIdProp?: string }) {
  const params = useParams<{ assetId: string }>();
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const urlTab = searchParams.get("tab");
  const assetId = assetIdProp ?? params.assetId ?? "";
  return (
    // 切换设备时整页重挂载：草稿、终端会话与敏感属性展开态不串用到另一台设备上；旧会话随卸载释放。
    <ComputerDetailInner
      key={assetId}
      assetId={assetId}
      inRouter
      urlTab={urlTab}
      onUrlTab={(next) =>
        setSearchParams(
          (prev) => {
            const p = new URLSearchParams(prev);
            p.set("tab", next);
            return p;
          },
          { replace: true },
        )
      }
      navigate={(to) => void navigate(to)}
    />
  );
}

/** 计算机详情页（#30）：固定头部 + 8 标签页框架（Overview / Properties / Terminal 可用；其余 5 项标注 Phase 4/5 空态）。 */
export function ComputerDetail({ assetId }: { assetId?: string } = {}) {
  return useInRouterContext() ? (
    <RouterComputerDetail assetIdProp={assetId} />
  ) : (
    <ComputerDetailInner key={assetId ?? ""} assetId={assetId ?? ""} inRouter={false} urlTab={null} />
  );
}

function ComputerDetailInner({
  assetId,
  inRouter,
  urlTab,
  onUrlTab,
  navigate,
}: {
  assetId: string;
  inRouter: boolean;
  urlTab: string | null;
  onUrlTab?: (next: DetailTab) => void;
  navigate?: (to: string) => void;
}) {
  const { t, lang } = useI18n();
  const qc = useQueryClient();

  const unauthReasonId = useId();
  const roReasonId = useId();

  const access = useAccessState();
  const readOnly = access.data?.readOnly ?? true;

  const [localTab, setLocalTab] = useState<DetailTab>("overview");
  const activeTab: DetailTab = isValidTab(urlTab) ? urlTab : localTab;

  function selectTab(next: DetailTab) {
    setLocalTab(next);
    if (onUrlTab) onUrlTab(next);
  }

  const assetQ = useQuery({
    queryKey: ["assets", "detail", assetId],
    queryFn: () => AssetService.get(assetId),
    enabled: assetId !== "",
  });
  const scopeQ = useQuery({
    queryKey: ["asset", "scope", assetId],
    queryFn: () => AssetService.scope(assetId),
    enabled: assetId !== "",
  });
  const connQ = useQuery({
    queryKey: ["remote", "conn", assetId],
    queryFn: () => DeviceConnService.get(assetId),
    enabled: assetId !== "",
  });
  const credsQ = useQuery({
    queryKey: ["credentials"],
    queryFn: () => CredentialService.list(),
  });
  const sessionsQ = useQuery({
    queryKey: ["remote", "sessions"],
    queryFn: () => RemoteService.sessions(),
  });

  // 终端工作区首次进入终端 Tab 后保活：切到其他 Tab 时只隐藏，远端会话与输出保留（见下方渲染处）。
  const [terminalVisited, setTerminalVisited] = useState(activeTab === "terminal");
  if (activeTab === "terminal" && !terminalVisited) setTerminalVisited(true);

  const [pickedCred, setPickedCred] = useState("");
  const [connDialogOpen, setConnDialogOpen] = useState(false);
  const [editOpen, setEditOpen] = useState(false);
  const [authPlan, setAuthPlan] = useState<{ plan: ScopePlan; authorized: boolean } | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [probing, setProbing] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [opError, setOpError] = useState<AppError | null>(null);

  // 标签与备注表单状态（跟随加载到的 asset 初始化）
  const asset = assetQ.data;
  const [tagsDraft, setTagsDraft] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState<string | null>(null);
  const effectiveTags = tagsDraft ?? (asset ? asset.tags.join(", ") : "");
  const effectiveNote = noteDraft ?? (asset?.note ?? "");

  // 会话持续时间刷新时钟（只在存在活动会话时运行）
  const [nowMs, setNowMs] = useState(() => Date.now());
  const deviceSessions = useMemo(
    () => (sessionsQ.data ?? []).filter((s) => s.assetId === assetId),
    [sessionsQ.data, assetId],
  );
  const activeDeviceSessions = useMemo(
    () => deviceSessions.filter(isActiveRemoteSession),
    [deviceSessions],
  );

  useEffect(() => {
    if (activeDeviceSessions.length === 0) return;
    const id = window.setInterval(() => setNowMs(Date.now()), 10_000);
    return () => window.clearInterval(id);
  }, [activeDeviceSessions.length]);

  // 订阅探测与远程会话事件
  useEffect(() => {
    const offProbe = events.assetProbed.on((o: ProbeOutcome) => {
      if (o.assetId === assetId) {
        void qc.invalidateQueries({ queryKey: ["assets", "detail", assetId] });
      }
    });
    const offRemote = events.remoteStatus.on((st: RemoteStatusDTO) => {
      void qc.invalidateQueries({ queryKey: ["remote", "sessions"] });
      if (st.assetId === assetId && st.state === "disconnected") {
        void qc.invalidateQueries({ queryKey: ["assets", "detail", assetId] });
        void qc.invalidateQueries({ queryKey: ["asset", "scope", assetId] });
        if (st.reason) {
          setNotice(t("rm.sessions.disconnected", { reason: st.reason }));
        }
      }
    });
    return () => {
      offProbe();
      offRemote();
    };
  }, [qc, assetId, t]);

  const invalidateAll = () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: ["assets"] }),
      qc.invalidateQueries({ queryKey: ["asset", "scope", assetId] }),
      qc.invalidateQueries({ queryKey: ["remote", "conn", assetId] }),
      qc.invalidateQueries({ queryKey: ["remote", "sessions"] }),
      qc.invalidateQueries({ queryKey: ["access", "scopes"] }),
      qc.invalidateQueries({ queryKey: ["overview"] }),
    ]);

  const favMut = useMutation({
    mutationFn: (favorite: boolean) => AssetService.setFavorite(assetId, favorite),
    onSuccess: async () => {
      await invalidateAll();
    },
    onError: (e) => setOpError(toAppError(e)),
  });

  const tagsMut = useMutation({
    mutationFn: (tags: string[]) => AssetService.setTags(assetId, tags),
    onSuccess: async () => {
      setTagsDraft(null);
      setOpError(null);
      setNotice(t("computerDetail.overview.savedTags"));
      await invalidateAll();
    },
    onError: (e) => setOpError(toAppError(e)),
  });

  const noteMut = useMutation({
    mutationFn: (note: string) => AssetService.setNote(assetId, note),
    onSuccess: async () => {
      setNoteDraft(null);
      setOpError(null);
      setNotice(t("computerDetail.overview.savedNote"));
      await invalidateAll();
    },
    onError: (e) => setOpError(toAppError(e)),
  });

  const deleteMut = useMutation({
    mutationFn: () => AssetService.delete(assetId),
    onSuccess: async () => {
      await invalidateAll();
      if (navigate) navigate("/computers");
    },
    onError: (e) => setOpError(toAppError(e)),
  });

  const disconnectMut = useMutation({
    mutationFn: (credId: string) => RemoteService.disconnect(assetId, credId),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["remote", "sessions"] });
    },
    onError: (e) => setOpError(toAppError(e)),
  });

  async function runProbe() {
    if (!asset || probing) return;
    setProbing(true);
    setOpError(null);
    setNotice(null);
    try {
      const outcomes = await AssetService.probe([asset.id]);
      const first = outcomes[0];
      if (first?.error) {
        setNotice(first.message || first.error);
      } else {
        const online = outcomes.filter((o) => o.online === true).length;
        const offline = outcomes.filter((o) => o.online === false).length;
        const skipped = outcomes.length - online - offline;
        setNotice(t("computers.probe.done", { total: outcomes.length, online, offline, skipped }));
      }
      await invalidateAll();
    } catch (e) {
      setOpError(toAppError(e));
    } finally {
      setProbing(false);
    }
  }

  async function startAuthToggle(authorize: boolean) {
    if (!asset || authBusy) return;
    setAuthBusy(true);
    setOpError(null);
    setNotice(null);
    try {
      const plan = await AssetService.authorizePreview(asset.id, authorize);
      setAuthPlan({ plan, authorized: authorize });
    } catch (e) {
      setOpError(toAppError(e));
    } finally {
      setAuthBusy(false);
    }
  }

  const verdict = scopeQ.data;
  const isAuthorized = verdict ? verdict.authorized : asset?.authorization === "authorized";
  const isExcluded = verdict?.excluded === true;
  const cfg: DeviceConnDTO | undefined = connQ.data?.assetId === assetId ? connQ.data : undefined;
  const configured = cfg?.configured === true;
  const credentialId = pickedCred !== "" ? pickedCred : (cfg?.defaultCredentialId ?? "");
  const credNames = useMemo(() => {
    const m = new Map<string, string>();
    for (const c of credsQ.data ?? []) m.set(c.id, `${c.name} (${c.username})`);
    return m;
  }, [credsQ.data]);

  if (assetQ.isError) {
    return (
      <div className="mx-auto max-w-5xl space-y-4">
        {inRouter ? (
          <Link to="/computers" className="inline-flex items-center gap-1 text-sm text-link hover:underline">
            <ArrowLeft className="size-3.5" />
            {t("computerDetail.back")}
          </Link>
        ) : null}
        <ErrorState error={toAppError(assetQ.error)} />
      </div>
    );
  }

  if (assetQ.isPending || !asset) {
    return <p className="text-sm text-muted-foreground">{t("common.loading")}</p>;
  }

  const ipMeta = formatIpSourceMeta(t, lang, asset.ip ?? "", asset.fieldSources?.ip);
  const verdictText = verdict ? scopeVerdictSummary(t, verdict) : t("computers.remote.disabledReason");
  const lastProbedLabel = asset.probe?.probedAt
    ? formatShortTimestamp(asset.probe.probedAt, lang)
    : t("computers.probe.never");

  return (
    <div className="mx-auto max-w-6xl space-y-4">
      {/* 顶部返回与固定对象头 */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          {inRouter ? (
            <Link to="/computers" className="inline-flex items-center gap-1 text-link hover:underline">
              <ArrowLeft className="size-3.5" />
              {t("computerDetail.back")}
            </Link>
          ) : (
            <span />
          )}
          {inRouter ? (
            <Link
              to={`/remote-management?assetId=${encodeURIComponent(asset.id)}`}
              className="inline-flex items-center gap-1 text-link hover:underline"
            >
              <ExternalLink className="size-3.5" />
              {t("computerDetail.openRemoteMgmt")}
            </Link>
          ) : null}
        </div>

        <header className="flex flex-wrap items-start justify-between gap-3 rounded-lg border bg-card p-4">
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="selectable font-mono text-lg font-semibold">{asset.hostname}</h1>
              <Button
                size="icon"
                variant="ghost"
                aria-label={
                  asset.favorite
                    ? t("computers.favorite.remove", { name: asset.hostname })
                    : t("computers.favorite.add", { name: asset.hostname })
                }
                aria-pressed={asset.favorite}
                onClick={() => favMut.mutate(!asset.favorite)}
              >
                <Star className={asset.favorite ? "fill-current text-warning" : "text-muted-foreground"} />
              </Button>
              <DirectoryStatusBadge asset={asset} />
              {asset.directory?.isDc ? <Badge variant="info">{t("obj.computer.dc")}</Badge> : null}
              <OnlineStatusDot asset={asset} />
              <AuthorizationBadge authorized={isAuthorized} excluded={isExcluded} />
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
              {asset.fqdn ? <span className="selectable font-mono">{asset.fqdn}</span> : null}
              {ipMeta ? <span className="selectable font-mono">{ipMeta}</span> : null}
              <span className="tabular-nums">{t("computerDetail.lastProbed", { time: lastProbedLabel })}</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              variant="outline"
              disabled={!isAuthorized || probing}
              aria-describedby={!isAuthorized ? unauthReasonId : undefined}
              title={!isAuthorized ? verdictText : undefined}
              onClick={() => void runProbe()}
            >
              <Radar className={probing ? "animate-spin" : undefined} />
              {probing ? t("computers.probe.running") : t("computers.probe.action")}
            </Button>

            {isAuthorized ? (
              <Button
                size="sm"
                variant="destructive-outline"
                disabled={authBusy}
                onClick={() => void startAuthToggle(false)}
              >
                <ShieldAlert />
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
                <ShieldCheck />
                {t("rm.auth.authorize")}
              </Button>
            )}

            <Button size="sm" variant="outline" onClick={() => setConnDialogOpen(true)}>
              <Settings2 />
              {configured ? t("rm.conn.edit") : t("rm.conn.configure")}
            </Button>

            <Button
              size="sm"
              disabled={!isAuthorized}
              aria-describedby={!isAuthorized ? unauthReasonId : undefined}
              title={!isAuthorized ? verdictText : undefined}
              onClick={() => selectTab("terminal")}
            >
              <Terminal />
              {t("computers.remote.openTerminal")}
            </Button>
          </div>
        </header>
      </div>

      {/* 供 aria-describedby 关联的说明文本 */}
      <p id={unauthReasonId} className="sr-only">
        {verdictText}
      </p>
      <p id={roReasonId} className="sr-only">
        {t("scope.readOnlyHint")}
      </p>

      {notice ? <Notice>{notice}</Notice> : null}
      {opError ? <ErrorState error={opError} title={t("common.opFailed")} /> : null}

      {/* 8 标签页导航 */}
      <div role="tablist" aria-label={asset.hostname} className="flex flex-wrap gap-1 border-b">
        {TABS.map((tab) => {
          const selected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={selected}
              onClick={() => selectTab(tab.id)}
              className={`inline-flex h-8 items-center gap-1.5 border-b-2 px-3 text-sm transition-colors ${
                selected
                  ? "border-selection-border font-medium text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground"
              }`}
            >
              <span>{t(tab.labelKey)}</span>
              {tab.futurePhase ? (
                <span className="text-2xs text-muted-foreground">P{tab.futurePhase}</span>
              ) : null}
            </button>
          );
        })}
      </div>

      {/* Tab 面板内容 */}
      <div role="tabpanel">
        {activeTab === "overview" ? (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
              {/* 1. 目录信息卡片 */}
              <Card>
                <CardHeader>
                  <CardTitle>{t("computerDetail.overview.directory")}</CardTitle>
                </CardHeader>
                <CardContent>
                  <dl className="divide-y">
                    <KvRow
                      k={t("computerDetail.overview.source")}
                      v={asset.source === "ldap" ? t("computers.filter.sourceLdap") : t("computers.filter.sourceManual")}
                    />
                    <KvRow k={t("computerDetail.overview.domain")} v={asset.domainName} />
                    <KvRow k={t("computerDetail.overview.dn")} v={asset.dn} mono />
                    <KvRow k={t("computerDetail.overview.ou")} v={asset.ou} mono />
                    <KvRow k={t("computerDetail.overview.os")} v={[asset.os, asset.osVersion].filter(Boolean).join(" ")} />
                    <KvRow k={t("computerDetail.overview.guid")} v={asset.objectGuid} mono />
                    <KvRow k={t("computerDetail.overview.sid")} v={asset.sid} mono />
                    <KvRow
                      k={t("computerDetail.overview.lastLogon")}
                      v={asset.lastLogon ? formatShortTimestamp(asset.lastLogon, lang) : undefined}
                    />
                    <KvRow
                      k={t("computerDetail.overview.lastSynced")}
                      v={asset.directory?.syncedAt ? formatShortTimestamp(asset.directory.syncedAt, lang) : undefined}
                    />
                  </dl>
                  {asset.source === "ldap" ? (
                    <p className="mt-2 text-2xs text-muted-foreground">{t("computerDetail.overview.lastLogonNote")}</p>
                  ) : null}
                </CardContent>
              </Card>

              {/* 2. 探测观测卡片 */}
              <Card>
                <CardHeader className="flex-row items-center justify-between space-y-0">
                  <CardTitle>{t("computerDetail.overview.observed")}</CardTitle>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!isAuthorized || probing}
                    aria-describedby={!isAuthorized ? unauthReasonId : undefined}
                    onClick={() => void runProbe()}
                  >
                    <Radar className={probing ? "animate-spin" : undefined} />
                    {t("computers.probe.action")}
                  </Button>
                </CardHeader>
                <CardContent className="space-y-3">
                  <dl className="divide-y">
                    <div className="grid grid-cols-[8.5rem_1fr] items-center gap-2 py-1 text-xs">
                      <dt className="text-muted-foreground">{t("computerDetail.overview.online")}</dt>
                      <dd>
                        <OnlineStatusDot asset={asset} />
                      </dd>
                    </div>
                    <KvRow k={t("computerDetail.overview.probedAt")} v={lastProbedLabel} />
                    <KvRow k={t("computerDetail.overview.probeAddr")} v={asset.probe?.address} mono />
                    {asset.probe?.error ? (
                      <KvRow k={t("computerDetail.overview.probeError")} v={asset.probe.error} mono />
                    ) : null}
                  </dl>

                  <div className="space-y-1.5 border-t pt-2">
                    <h3 className="text-xs font-medium text-muted-foreground">
                      {t("computerDetail.overview.services")}
                    </h3>
                    {(asset.probe?.services ?? []).length === 0 ? (
                      <p className="text-xs text-muted-foreground">{t("computerDetail.overview.noServices")}</p>
                    ) : (
                      <ul className="space-y-1.5 text-xs">
                        {(asset.probe?.services ?? []).map((s) => (
                          <li key={`${s.name}-${s.port}`} className="flex items-center justify-between gap-2">
                            <span className="font-mono">
                              {probeServiceLabel(s.name)} :{s.port}
                            </span>
                            <div className="flex items-center gap-1.5">
                              <span className="tabular-nums text-muted-foreground">{s.elapsedMs}ms</span>
                              <Badge variant={probeServiceVariant(s)}>{t(probeServiceStateKey(s.state))}</Badge>
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </CardContent>
              </Card>

              {/* 3. 授权与远程连接卡片 */}
              <Card>
                <CardHeader>
                  <CardTitle>{t("computerDetail.overview.authConn")}</CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <AuthorizationBadge authorized={isAuthorized} excluded={isExcluded} />
                      {inRouter ? (
                        <Link to="/settings" className="text-xs text-link underline-offset-4 hover:underline">
                          {t("computerDetail.overview.goScope")}
                        </Link>
                      ) : null}
                    </div>
                    <p className="text-xs text-muted-foreground">{verdictText}</p>
                  </div>

                  <div className="space-y-1 border-t pt-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-muted-foreground">
                        {t("computerDetail.overview.connStatus")}
                      </span>
                      <Button size="sm" variant="ghost" onClick={() => setConnDialogOpen(true)}>
                        <Settings2 />
                        {configured ? t("rm.conn.edit") : t("rm.conn.configure")}
                      </Button>
                    </div>
                    {configured && cfg ? (
                      <p className="font-mono">
                        {t("rm.conn.summary", {
                          protocol: cfg.protocol.toUpperCase(),
                          port: cfg.port || (cfg.protocol === "ssh" ? 22 : cfg.https ? 5986 : 5985),
                        })}
                        {cfg.protocol === "winrm" ? ` · ${cfg.https ? "HTTPS" : "HTTP"} · ${cfg.winrmAuth}` : ""}
                      </p>
                    ) : (
                      <p className="text-muted-foreground">{t("computerDetail.overview.connUnconfigured")}</p>
                    )}
                  </div>

                  <div className="space-y-1.5 border-t pt-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-muted-foreground">
                        {t("computerDetail.overview.sessions")} ({activeDeviceSessions.length})
                      </span>
                      {activeDeviceSessions.length > 0 ? (
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={disconnectMut.isPending}
                          onClick={() => disconnectMut.mutate("")}
                        >
                          <Unplug />
                          {t("rm.sessions.disconnect")}
                        </Button>
                      ) : null}
                    </div>
                    {deviceSessions.length === 0 ? (
                      <p className="text-muted-foreground">{t("common.none")}</p>
                    ) : (
                      <ul className="space-y-1.5">
                        {deviceSessions.map((s) => (
                          <li
                            key={`${s.credentialId}-${s.protocol}-${s.generation}`}
                            className="flex flex-wrap items-center justify-between gap-1.5 rounded-sm border bg-sunken px-2 py-1"
                          >
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge variant="outline">{s.protocol.toUpperCase()}</Badge>
                              <RemoteSessionStateBadge state={s.state} />
                              <span className="truncate text-muted-foreground">
                                {credNames.get(s.credentialId) ?? s.credentialId}
                              </span>
                            </div>
                            <span className="tabular-nums text-2xs text-muted-foreground">
                              {formatDurationSince(s.at, nowMs, t)}
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* 标签、备注与资产字段编辑 */}
            <Card>
              <CardHeader className="flex-row items-center justify-between space-y-0">
                <CardTitle>{t("computerDetail.overview.ledgerMeta")}</CardTitle>
                <div className="flex items-center gap-1.5">
                  <Button size="sm" variant="outline" onClick={() => setEditOpen(true)}>
                    <Pencil />
                    {t("computerDetail.overview.editAsset")}
                  </Button>
                  {asset.source === "manual" ? (
                    <DeleteButton
                      name={asset.hostname}
                      disabled={deleteMut.isPending}
                      onConfirm={() => deleteMut.mutate()}
                    />
                  ) : null}
                </div>
              </CardHeader>
              <CardContent className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="space-y-2">
                  <Field
                    id="detail-tags"
                    label={t("computerDetail.overview.tags")}
                    hint={t("computerDetail.overview.tagsHint")}
                  >
                    <TextInput
                      id="detail-tags"
                      value={effectiveTags}
                      onChange={(e) => setTagsDraft(e.target.value)}
                    />
                  </Field>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={tagsMut.isPending}
                    onClick={() =>
                      tagsMut.mutate(
                        effectiveTags
                          .split(",")
                          .map((s) => s.trim())
                          .filter(Boolean),
                      )
                    }
                  >
                    {t("computerDetail.overview.saveTags")}
                  </Button>
                </div>
                <div className="space-y-2">
                  <Field id="detail-note" label={t("computerDetail.overview.note")}>
                    <TextArea
                      id="detail-note"
                      rows={2}
                      value={effectiveNote}
                      onChange={(e) => setNoteDraft(e.target.value)}
                    />
                  </Field>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={noteMut.isPending}
                    onClick={() => noteMut.mutate(effectiveNote)}
                  >
                    {t("computerDetail.overview.saveNote")}
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        ) : null}

        {activeTab === "properties" ? <PropertiesTab key={asset.id} asset={asset} /> : null}

        {activeTab === "terminal" && !isAuthorized ? (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <ShieldAlert className="size-4 text-danger" />
                {t("computerDetail.terminal.unauthorizedTitle")}
              </CardTitle>
              <CardDescription>{verdictText}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <Notice tone="warning">{t("computerDetail.terminal.unauthorizedHint")}</Notice>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={readOnly || authBusy}
                  aria-describedby={readOnly ? roReasonId : undefined}
                  onClick={() => void startAuthToggle(true)}
                >
                  <ShieldCheck />
                  {t("rm.auth.authorize")}
                </Button>
                {inRouter ? (
                  <Link to="/settings" className="text-sm text-link underline-offset-4 hover:underline">
                    {t("scope.outOfScope.goSettings")}
                  </Link>
                ) : null}
              </div>
              {readOnly ? <p className="text-xs text-muted-foreground">{t("scope.readOnlyHint")}</p> : null}
            </CardContent>
          </Card>
        ) : null}

        {/* 终端工作区：切走终端 Tab 只隐藏、不卸载，保留远端会话与输出；离开详情页、切换设备或设备不再授权时才卸载，卸载即释放远端会话。 */}
        {isAuthorized && (terminalVisited || activeTab === "terminal") ? (
          <div className="space-y-4" hidden={activeTab !== "terminal"}>
            <Card>
              <CardContent className="space-y-3 py-3">
                <div className="flex flex-wrap items-end justify-between gap-3">
                  <div className="min-w-60 flex-1">
                    <Field id="detail-cred" label={t("rm.credential")}>
                      <Select id="detail-cred" value={credentialId} onChange={(e) => setPickedCred(e.target.value)}>
                        <option value="">{t("rm.credential.placeholder")}</option>
                        {(credsQ.data ?? []).map((c) => (
                          <option key={c.id} value={c.id}>
                            {`${c.name} (${c.username})`}
                          </option>
                        ))}
                      </Select>
                    </Field>
                  </div>
                  <Button size="sm" variant="outline" onClick={() => setConnDialogOpen(true)}>
                    <Settings2 />
                    {configured ? t("rm.conn.edit") : t("rm.conn.configure")}
                  </Button>
                </div>
                {connQ.isError ? <ErrorState error={toAppError(connQ.error)} /> : null}
                {connQ.isSuccess && !configured ? <Notice tone="warning">{t("rm.notConfigured")}</Notice> : null}
                {configured && cfg?.protocol === "winrm" ? <Notice>{t("rm.winrmNote")}</Notice> : null}
              </CardContent>
            </Card>

            <RemoteWorkspace
              assetId={asset.id}
              hostname={asset.hostname}
              credentialId={credentialId}
              conn={cfg}
              isAuthorized={isAuthorized}
              unauthorizedReasonId={unauthReasonId}
            />
          </div>
        ) : null}

        {activeTab === "files" ||
        activeTab === "processes" ||
        activeTab === "services" ||
        activeTab === "event-logs" ||
        activeTab === "task-history" ? (
          <FutureTabPanel tab={activeTab} />
        ) : null}
      </div>

      {/* 复用的对话框 */}
      <ScopePlanDialog
        plan={authPlan?.plan ?? null}
        readOnly={readOnly}
        onClose={() => setAuthPlan(null)}
        onRefresh={async () => {
          if (!authPlan) return;
          const fresh = await AssetService.authorizePreview(asset.id, authPlan.authorized);
          setAuthPlan((cur) => (cur ? { ...cur, plan: fresh } : null));
        }}
        onSubmit={async (plan) => {
          if (!authPlan) return;
          await AssetService.setAuthorized(asset.id, authPlan.authorized, plan.digest);
          setAuthPlan(null);
          setNotice(
            !plan.relax && plan.sessions > 0
              ? t("scope.updatedClosed", { count: plan.sessions })
              : t("scope.updated"),
          );
          await invalidateAll();
        }}
      />

      <DeviceConnDialog
        open={connDialogOpen}
        assetId={asset.id}
        hostname={asset.hostname}
        current={cfg}
        credentials={credsQ.data ?? []}
        readOnly={readOnly}
        onClose={() => setConnDialogOpen(false)}
        onSaved={async () => {
          setConnDialogOpen(false);
          setNotice(t("devconn.saved"));
          await invalidateAll();
        }}
        onDeleted={async () => {
          setConnDialogOpen(false);
          setNotice(t("devconn.deleted"));
          await invalidateAll();
        }}
      />

      <ManualAssetDialog
        open={editOpen}
        editing={asset}
        onClose={() => setEditOpen(false)}
        onSaved={async () => {
          setEditOpen(false);
          setNotice(t("computers.manual.updated"));
          await invalidateAll();
        }}
      />
    </div>
  );
}
