import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowDown,
  ArrowUp,
  Columns3,
  Download,
  Plus,
  Radar,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Star,
  Terminal,
  Upload,
} from "lucide-react";
import { useEffect, useId, useMemo, useState } from "react";
import { Link, useInRouterContext, useNavigate } from "react-router";
import { AuthorizationBadge, DirectoryStatusBadge, OnlineStatusDot } from "@/components/AssetStatus";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { ScopePlanDialog } from "@/components/ScopePlanDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Check, Select, TextInput } from "@/components/ui/field";
import { useI18n, type MessageKey } from "@/i18n";
import { useAccessState } from "@/lib/access";
import { toAppError, type AppError } from "@/lib/errors";
import {
  formatShortTimestamp,
  onlineKindOf,
  probeServiceLabel,
  probeServiceStateKey,
  probeServiceVariant,
} from "@/lib/remoteStatus";
import {
  AssetService,
  DomainService,
  events,
  type Asset,
  type Filter,
  type ProbeOutcome,
  type ScopePlan,
  type SyncProgress,
} from "@/mygo";
import { AssetImportDialog, ManualAssetDialog } from "./computers/AssetDialogs";

const PAGE_SIZE = 100;
const COLS_STORAGE_KEY = "touchad.computers.columns.v1";

type Tier = "directory" | "observed" | "ledger";

interface ColumnDef {
  id: string;
  tier: Tier;
  labelKey: MessageKey;
  sortKey?: string;
  pinned?: boolean;
  defaultOn: boolean;
}

const COLUMNS: readonly ColumnDef[] = [
  { id: "hostname", tier: "directory", labelKey: "computers.col.hostname", sortKey: "hostname", pinned: true, defaultOn: true },
  { id: "ip", tier: "directory", labelKey: "computers.col.ip", sortKey: "ip", defaultOn: true },
  { id: "domainOu", tier: "directory", labelKey: "computers.col.domainOu", sortKey: "domain", defaultOn: true },
  { id: "os", tier: "directory", labelKey: "computers.col.os", sortKey: "os", defaultOn: true },
  { id: "dirStatus", tier: "directory", labelKey: "computers.col.dirStatus", sortKey: "dir_state", defaultOn: true },
  { id: "lastLogon", tier: "directory", labelKey: "computers.col.lastLogon", sortKey: "last_logon", defaultOn: false },
  { id: "online", tier: "observed", labelKey: "computers.col.online", sortKey: "online", defaultOn: true },
  { id: "lastProbed", tier: "observed", labelKey: "computers.col.lastProbed", sortKey: "probed_at", defaultOn: true },
  { id: "services", tier: "observed", labelKey: "computers.col.services", defaultOn: true },
  { id: "tags", tier: "ledger", labelKey: "computers.col.tags", defaultOn: true },
  { id: "authorization", tier: "ledger", labelKey: "computers.col.authorization", sortKey: "authorization", defaultOn: true },
];

function loadVisibleCols(): string[] {
  const defaults = COLUMNS.filter((c) => c.defaultOn).map((c) => c.id);
  try {
    const raw = window.localStorage.getItem(COLS_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as unknown;
      if (Array.isArray(parsed)) {
        const valid = parsed.filter((x): x is string => typeof x === "string" && COLUMNS.some((c) => c.id === x));
        if (!valid.includes("hostname")) valid.unshift("hostname");
        if (valid.length > 0) return valid;
      }
    }
  } catch {
    /* 存储不可用或损坏时回退默认列 */
  }
  return defaults;
}

function emptyFilter(): Filter {
  return {
    query: "",
    domainId: "",
    noDomain: false,
    ou: "",
    os: "",
    tag: "",
    favoriteOnly: false,
    source: "",
    dirState: "",
    online: "",
    authorization: "",
  };
}

interface PendingBatchAuth {
  ids: string[];
  authorized: boolean;
  plan: ScopePlan;
}

function RouterComputers() {
  const navigate = useNavigate();
  return <ComputersInner inRouter navigate={(to) => void navigate(to)} />;
}

/**
 * Computers 资产台账页（#30）：
 * - 搜索、筛选、分组、收藏、列配置与持久化；
 * - 明确分离「目录对象状态」与「在线状态」两列，展示「最近探测」时间与手动 Probe；
 * - 复用 ScopePlanDialog 实现批量授权/撤销（遵循 T4 口径与只读模式限制）；
 * - 对接 CSV 导入预览/提交与 CSV/JSON 导出；
 * - 未授权设备的探测与远程入口禁用并经 aria-describedby 说明原因。
 */
export function Computers() {
  return useInRouterContext() ? <RouterComputers /> : <ComputersInner inRouter={false} />;
}

function ComputersInner({ inRouter, navigate }: { inRouter: boolean; navigate?: (to: string) => void }) {
  const { t, lang } = useI18n();
  const qc = useQueryClient();
  const unauthReasonId = useId();
  const roReasonId = useId();

  const access = useAccessState();
  const readOnly = access.data?.readOnly ?? true;

  const domains = useQuery({ queryKey: ["domains"], queryFn: () => DomainService.list() });

  // 搜索与筛选条件
  const [searchInput, setSearchInput] = useState("");
  const [query, setQuery] = useState("");
  const [domainFilter, setDomainFilter] = useState(""); // "" | "__manual__" | domainId
  const [dirState, setDirState] = useState("");
  const [onlineFilter, setOnlineFilter] = useState("");
  const [authFilter, setAuthFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [favoriteOnly, setFavoriteOnly] = useState(false);

  // 分组视图
  const [groupBy, setGroupBy] = useState<"" | "domain" | "ou" | "os" | "tag">("");
  const [activeGroupKey, setActiveGroupKey] = useState<string | null>(null);

  // 排序与分页
  const [sort, setSort] = useState("hostname");
  const [desc, setDesc] = useState(false);
  const [offset, setOffset] = useState(0);

  // 列配置（localStorage 持久化）
  const [visibleCols, setVisibleCols] = useState<string[]>(() => loadVisibleCols());
  const [showCols, setShowCols] = useState(false);

  // 批量选择与对话框
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [manualOpen, setManualOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [batchAuth, setBatchAuth] = useState<PendingBatchAuth | null>(null);
  const [batchBusy, setBatchBusy] = useState(false);
  const [probingIds, setProbingIds] = useState<Set<string>>(() => new Set());

  // 同步与状态提示
  const [syncDomainId, setSyncDomainId] = useState("");
  const [syncProgress, setSyncProgress] = useState<SyncProgress | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [opError, setOpError] = useState<AppError | null>(null);

  const effectiveSyncDomain = syncDomainId || domains.data?.[0]?.id || "";

  const baseFilter = useMemo<Filter>(() => {
    const f = emptyFilter();
    f.query = query;
    if (domainFilter === "__manual__") {
      f.noDomain = true;
    } else if (domainFilter) {
      f.domainId = domainFilter;
    }
    f.dirState = dirState;
    f.online = onlineFilter;
    f.authorization = authFilter;
    f.source = sourceFilter;
    f.favoriteOnly = favoriteOnly;
    return f;
  }, [query, domainFilter, dirState, onlineFilter, authFilter, sourceFilter, favoriteOnly]);

  const effectiveFilter = useMemo<Filter>(() => {
    const f = { ...baseFilter };
    if (groupBy && activeGroupKey !== null) {
      if (groupBy === "domain") {
        if (activeGroupKey === "") {
          f.noDomain = true;
          f.domainId = "";
        } else {
          f.noDomain = false;
          f.domainId = activeGroupKey;
        }
      } else if (groupBy === "ou") {
        f.ou = activeGroupKey;
      } else if (groupBy === "os") {
        f.os = activeGroupKey;
      } else if (groupBy === "tag") {
        f.tag = activeGroupKey;
      }
    }
    return f;
  }, [baseFilter, groupBy, activeGroupKey]);

  const list = useQuery({
    queryKey: ["assets", "list", effectiveFilter, sort, desc, offset],
    queryFn: () =>
      AssetService.list({
        filter: effectiveFilter,
        sort,
        desc,
        offset,
        limit: PAGE_SIZE,
      }),
  });

  const groupsQ = useQuery({
    queryKey: ["assets", "groups", groupBy, baseFilter],
    queryFn: () => AssetService.groups(groupBy, baseFilter),
    enabled: groupBy !== "",
  });

  const items = useMemo(() => list.data?.items ?? [], [list.data]);
  const total = list.data?.total ?? 0;

  // 订阅实时事件：探测结果与目录同步进度。
  useEffect(() => {
    const offProbe = events.assetProbed.on(() => {
      void qc.invalidateQueries({ queryKey: ["assets"] });
    });
    const offSync = events.assetSync.on((p: SyncProgress) => {
      if (p.phase === "done") {
        setSyncProgress(null);
        void qc.invalidateQueries({ queryKey: ["assets"] });
      } else {
        setSyncProgress(p);
      }
    });
    return () => {
      offProbe();
      offSync();
    };
  }, [qc]);

  const invalidateAssets = () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: ["assets"] }),
      qc.invalidateQueries({ queryKey: ["remote", "assets"] }),
      qc.invalidateQueries({ queryKey: ["access", "scopes"] }),
      qc.invalidateQueries({ queryKey: ["overview"] }),
    ]);

  const syncMut = useMutation({
    mutationFn: (opts: { domainId: string; full: boolean }) =>
      AssetService.sync(opts.domainId, { full: opts.full }),
    onSuccess: async (res) => {
      setOpError(null);
      setSyncProgress(null);
      const summary = t("computers.sync.done", {
        mode: res.mode,
        added: res.added,
        updated: res.updated,
        deleted: res.markedDeleted,
        authorized: res.authorizedByRule,
      });
      setNotice(res.partial ? `${summary} ${t("computers.sync.partial")}` : summary);
      await invalidateAssets();
    },
    onError: (e) => {
      setSyncProgress(null);
      setOpError(toAppError(e));
    },
  });

  const favMut = useMutation({
    mutationFn: ({ id, favorite }: { id: string; favorite: boolean }) =>
      AssetService.setFavorite(id, favorite),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["assets"] });
    },
    onError: (e) => setOpError(toAppError(e)),
  });

  const exportMut = useMutation({
    mutationFn: (format: "csv" | "json") => AssetService.export({ format, filter: effectiveFilter }),
    onSuccess: (res) => {
      setOpError(null);
      if (res.cancelled) {
        setNotice(t("common.cancelled"));
      } else {
        setNotice(t("computers.export.done", { count: res.count, name: res.name }));
      }
    },
    onError: (e) => setOpError(toAppError(e)),
  });

  async function runProbe(ids: string[]) {
    if (ids.length === 0) return;
    setOpError(null);
    setProbingIds((prev) => {
      const next = new Set(prev);
      ids.forEach((id) => next.add(id));
      return next;
    });
    try {
      const outcomes: ProbeOutcome[] = await AssetService.probe(ids);
      let online = 0;
      let offline = 0;
      let skipped = 0;
      for (const o of outcomes) {
        if (o.online === true) online++;
        else if (o.online === false) offline++;
        else skipped++;
      }
      setNotice(t("computers.probe.done", { total: outcomes.length, online, offline, skipped }));
      await invalidateAssets();
    } catch (e) {
      setOpError(toAppError(e));
    } finally {
      setProbingIds((prev) => {
        const next = new Set(prev);
        ids.forEach((id) => next.delete(id));
        return next;
      });
    }
  }

  function toggleCol(id: string) {
    const col = COLUMNS.find((c) => c.id === id);
    if (!col || col.pinned) return;
    const next = visibleCols.includes(id)
      ? visibleCols.filter((c) => c !== id)
      : COLUMNS.map((c) => c.id).filter((c) => c === id || visibleCols.includes(c));
    setVisibleCols(next);
    try {
      window.localStorage.setItem(COLS_STORAGE_KEY, JSON.stringify(next));
    } catch {
      /* 忽略存储失败 */
    }
  }

  function onSort(sortKey?: string) {
    if (!sortKey) return;
    setOffset(0);
    if (sort === sortKey) {
      setDesc((d) => !d);
    } else {
      setSort(sortKey);
      setDesc(false);
    }
  }

  function resetFilters() {
    setSearchInput("");
    setQuery("");
    setDomainFilter("");
    setDirState("");
    setOnlineFilter("");
    setAuthFilter("");
    setSourceFilter("");
    setFavoriteOnly(false);
    setGroupBy("");
    setActiveGroupKey(null);
    setOffset(0);
  }

  const hasFilters = Boolean(
    query ||
      domainFilter ||
      dirState ||
      onlineFilter ||
      authFilter ||
      sourceFilter ||
      favoriteOnly ||
      activeGroupKey !== null,
  );

  // 当前页已选中的资产
  const selectedAssets = useMemo(() => items.filter((a) => selectedIds.has(a.id)), [items, selectedIds]);
  const allOnPageSelected = items.length > 0 && items.every((a) => selectedIds.has(a.id));

  function toggleSelectAll() {
    if (allOnPageSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(items.map((a) => a.id)));
    }
  }

  function toggleSelectRow(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const selectedStats = useMemo(() => {
    let online = 0;
    let offline = 0;
    let unknown = 0;
    const authorizedIds: string[] = [];
    const unauthorizedIds: string[] = [];
    for (const a of selectedAssets) {
      const kind = onlineKindOf(a);
      if (kind === "online") online++;
      else if (kind === "offline") offline++;
      else unknown++;
      if (a.authorization === "authorized") authorizedIds.push(a.id);
      else unauthorizedIds.push(a.id);
    }
    return { online, offline, unknown, authorizedIds, unauthorizedIds };
  }, [selectedAssets]);

  async function startBatchAuth(authorized: boolean) {
    const targetIds = authorized ? selectedStats.unauthorizedIds : selectedStats.authorizedIds;
    if (targetIds.length === 0 || batchBusy) return;
    setBatchBusy(true);
    setOpError(null);
    setNotice(null);
    try {
      const plan = await AssetService.authorizeBatchPreview(targetIds, authorized);
      setBatchAuth({ ids: targetIds, authorized, plan });
    } catch (e) {
      setOpError(toAppError(e));
    } finally {
      setBatchBusy(false);
    }
  }

  const shownCols = useMemo(() => COLUMNS.filter((c) => visibleCols.includes(c.id)), [visibleCols]);
  const tierCounts = useMemo(() => {
    const counts: Record<Tier, number> = { directory: 0, observed: 0, ledger: 0 };
    for (const c of shownCols) counts[c.tier] += 1;
    return counts;
  }, [shownCols]);

  const domainNames = useMemo(() => {
    const m = new Map<string, string>();
    for (const d of domains.data ?? []) m.set(d.id, d.name);
    return m;
  }, [domains.data]);

  const fromIdx = total === 0 ? 0 : offset + 1;
  const toIdx = Math.min(offset + items.length, total);

  function renderCell(a: Asset, colId: string) {
    const none = t("common.none");
    switch (colId) {
      case "hostname":
        return (
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              {inRouter ? (
                <Link
                  to={`/computers/${encodeURIComponent(a.id)}`}
                  className="selectable truncate font-mono font-medium text-link underline-offset-4 hover:underline"
                >
                  {a.hostname}
                </Link>
              ) : (
                <span className="selectable truncate font-mono font-medium">{a.hostname}</span>
              )}
              {a.directory?.isDc ? <Badge variant="info">{t("obj.computer.dc")}</Badge> : null}
            </div>
            {a.fqdn && a.fqdn !== a.hostname ? (
              <div className="selectable truncate font-mono text-2xs text-muted-foreground">{a.fqdn}</div>
            ) : null}
          </div>
        );
      case "ip":
        return <span className="selectable font-mono text-xs">{a.ip || none}</span>;
      case "domainOu": {
        const domLabel = a.domainName || (a.domainId ? domainNames.get(a.domainId) : "") || "";
        return (
          <div className="min-w-0 text-xs">
            <div className="selectable truncate font-medium">{domLabel || none}</div>
            {a.ou ? <div className="selectable truncate font-mono text-2xs text-muted-foreground">{a.ou}</div> : null}
          </div>
        );
      }
      case "os":
        return (
          <span className="selectable block truncate text-xs" title={[a.os, a.osVersion].filter(Boolean).join(" ")}>
            {[a.os, a.osVersion].filter(Boolean).join(" ") || none}
          </span>
        );
      case "dirStatus":
        return <DirectoryStatusBadge asset={a} />;
      case "lastLogon":
        return (
          <span className="whitespace-nowrap text-xs tabular-nums text-muted-foreground">
            {a.lastLogon ? formatShortTimestamp(a.lastLogon, lang) : none}
          </span>
        );
      case "online":
        return <OnlineStatusDot asset={a} />;
      case "lastProbed":
        return (
          <span className="whitespace-nowrap text-xs tabular-nums text-muted-foreground">
            {a.probe?.probedAt ? formatShortTimestamp(a.probe.probedAt, lang) : t("computers.probe.never")}
          </span>
        );
      case "services": {
        const svcs = a.probe?.services ?? [];
        if (svcs.length === 0) return <span className="text-xs text-muted-foreground">{none}</span>;
        return (
          <div className="flex flex-wrap gap-1">
            {svcs.map((s) => (
              <Badge
                key={`${s.name}-${s.port}`}
                variant={probeServiceVariant(s)}
                title={`${probeServiceLabel(s.name)} :${s.port} · ${t(probeServiceStateKey(s.state))}`}
              >
                {probeServiceLabel(s.name)}
              </Badge>
            ))}
          </div>
        );
      }
      case "tags":
        return a.tags.length === 0 ? (
          <span className="text-xs text-muted-foreground">{none}</span>
        ) : (
          <div className="flex flex-wrap gap-1">
            {a.tags.slice(0, 3).map((tag) => (
              <Badge key={tag} variant="secondary">
                {tag}
              </Badge>
            ))}
            {a.tags.length > 3 ? <Badge variant="outline">+{a.tags.length - 3}</Badge> : null}
          </div>
        );
      case "authorization":
        return <AuthorizationBadge authorized={a.authorization === "authorized"} />;
      default:
        return null;
    }
  }

  return (
    <div className="flex h-full min-h-0 flex-col gap-3">
      {/* 顶栏标题与主操作 */}
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-semibold">{t("computers.title")}</h1>
            <Badge variant="secondary">{t("computers.totalBadge", { count: total })}</Badge>
          </div>
          <p className="text-xs text-muted-foreground">{t("computers.lead")}</p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {(domains.data ?? []).length > 0 ? (
            <>
              {(domains.data ?? []).length > 1 ? (
                <Select
                  aria-label={t("computers.sync.domain")}
                  value={effectiveSyncDomain}
                  onChange={(e) => setSyncDomainId(e.target.value)}
                  className="w-auto"
                >
                  {(domains.data ?? []).map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name}
                    </option>
                  ))}
                </Select>
              ) : null}
              <Button
                size="sm"
                variant="outline"
                disabled={syncMut.isPending || !effectiveSyncDomain}
                onClick={() => syncMut.mutate({ domainId: effectiveSyncDomain, full: false })}
              >
                <RefreshCw className={syncMut.isPending ? "animate-spin" : undefined} />
                {t("computers.sync")}
              </Button>
              <Button
                size="sm"
                variant="ghost"
                disabled={syncMut.isPending || !effectiveSyncDomain}
                onClick={() => syncMut.mutate({ domainId: effectiveSyncDomain, full: true })}
              >
                {t("computers.sync.full")}
              </Button>
            </>
          ) : null}

          <Button size="sm" variant="outline" onClick={() => setManualOpen(true)}>
            <Plus />
            {t("computers.addManual")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => setImportOpen(true)}>
            <Upload />
            {t("computers.import")}
          </Button>
          <Button size="sm" variant="outline" disabled={exportMut.isPending} onClick={() => exportMut.mutate("csv")}>
            <Download />
            {t("computers.export.csv")}
          </Button>
          <Button size="sm" variant="outline" disabled={exportMut.isPending} onClick={() => exportMut.mutate("json")}>
            <Download />
            {t("computers.export.json")}
          </Button>
          <Button size="sm" variant="outline" aria-pressed={showCols} onClick={() => setShowCols((v) => !v)}>
            <Columns3 />
            {t("computers.columns")}
          </Button>
          <Button size="sm" variant="ghost" aria-label={t("common.refresh")} onClick={() => void invalidateAssets()}>
            <RefreshCw />
          </Button>
        </div>
      </header>

      {/* 供 aria-describedby 关联的说明文本（未授权与只读） */}
      <p id={unauthReasonId} className="sr-only">
        {t("computers.remote.disabledReason")}
      </p>
      <p id={roReasonId} className="sr-only">
        {t("scope.readOnlyHint")}
      </p>

      {syncProgress ? (
        <Notice>
          {t("computers.sync.running", {
            phase: syncProgress.phase,
            done: syncProgress.done,
            total: syncProgress.total,
          })}
        </Notice>
      ) : null}
      {notice ? <Notice>{notice}</Notice> : null}
      {opError ? <ErrorState error={opError} title={t("common.opFailed")} /> : null}
      {list.isError ? <ErrorState error={toAppError(list.error)} /> : null}
      {domains.data?.length === 0 ? <Notice>{t("computers.sync.noDomain")}</Notice> : null}

      {/* 搜索、筛选、收藏与分组工具条 */}
      <Card>
        <CardContent className="space-y-2.5 py-2.5">
          <form
            role="search"
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              setQuery(searchInput.trim());
              setOffset(0);
            }}
          >
            <TextInput
              aria-label={t("obj.search")}
              placeholder={t("computers.searchPlaceholder")}
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              className="w-72"
            />
            <Button type="submit" size="sm" variant="outline">
              <Search />
              {t("obj.search")}
            </Button>

            <Select
              aria-label={t("computers.filter.domain")}
              value={domainFilter}
              onChange={(e) => {
                setDomainFilter(e.target.value);
                setOffset(0);
              }}
              className="w-auto"
            >
              <option value="">{t("computers.filter.domainAll")}</option>
              {(domains.data ?? []).map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}
                </option>
              ))}
              <option value="__manual__">{t("computers.filter.domainManual")}</option>
            </Select>

            <Select
              aria-label={t("computers.filter.dirState")}
              value={dirState}
              onChange={(e) => {
                setDirState(e.target.value);
                setOffset(0);
              }}
              className="w-auto"
            >
              <option value="">{t("computers.filter.dirStateAll")}</option>
              <option value="present">{t("computers.filter.dirStatePresent")}</option>
              <option value="deleted">{t("computers.filter.dirStateDeleted")}</option>
            </Select>

            <Select
              aria-label={t("computers.filter.online")}
              value={onlineFilter}
              onChange={(e) => {
                setOnlineFilter(e.target.value);
                setOffset(0);
              }}
              className="w-auto"
            >
              <option value="">{t("computers.filter.onlineAll")}</option>
              <option value="online">{t("computers.online.online")}</option>
              <option value="offline">{t("computers.online.offline")}</option>
              <option value="unknown">{t("computers.online.unknown")}</option>
            </Select>

            <Select
              aria-label={t("computers.filter.auth")}
              value={authFilter}
              onChange={(e) => {
                setAuthFilter(e.target.value);
                setOffset(0);
              }}
              className="w-auto"
            >
              <option value="">{t("computers.filter.authAll")}</option>
              <option value="authorized">{t("rm.auth.inScope")}</option>
              <option value="unauthorized">{t("rm.auth.outOfScope")}</option>
            </Select>

            <Select
              aria-label={t("computers.filter.source")}
              value={sourceFilter}
              onChange={(e) => {
                setSourceFilter(e.target.value);
                setOffset(0);
              }}
              className="w-auto"
            >
              <option value="">{t("computers.filter.sourceAll")}</option>
              <option value="ldap">{t("computers.filter.sourceLdap")}</option>
              <option value="manual">{t("computers.filter.sourceManual")}</option>
            </Select>

            <Select
              aria-label={t("computers.group.label")}
              value={groupBy}
              onChange={(e) => {
                setGroupBy(e.target.value as "" | "domain" | "ou" | "os" | "tag");
                setActiveGroupKey(null);
                setOffset(0);
              }}
              className="w-auto"
            >
              <option value="">{t("computers.group.none")}</option>
              <option value="domain">{t("computers.group.domain")}</option>
              <option value="ou">{t("computers.group.ou")}</option>
              <option value="os">{t("computers.group.os")}</option>
              <option value="tag">{t("computers.group.tag")}</option>
            </Select>

            <Button
              type="button"
              size="sm"
              variant={favoriteOnly ? "default" : "outline"}
              aria-pressed={favoriteOnly}
              onClick={() => {
                setFavoriteOnly((v) => !v);
                setOffset(0);
              }}
            >
              <Star />
              {t("computers.filter.favorites")}
            </Button>

            {hasFilters ? (
              <Button type="button" size="sm" variant="ghost" onClick={resetFilters}>
                {t("computers.filter.clear")}
              </Button>
            ) : null}
          </form>

          {groupBy !== "" && groupsQ.data ? (
            <div className="flex flex-wrap items-center gap-1.5 border-t pt-2" role="group" aria-label={t("computers.group.label")}>
              <Button
                size="sm"
                variant={activeGroupKey === null ? "default" : "outline"}
                onClick={() => {
                  setActiveGroupKey(null);
                  setOffset(0);
                }}
              >
                {t("computers.group.all", {
                  count: groupsQ.data.reduce((sum, g) => sum + g.count, 0),
                })}
              </Button>
              {groupsQ.data.map((g) => {
                const label =
                  g.key === ""
                    ? t("computers.group.unset")
                    : groupBy === "domain"
                      ? (domainNames.get(g.key) ?? g.key)
                      : g.key;
                return (
                  <Button
                    key={g.key || "__empty__"}
                    size="sm"
                    variant={activeGroupKey === g.key ? "default" : "outline"}
                    onClick={() => {
                      setActiveGroupKey(g.key);
                      setOffset(0);
                    }}
                  >
                    <span className="max-w-48 truncate">{label}</span>
                    <Badge variant="secondary">{g.count}</Badge>
                  </Button>
                );
              })}
            </div>
          ) : null}

          {showCols ? (
            <div className="flex flex-wrap gap-3 border-t pt-2" role="group" aria-label={t("computers.columns")}>
              {COLUMNS.map((c) => (
                <Check
                  key={c.id}
                  id={`computers-col-${c.id}`}
                  label={t(c.labelKey)}
                  checked={visibleCols.includes(c.id)}
                  disabled={c.pinned}
                  onChange={() => toggleCol(c.id)}
                />
              ))}
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* 批量操作条（P3-4-device-scope.md §5.4） */}
      {selectedAssets.length > 0 ? (
        <div
          role="region"
          aria-label={t("computers.batch.selected", { count: selectedAssets.length })}
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-selection-border bg-selection px-3 py-2 text-xs"
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium text-foreground">
              {t("computers.batch.selected", { count: selectedAssets.length })}
            </span>
            <span className="tabular-nums text-muted-foreground">
              {t("computers.batch.breakdown", {
                online: selectedStats.online,
                offline: selectedStats.offline,
                unknown: selectedStats.unknown,
              })}
            </span>
            {selectedStats.unauthorizedIds.length > 0 ? (
              <Badge variant="warning">
                <ShieldAlert />
                {t("computers.batch.outOfScopeWarn", { count: selectedStats.unauthorizedIds.length })}
              </Badge>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>
              {t("computers.batch.clear")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={readOnly || batchBusy || selectedStats.unauthorizedIds.length === 0}
              aria-describedby={readOnly ? roReasonId : undefined}
              title={
                readOnly
                  ? t("scope.readOnlyHint")
                  : selectedStats.unauthorizedIds.length === 0
                    ? t("computers.batch.noUnauthorized")
                    : undefined
              }
              onClick={() => void startBatchAuth(true)}
            >
              <ShieldCheck />
              {t("computers.batch.authorize")}
            </Button>
            <Button
              size="sm"
              variant="destructive-outline"
              disabled={batchBusy || selectedStats.authorizedIds.length === 0}
              title={selectedStats.authorizedIds.length === 0 ? t("computers.batch.noAuthorized") : undefined}
              onClick={() => void startBatchAuth(false)}
            >
              <ShieldAlert />
              {t("computers.batch.revoke")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={selectedStats.authorizedIds.length === 0 || probingIds.size > 0}
              aria-describedby={selectedStats.authorizedIds.length === 0 ? unauthReasonId : undefined}
              onClick={() => void runProbe(selectedStats.authorizedIds)}
            >
              <Radar />
              {t("computers.batch.probe")}
            </Button>
          </div>
        </div>
      ) : null}

      {/* 台账主表：两层表头区分 目录 / 探测观测 / TouchAD 台账 */}
      <div className="min-h-0 flex-1 overflow-auto rounded-md border bg-card">
        <table className="w-full border-collapse text-left text-sm">
          <thead className="sticky top-0 z-10 bg-sunken">
            <tr className="border-b text-2xs font-medium text-muted-foreground">
              <th colSpan={2} className="px-2 py-1" />
              {tierCounts.directory > 0 ? (
                <th colSpan={tierCounts.directory} className="border-l px-2 py-1">
                  {t("computers.groupTier.directory")}
                </th>
              ) : null}
              {tierCounts.observed > 0 ? (
                <th colSpan={tierCounts.observed} className="border-l px-2 py-1">
                  {t("computers.groupTier.observed")}
                </th>
              ) : null}
              <th colSpan={tierCounts.ledger + 1} className="border-l px-2 py-1">
                {t("computers.groupTier.ledger")}
              </th>
            </tr>
            <tr className="border-b text-xs font-medium text-muted-foreground">
              <th className="w-8 px-2 py-1.5">
                <input
                  type="checkbox"
                  aria-label={t("computers.selectAll")}
                  checked={allOnPageSelected}
                  disabled={items.length === 0}
                  onChange={toggleSelectAll}
                />
              </th>
              <th className="w-8 px-1 py-1.5" aria-label={t("computers.filter.favorites")} />
              {shownCols.map((c) => (
                <th
                  key={c.id}
                  scope="col"
                  aria-sort={c.sortKey && sort === c.sortKey ? (desc ? "descending" : "ascending") : "none"}
                  className="whitespace-nowrap px-2 py-1.5"
                >
                  {c.sortKey ? (
                    <button
                      type="button"
                      className="inline-flex items-center gap-1 hover:text-foreground"
                      onClick={() => onSort(c.sortKey)}
                    >
                      {t(c.labelKey)}
                      {sort === c.sortKey ? (
                        desc ? (
                          <ArrowDown className="size-3" />
                        ) : (
                          <ArrowUp className="size-3" />
                        )
                      ) : null}
                    </button>
                  ) : (
                    t(c.labelKey)
                  )}
                </th>
              ))}
              <th className="whitespace-nowrap px-2 py-1.5 text-right">{t("computers.col.actions")}</th>
            </tr>
          </thead>
          <tbody className="divide-y">
            {items.map((a) => {
              const isSelected = selectedIds.has(a.id);
              const isAuth = a.authorization === "authorized";
              const isProbing = probingIds.has(a.id);
              return (
                <tr
                  key={a.id}
                  aria-selected={isSelected}
                  className={isSelected ? "bg-selection" : "hover:bg-accent"}
                >
                  <td className="px-2 py-1.5">
                    <input
                      type="checkbox"
                      aria-label={t("computers.selectRow", { name: a.hostname })}
                      checked={isSelected}
                      onChange={() => toggleSelectRow(a.id)}
                    />
                  </td>
                  <td className="px-1 py-1.5">
                    <Button
                      size="icon"
                      variant="ghost"
                      aria-label={
                        a.favorite
                          ? t("computers.favorite.remove", { name: a.hostname })
                          : t("computers.favorite.add", { name: a.hostname })
                      }
                      aria-pressed={a.favorite}
                      onClick={() => favMut.mutate({ id: a.id, favorite: !a.favorite })}
                    >
                      <Star className={a.favorite ? "fill-current text-warning" : "text-muted-foreground"} />
                    </Button>
                  </td>
                  {shownCols.map((c) => (
                    <td key={c.id} className="max-w-56 px-2 py-1.5">
                      {renderCell(a, c.id)}
                    </td>
                  ))}
                  <td className="whitespace-nowrap px-2 py-1.5 text-right">
                    <div className="inline-flex items-center gap-1">
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={!isAuth || isProbing}
                        aria-describedby={!isAuth ? unauthReasonId : undefined}
                        title={!isAuth ? t("computers.remote.disabledReason") : t("computers.probe.action")}
                        onClick={() => void runProbe([a.id])}
                      >
                        <Radar className={isProbing ? "animate-spin" : undefined} />
                        {isProbing ? t("computers.probe.running") : t("computers.probe.action")}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={!isAuth}
                        aria-describedby={!isAuth ? unauthReasonId : undefined}
                        title={!isAuth ? t("computers.remote.disabledReason") : t("computers.remote.openTerminal")}
                        onClick={() => {
                          if (navigate) navigate(`/computers/${encodeURIComponent(a.id)}?tab=terminal`);
                        }}
                      >
                        <Terminal />
                        {t("computers.remote.openTerminal")}
                      </Button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {list.isPending ? <p className="p-4 text-sm text-muted-foreground">{t("common.loading")}</p> : null}
        {!list.isPending && !list.isError && items.length === 0 ? (
          <p className="p-4 text-sm text-muted-foreground">{t("computers.empty")}</p>
        ) : null}
      </div>

      {/* 分页脚栏 */}
      <footer className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
        <span className="tabular-nums">
          {t("computers.pagination", { from: fromIdx, to: toIdx, total })}
        </span>
        <div className="flex items-center gap-1.5">
          <Button
            size="sm"
            variant="outline"
            disabled={offset === 0}
            onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
          >
            {t("computers.prevPage")}
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={offset + PAGE_SIZE >= total}
            onClick={() => setOffset((o) => o + PAGE_SIZE)}
          >
            {t("computers.nextPage")}
          </Button>
        </div>
      </footer>

      {/* 对话框：批量授权/撤销、手工录入、CSV 导入 */}
      <ScopePlanDialog
        plan={batchAuth?.plan ?? null}
        readOnly={readOnly}
        onClose={() => setBatchAuth(null)}
        onRefresh={async () => {
          if (!batchAuth) return;
          const fresh = await AssetService.authorizeBatchPreview(batchAuth.ids, batchAuth.authorized);
          setBatchAuth((cur) => (cur ? { ...cur, plan: fresh } : null));
        }}
        onSubmit={async (plan) => {
          if (!batchAuth) return;
          const res = await AssetService.setAuthorizedBatch(batchAuth.ids, batchAuth.authorized, plan.digest);
          setBatchAuth(null);
          setSelectedIds(new Set());
          setNotice(
            !plan.relax && res.closedSessions > 0
              ? t("scope.updatedClosed", { count: res.closedSessions })
              : t("scope.updated"),
          );
          await invalidateAssets();
        }}
      />

      <ManualAssetDialog
        open={manualOpen}
        onClose={() => setManualOpen(false)}
        onSaved={async (saved) => {
          setManualOpen(false);
          setNotice(t("computers.manual.created", { name: saved.hostname }));
          await invalidateAssets();
        }}
      />

      <AssetImportDialog
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImported={async (res) => {
          setImportOpen(false);
          setNotice(
            t("computers.import.done", {
              created: res.created,
              updated: res.updated,
              unchanged: res.unchanged,
              skipped: res.skipped,
            }),
          );
          await invalidateAssets();
        }}
      />
    </div>
  );
}
