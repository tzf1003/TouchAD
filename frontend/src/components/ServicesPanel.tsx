import { useIsMutating, useMutation, useQueryClient } from "@tanstack/react-query";
import { useId, useMemo, useState } from "react";
import {
  Cell,
  InventoryGateNotice,
  InventoryQueryError,
  InventoryTable,
  InventoryToolbar,
  toWriteResult,
  useInventoryQuery,
  WriteResultNotice,
  type InventoryColumn,
  type RemoteTarget,
  type WriteResult,
} from "@/components/InventoryPanel";
import { Notice } from "@/components/Notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, Select } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { toAppError } from "@/lib/errors";
import {
  filterServices,
  inventoryGate,
  nextSort,
  serviceActions,
  serviceStateKind,
  sortServices,
  startTypeKind,
  type ServiceSortKey,
  type ServiceStateFilter,
  type SortSpec,
  type StartTypeFilter,
} from "@/lib/inventory";
import { formatShortTimestamp } from "@/lib/remoteStatus";
import { RemoteOpsService, type ServiceDTO } from "@/mygo";

type ServiceAction = "start" | "stop" | "restart";
/** 界面允许设置的启动类型；延迟自动启动与系统类型只读，不出现在这里。 */
type StartChoice = "automatic" | "manual" | "disabled";

/** 计算机详情 · 服务 Tab：一次全量查询，前端虚拟滚动、搜索、筛选与排序；启停与启动类型修改都经后端原生确认。 */
export function ServicesPanel({
  target,
  result,
  onResult,
}: {
  target: RemoteTarget;
  /** 页面持有的最近一次写操作结果；切换 Tab 会卸载本面板，结果不能只存在这里。 */
  result: WriteResult | null;
  onResult: (r: WriteResult) => void;
}) {
  const { t, lang, errorText } = useI18n();
  const qc = useQueryClient();
  const uid = useId();
  const readOnlyId = `${uid}-ro`;
  const gate = inventoryGate(target);
  const enabled = gate === "ready";
  const queryKey = ["remote", "services", target.assetId, target.credentialId];
  // 同一设备的写操作互斥（后端 remote.target_busy）：任一 Tab 的写操作在途时，本页写按钮一律禁用。
  const writeKey = ["remote-write", target.assetId];
  const writing = useIsMutating({ mutationKey: writeKey }) > 0;

  const { query, autoRefresh, setAutoRefresh } = useInventoryQuery(queryKey, enabled, () =>
    RemoteOpsService.services(target.assetId, target.credentialId),
  );

  const [search, setSearch] = useState("");
  const [stateFilter, setStateFilter] = useState<ServiceStateFilter>("all");
  const [typeFilter, setTypeFilter] = useState<StartTypeFilter>("all");
  const [sort, setSort] = useState<SortSpec<ServiceSortKey>>({ key: "name", dir: "asc" });
  const [typeTarget, setTypeTarget] = useState<ServiceDTO | null>(null);
  const [typeChoice, setTypeChoice] = useState<StartChoice>("automatic");

  const settle = (r: WriteResult) => {
    onResult(r);
    // 取消确认框未改变任何状态，不需要刷新；其它结果（含未知）都要重新核对列表。
    if (r.kind !== "cancelled") void qc.invalidateQueries({ queryKey });
  };

  const control = useMutation({
    mutationKey: writeKey,
    mutationFn: (v: { s: ServiceDTO; action: ServiceAction }) =>
      RemoteOpsService.controlService({
        assetId: target.assetId,
        credentialId: target.credentialId,
        name: v.s.name,
        action: v.action,
      }),
    onSuccess: (r) => settle({ kind: "done", auditIncomplete: r.auditIncomplete }),
    onError: (e) => settle(toWriteResult(toAppError(e))),
  });

  const setType = useMutation({
    mutationKey: writeKey,
    mutationFn: (v: { s: ServiceDTO; startType: StartChoice }) =>
      RemoteOpsService.setServiceStartType({
        assetId: target.assetId,
        credentialId: target.credentialId,
        name: v.s.name,
        startType: v.startType,
      }),
    onSuccess: (r) => settle({ kind: "done", auditIncomplete: r.auditIncomplete }),
    onError: (e) => settle(toWriteResult(toAppError(e))),
    onSettled: () => setTypeTarget(null),
  });

  const items = useMemo(() => query.data?.items ?? [], [query.data]);
  const rows = useMemo(
    () => sortServices(filterServices(items, { query: search, state: stateFilter, startType: typeFilter }), sort),
    [items, search, stateFilter, typeFilter, sort],
  );
  const busy = writing;
  const readOnly = target.readOnly;

  if (!enabled) {
    return (
      <Card>
        <CardContent className="space-y-3 py-3">
          <InventoryGateNotice gate={gate} protocol={target.protocol} />
        </CardContent>
      </Card>
    );
  }

  /** 操作被禁用的原因（与后端拒绝规则一致，文案复用错误码的中英文）；可执行时返回 undefined。 */
  const disabledReason = (s: ServiceDTO, a: ServiceAction | "startType"): string | undefined => {
    const kind = startTypeKind(s);
    if (a === "start" && kind === "disabled") return errorText("remote.service_disabled");
    if (a !== "start" && s.protected) return errorText("remote.service_protected");
    if (a === "startType" && (kind === "delayed" || kind === "other")) return errorText("remote.service_start_type_locked");
    return undefined;
  };

  const openStartType = (s: ServiceDTO) => {
    const kind = startTypeKind(s);
    setTypeChoice(kind === "manual" || kind === "disabled" ? kind : "automatic");
    setTypeTarget(s);
  };
  const currentChoice = typeTarget !== null ? startTypeKind(typeTarget) : null;

  const columns: InventoryColumn<ServiceSortKey>[] = [
    { key: "name", label: t("remoteInventory.service.name"), width: "minmax(9rem,1fr)" },
    { key: "displayName", label: t("remoteInventory.service.displayName"), width: "minmax(11rem,1.4fr)" },
    { key: "state", label: t("remoteInventory.service.state"), width: "8rem" },
    { key: "startType", label: t("remoteInventory.service.startTypeColumn"), width: "8.5rem" },
    { key: "runAs", label: t("remoteInventory.service.runAs"), width: "minmax(8rem,1fr)" },
    { key: null, label: t("remoteInventory.column.actions"), width: "18.5rem" },
  ];

  const renderState = (state: string) => {
    switch (serviceStateKind(state)) {
      case "running":
        return <Badge variant="success">{t("remoteInventory.state.running")}</Badge>;
      case "stopped":
        return <Badge variant="secondary">{t("remoteInventory.state.stopped")}</Badge>;
      case "transitional":
        return (
          <Badge variant="warning" title={state}>
            {t("remoteInventory.state.transitional")}
          </Badge>
        );
      case "other":
        return <Badge variant="outline">{state}</Badge>;
    }
  };

  const renderStartType = (s: ServiceDTO) => {
    switch (startTypeKind(s)) {
      case "automatic":
        return t("remoteInventory.startType.automatic");
      case "delayed":
        return t("remoteInventory.startType.delayed");
      case "manual":
        return t("remoteInventory.startType.manual");
      case "disabled":
        return t("remoteInventory.startType.disabled");
      case "other":
        return s.startType;
    }
  };

  const renderService = (s: ServiceDTO) => {
    const a = serviceActions(s);
    const actionButton = (action: ServiceAction, label: string, enabledNow: boolean, variant: "outline" | "destructive-outline") => (
      <Button
        size="sm"
        variant={variant}
        disabled={readOnly || busy || !enabledNow}
        aria-describedby={readOnly ? readOnlyId : undefined}
        title={disabledReason(s, action)}
        onClick={() => control.mutate({ s, action })}
      >
        {label}
      </Button>
    );
    return (
      <>
        <Cell>
          <div className="flex min-w-0 items-center gap-1.5">
            <span className="truncate font-mono text-xs">{s.name}</span>
            {s.protected ? <Badge variant="secondary" className="shrink-0">{t("remoteInventory.protected")}</Badge> : null}
          </div>
        </Cell>
        <Cell>{s.displayName || t("common.none")}</Cell>
        <Cell>{renderState(s.state)}</Cell>
        <Cell>{renderStartType(s)}</Cell>
        <Cell>{s.runAs || t("common.none")}</Cell>
        <Cell truncate={false}>
          <div className="flex flex-wrap items-center gap-1">
            {actionButton("start", t("remoteInventory.service.start"), a.start, "outline")}
            {actionButton("stop", t("remoteInventory.service.stop"), a.stop, "destructive-outline")}
            {actionButton("restart", t("remoteInventory.service.restart"), a.restart, "outline")}
            <Button
              size="sm"
              variant="outline"
              disabled={readOnly || busy || !a.startType}
              aria-describedby={readOnly ? readOnlyId : undefined}
              title={disabledReason(s, "startType")}
              onClick={() => openStartType(s)}
            >
              {t("remoteInventory.service.startTypeAction")}
            </Button>
          </div>
        </Cell>
      </>
    );
  };

  return (
    <div className="space-y-3">
      {readOnly ? (
        <div id={readOnlyId}>
          <Notice tone="warning">{t("remoteInventory.readOnly")}</Notice>
        </div>
      ) : null}
      <InventoryToolbar
        idBase={uid}
        search={search}
        onSearch={setSearch}
        searchLabel={t("remoteInventory.service.search")}
        placeholder={t("remoteInventory.service.searchPlaceholder")}
        filters={
          <>
            <div className="w-36">
              <Select
                aria-label={t("remoteInventory.service.filter.state")}
                value={stateFilter}
                onChange={(e) => setStateFilter(e.target.value as ServiceStateFilter)}
              >
                <option value="all">{t("remoteInventory.service.filter.all")}</option>
                <option value="running">{t("remoteInventory.state.running")}</option>
                <option value="stopped">{t("remoteInventory.state.stopped")}</option>
                <option value="other">{t("remoteInventory.service.filter.stateOther")}</option>
              </Select>
            </div>
            <div className="w-36">
              <Select
                aria-label={t("remoteInventory.service.filter.startType")}
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value as StartTypeFilter)}
              >
                <option value="all">{t("remoteInventory.service.filter.all")}</option>
                <option value="automatic">{t("remoteInventory.startType.automatic")}</option>
                <option value="delayed">{t("remoteInventory.startType.delayed")}</option>
                <option value="manual">{t("remoteInventory.startType.manual")}</option>
                <option value="disabled">{t("remoteInventory.startType.disabled")}</option>
                <option value="other">{t("remoteInventory.service.filter.startTypeOther")}</option>
              </Select>
            </div>
          </>
        }
        fetching={query.isFetching}
        onRefresh={() => void query.refetch()}
        autoRefresh={autoRefresh}
        onAutoRefresh={setAutoRefresh}
      />
      <WriteResultNotice result={result} />
      {query.isError ? (
        <InventoryQueryError error={query.error} onRetry={() => void query.refetch()} fetching={query.isFetching} />
      ) : null}
      {query.isPending ? (
        <p role="status" className="text-sm text-muted-foreground">
          {t("remoteInventory.querying")}
        </p>
      ) : null}
      {query.data ? (
        <>
          <p className="text-xs text-muted-foreground">
            {t("remoteInventory.service.count", {
              count: items.length,
              time: formatShortTimestamp(query.data.collectedAt, lang),
            })}
          </p>
          <InventoryTable
            label={t("remoteInventory.service.tableLabel")}
            columns={columns}
            sort={sort}
            onSort={(key) => setSort((s) => nextSort(s, key))}
            rows={rows}
            renderRow={renderService}
            busy={query.isFetching || busy}
            emptyText={t("remoteInventory.service.empty")}
            noMatchText={t("remoteInventory.service.noMatch")}
            total={items.length}
          />
        </>
      ) : null}

      <Dialog
        open={typeTarget !== null}
        onOpenChange={(open) => {
          if (!open && !setType.isPending) setTypeTarget(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("remoteInventory.startType.dialogTitle")}</DialogTitle>
            <DialogDescription>{typeTarget?.name ?? ""}</DialogDescription>
          </DialogHeader>
          <DialogBody>
            <Field id={`${uid}-type`} label={t("remoteInventory.startType.label")}>
              <Select
                id={`${uid}-type`}
                value={typeChoice}
                disabled={setType.isPending}
                onChange={(e) => setTypeChoice(e.target.value as StartChoice)}
              >
                <option value="automatic">{t("remoteInventory.startType.automatic")}</option>
                <option value="manual">{t("remoteInventory.startType.manual")}</option>
                <option value="disabled">{t("remoteInventory.startType.disabled")}</option>
              </Select>
            </Field>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setTypeTarget(null)} disabled={setType.isPending}>
              {t("common.cancel")}
            </Button>
            <Button
              disabled={readOnly || setType.isPending || typeTarget === null || typeChoice === currentChoice}
              onClick={() => {
                if (typeTarget !== null) setType.mutate({ s: typeTarget, startType: typeChoice });
              }}
            >
              {t("remoteInventory.startType.apply")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
