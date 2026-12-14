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
import { useI18n } from "@/i18n";
import { toAppError } from "@/lib/errors";
import { formatCpuSeconds, formatWorkingSet } from "@/lib/format";
import { filterProcesses, inventoryGate, nextSort, sortProcesses, type ProcessSortKey, type SortSpec } from "@/lib/inventory";
import { formatShortTimestamp } from "@/lib/remoteStatus";
import { RemoteOpsService, type ProcessDTO } from "@/mygo";

/** 计算机详情 · 进程 Tab：一次全量查询，前端虚拟滚动、搜索与排序；命令行只显示后端脱敏后的文本。 */
export function ProcessesPanel({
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
  const queryKey = ["remote", "processes", target.assetId, target.credentialId];
  // 同一设备的写操作互斥（后端 remote.target_busy）：任一 Tab 的写操作在途时，本页写按钮一律禁用。
  const writeKey = ["remote-write", target.assetId];
  const writing = useIsMutating({ mutationKey: writeKey }) > 0;

  const { query, autoRefresh, setAutoRefresh } = useInventoryQuery(queryKey, enabled, () =>
    RemoteOpsService.processes(target.assetId, target.credentialId),
  );

  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<SortSpec<ProcessSortKey>>({ key: "pid", dir: "asc" });

  const settle = (r: WriteResult) => {
    onResult(r);
    // 取消确认框未改变任何状态，不需要刷新；其它结果（含未知）都要重新核对列表。
    if (r.kind !== "cancelled") void qc.invalidateQueries({ queryKey });
  };

  const kill = useMutation({
    mutationKey: writeKey,
    mutationFn: (p: ProcessDTO) =>
      RemoteOpsService.killProcess({
        assetId: target.assetId,
        credentialId: target.credentialId,
        pid: p.pid,
        name: p.name,
        startedAt: p.startedAt ?? "",
      }),
    onSuccess: (r) => settle({ kind: "done", auditIncomplete: r.auditIncomplete }),
    onError: (e) => settle(toWriteResult(toAppError(e))),
  });

  const items = useMemo(() => query.data?.items ?? [], [query.data]);
  const rows = useMemo(() => sortProcesses(filterProcesses(items, search), sort), [items, search, sort]);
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

  const columns: InventoryColumn<ProcessSortKey>[] = [
    { key: "pid", label: t("remoteInventory.process.pid"), width: "4.5rem" },
    { key: "name", label: t("remoteInventory.process.name"), width: "minmax(9rem,1.4fr)" },
    { key: "user", label: t("remoteInventory.process.user"), width: "minmax(7rem,1fr)" },
    { key: "cpuSeconds", label: t("remoteInventory.process.cpu"), width: "8.5rem" },
    { key: "workingSetBytes", label: t("remoteInventory.process.workingSet"), width: "7rem" },
    { key: "startedAt", label: t("remoteInventory.process.startedAt"), width: "11.5rem" },
    { key: "commandLine", label: t("remoteInventory.process.commandLine"), width: "minmax(12rem,2fr)" },
    { key: null, label: t("remoteInventory.column.actions"), width: "6.5rem" },
  ];

  const renderProcess = (p: ProcessDTO) => (
    <>
      <Cell className="font-mono tabular-nums">{p.pid}</Cell>
      <Cell>
        <div className="flex min-w-0 items-center gap-1.5">
          <span className="truncate font-medium">{p.name}</span>
          {p.protected ? <Badge variant="secondary" className="shrink-0">{t("remoteInventory.protected")}</Badge> : null}
        </div>
      </Cell>
      <Cell>{p.user ?? t("common.none")}</Cell>
      <Cell className="tabular-nums">{formatCpuSeconds(p.cpuSeconds, lang)}</Cell>
      <Cell className="tabular-nums">{formatWorkingSet(p.workingSetBytes)}</Cell>
      <Cell>{p.startedAt ? formatShortTimestamp(p.startedAt, lang) : t("common.none")}</Cell>
      <Cell className="font-mono text-xs" title={p.commandLine ?? undefined}>
        {p.commandLine ?? t("common.none")}
      </Cell>
      <Cell truncate={false}>
        {p.startedAt !== null ? (
          <Button
            size="sm"
            variant="destructive-outline"
            disabled={readOnly || busy || p.protected}
            aria-describedby={readOnly ? readOnlyId : undefined}
            title={p.protected ? errorText("remote.process_protected") : undefined}
            onClick={() => kill.mutate(p)}
          >
            {t("remoteInventory.process.kill")}
          </Button>
        ) : null}
      </Cell>
    </>
  );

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
        searchLabel={t("remoteInventory.process.search")}
        placeholder={t("remoteInventory.process.searchPlaceholder")}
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
            {t("remoteInventory.process.count", {
              count: items.length,
              time: formatShortTimestamp(query.data.collectedAt, lang),
            })}
          </p>
          <InventoryTable
            label={t("remoteInventory.process.tableLabel")}
            columns={columns}
            sort={sort}
            onSort={(key) => setSort((s) => nextSort(s, key))}
            rows={rows}
            renderRow={renderProcess}
            busy={query.isFetching || busy}
            emptyText={t("remoteInventory.process.empty")}
            noMatchText={t("remoteInventory.process.noMatch")}
            total={items.length}
          />
        </>
      ) : null}
    </div>
  );
}
