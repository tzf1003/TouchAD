import { useQuery, type QueryKey } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, ArrowUpDown, RefreshCw } from "lucide-react";
import { useLayoutEffect, useRef, useState, type ReactNode, type UIEvent } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { VirtualList } from "@/components/VirtualList";
import { Button } from "@/components/ui/button";
import { Check, TextInput } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import { classifyWriteError, type InventoryGate, type SortSpec } from "@/lib/inventory";
import { cn } from "@/lib/utils";

/** 自动刷新间隔；默认关闭，由用户在界面勾选后才生效。 */
export const AUTO_REFRESH_MS = 30_000;
/** 虚拟列表的行高（像素）。 */
export const ROW_HEIGHT = 40;

/** 远程查询的目标：计算机详情页里的设备、凭据与授权/读写状态。 */
export interface RemoteTarget {
  assetId: string;
  credentialId: string;
  isAuthorized: boolean;
  configured: boolean;
  protocol?: string;
  readOnly: boolean;
}

/** 一次写操作的界面结果。cancelled 是用户在系统确认框里取消，不算错误；unknown 表示远端结果无法确定。 */
export type WriteResult =
  | { kind: "done"; auditIncomplete: boolean }
  | { kind: "cancelled" }
  | { kind: "unknown" }
  | { kind: "failed"; error: AppError };

export function toWriteResult(err: AppError): WriteResult {
  const outcome = classifyWriteError(err.code);
  return outcome === "failed" ? { kind: "failed", error: err } : { kind: outcome };
}

/**
 * 列表查询：门控为 ready 才发起请求。切换设备时 queryKey 变化，旧设备数据不会被复用；
 * 卸载或切换 Tab 时 react-query 会清除定时器。请求在途时定时触发会合并，不会并发重入。
 */
export function useInventoryQuery<L>(key: QueryKey, enabled: boolean, load: () => Promise<L>) {
  const [autoRefresh, setAutoRefresh] = useState(false);
  const query = useQuery({
    queryKey: key,
    queryFn: load,
    enabled,
    refetchInterval: enabled && autoRefresh ? AUTO_REFRESH_MS : false,
    // 离开 Tab 或切换设备后不保留旧结果：进程与服务列表只属于当前设备、当前时刻。
    gcTime: 0,
  });
  return { query, autoRefresh, setAutoRefresh };
}

/** 门控未通过时的说明（不发起任何远程请求）。 */
export function InventoryGateNotice({ gate, protocol }: { gate: Exclude<InventoryGate, "ready">; protocol?: string }) {
  const { t } = useI18n();
  switch (gate) {
    case "unauthorized":
      return <Notice tone="warning">{t("remoteInventory.unauthorized")}</Notice>;
    case "not_configured":
      return <Notice tone="warning">{t("remoteInventory.notConfigured")}</Notice>;
    case "unsupported_protocol":
      return <Notice>{t("remoteInventory.unsupportedProtocol", { protocol: protocol ?? "" })}</Notice>;
    case "no_credential":
      return <Notice tone="warning">{t("err.remote.credential_required")}</Notice>;
  }
}

/** 读取失败且没有可显示的旧数据时，展示错误与重试入口。 */
export function InventoryQueryError({ error, onRetry, fetching }: { error: unknown; onRetry: () => void; fetching: boolean }) {
  const { t } = useI18n();
  return (
    <div className="space-y-2">
      <ErrorState error={toAppError(error)} title={t("common.opFailed")} />
      <Button size="sm" variant="outline" onClick={onRetry} disabled={fetching}>
        <RefreshCw />
        {t("remoteInventory.retry")}
      </Button>
    </div>
  );
}

/** 写操作结果：成功只给一行弱提示；审计不完整与结果未知用警告；其余是错误。 */
export function WriteResultNotice({ result }: { result: WriteResult | null }) {
  const { t } = useI18n();
  if (result === null) return null;
  switch (result.kind) {
    case "done":
      return result.auditIncomplete ? (
        <Notice tone="warning">{t("remoteInventory.result.auditIncomplete")}</Notice>
      ) : (
        <p role="status" className="text-xs text-muted-foreground">
          {t("remoteInventory.result.done")}
        </p>
      );
    case "cancelled":
      return (
        <p role="status" className="text-xs text-muted-foreground">
          {t("remoteInventory.result.cancelled")}
        </p>
      );
    case "unknown":
      return <Notice tone="warning">{t("remoteInventory.result.unknown")}</Notice>;
    case "failed":
      return (
        <div className="space-y-2">
          <ErrorState error={result.error} title={t("common.opFailed")} />
          {result.error.code === "remote.service_dependents" && result.error.hint ? (
            <Notice>{result.error.hint}</Notice>
          ) : null}
        </div>
      );
  }
}

export interface InventoryToolbarProps {
  idBase: string;
  search: string;
  onSearch: (v: string) => void;
  searchLabel: string;
  placeholder: string;
  filters?: ReactNode;
  fetching: boolean;
  onRefresh: () => void;
  autoRefresh: boolean;
  onAutoRefresh: (v: boolean) => void;
}

export function InventoryToolbar(p: InventoryToolbarProps) {
  const { t } = useI18n();
  return (
    <div className="flex flex-wrap items-center gap-2">
      <div className="min-w-48 flex-1">
        <TextInput
          type="search"
          aria-label={p.searchLabel}
          placeholder={p.placeholder}
          value={p.search}
          onChange={(e) => p.onSearch(e.target.value)}
        />
      </div>
      {p.filters}
      <Button size="sm" variant="outline" onClick={p.onRefresh} disabled={p.fetching}>
        <RefreshCw className={cn(p.fetching && "animate-spin")} />
        {t("common.refresh")}
      </Button>
      <Check
        id={`${p.idBase}-auto`}
        label={t("remoteInventory.autoRefresh")}
        checked={p.autoRefresh}
        onChange={p.onAutoRefresh}
      />
    </div>
  );
}

export interface InventoryColumn<K extends string> {
  /** 排序键；null 表示该列不可排序（如操作列）。 */
  key: K | null;
  label: string;
  /** CSS grid 列宽；表头与每行共用同一组列宽，保证对齐。 */
  width: string;
}

/** 单元格：文本内容由 React 转义为纯文本；文本单元格默认截断，完整内容放进 title。 */
export function Cell({
  children,
  className,
  title,
  truncate = true,
}: {
  children: ReactNode;
  className?: string;
  title?: string;
  truncate?: boolean;
}) {
  return (
    <div role="cell" title={title} className={cn("min-w-0", truncate && "truncate", className)}>
      {children}
    </div>
  );
}

function SortHeader<K extends string>({
  column,
  sort,
  onSort,
}: {
  column: InventoryColumn<K>;
  sort: SortSpec<K>;
  onSort: (key: K) => void;
}) {
  const key = column.key;
  if (key === null) return <div role="columnheader">{column.label}</div>;
  const active = sort.key === key;
  const Icon = !active ? ArrowUpDown : sort.dir === "asc" ? ArrowUp : ArrowDown;
  return (
    <div role="columnheader" aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"} className="min-w-0">
      <button
        type="button"
        onClick={() => onSort(key)}
        className="inline-flex items-center gap-1 rounded-sm font-medium outline-none hover:text-foreground focus-visible:ring-[3px] focus-visible:ring-ring/25"
      >
        {column.label}
        <Icon aria-hidden className={cn("size-3", active ? "text-foreground" : "opacity-50")} />
      </button>
    </div>
  );
}

export interface InventoryTableProps<T, K extends string> {
  label: string;
  columns: readonly InventoryColumn<K>[];
  sort: SortSpec<K>;
  onSort: (key: K) => void;
  /** 已过滤、已排序的行；只渲染可见部分（虚拟滚动）。 */
  rows: readonly T[];
  renderRow: (row: T) => ReactNode;
  busy: boolean;
  emptyText: string;
  noMatchText: string;
  total: number;
}

/** 有表头的虚拟表格：表头与行同为 ARIA table 结构，排序状态通过 aria-sort 暴露。 */
export function InventoryTable<T, K extends string>({
  label,
  columns,
  sort,
  onSort,
  rows,
  renderRow,
  busy,
  emptyText,
  noMatchText,
  total,
}: InventoryTableProps<T, K>) {
  const template = columns.map((c) => c.width).join(" ");
  const empty = rows.length === 0;
  // 表头与表体共用一个横向滚动位置：表体（VirtualList）横向滚动时把 scrollLeft 同步给表头；表头 overflow-x-hidden，不接受用户滚动。
  const headerRef = useRef<HTMLDivElement>(null);
  const syncHeader = (e: UIEvent<HTMLDivElement>) => {
    if (headerRef.current) headerRef.current.scrollLeft = e.currentTarget.scrollLeft;
  };
  // 表体卸载（无行）后，重新出现的表体从 0 开始，表头也要回到 0，否则两者错位。
  useLayoutEffect(() => {
    if (empty && headerRef.current) headerRef.current.scrollLeft = 0;
  }, [empty]);
  return (
    <div
      role="table"
      aria-label={label}
      aria-rowcount={rows.length + 1}
      aria-busy={busy || undefined}
      className="overflow-hidden rounded-md border"
    >
      {/* 边框与底色挂在裁剪容器上：表头行随表体横向滚动时，底色不会被截断；[scrollbar-gutter:stable] 与表体的纵向滚动条占位一致，两者可见宽度相同。 */}
      <div ref={headerRef} role="rowgroup" className="overflow-x-hidden border-b bg-sunken [scrollbar-gutter:stable]">
        <div
          role="row"
          style={{ gridTemplateColumns: template }}
          className="grid items-center gap-x-3 px-3 py-2 text-xs text-muted-foreground"
        >
          {columns.map((c) => (
            <SortHeader key={c.label} column={c} sort={sort} onSort={onSort} />
          ))}
        </div>
      </div>
      {empty ? (
        <p className="px-3 py-10 text-center text-sm text-muted-foreground">{total === 0 ? emptyText : noMatchText}</p>
      ) : (
        <VirtualList
          listRole="rowgroup"
          itemRole="none"
          rowHeight={ROW_HEIGHT}
          items={rows}
          className="h-[min(60vh,32rem)] [scrollbar-gutter:stable]"
          onScroll={syncHeader}
          render={(row, index) => (
            <div
              role="row"
              aria-rowindex={index + 2}
              style={{ gridTemplateColumns: template }}
              className="grid h-full items-center gap-x-3 px-3 text-sm"
            >
              {renderRow(row)}
            </div>
          )}
        />
      )}
    </div>
  );
}
