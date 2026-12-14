import type { ProcessDTO, ServiceDTO } from "@/mygo";

/** 列表排序方向。 */
export type SortDir = "asc" | "desc";

export interface SortSpec<K extends string> {
  key: K;
  dir: SortDir;
}

export type ProcessSortKey = "pid" | "name" | "user" | "cpuSeconds" | "workingSetBytes" | "startedAt" | "commandLine";
export type ServiceSortKey = "name" | "displayName" | "state" | "startType" | "runAs";

/**
 * 查询门控：决定能否对设备发起进程/服务查询，以及不能查询时展示哪种说明。
 * 只有 ready 才会真正调用后端；其它取值都不产生任何远程请求。
 */
export type InventoryGate = "ready" | "unauthorized" | "not_configured" | "unsupported_protocol" | "no_credential";

export function inventoryGate(input: {
  isAuthorized: boolean;
  configured: boolean;
  protocol?: string;
  credentialId: string;
}): InventoryGate {
  if (!input.isAuthorized) return "unauthorized";
  if (!input.configured) return "not_configured";
  if (input.protocol !== "winrm") return "unsupported_protocol";
  if (input.credentialId === "") return "no_credential";
  return "ready";
}

function needle(query: string): string {
  return query.trim().toLowerCase();
}

/** 大小写不敏感的子串匹配；空查询匹配全部。null 与 undefined 字段不参与匹配。 */
function matches(q: string, fields: ReadonlyArray<string | number | null | undefined>): boolean {
  if (q === "") return true;
  return fields.some((f) => f !== null && f !== undefined && String(f).toLowerCase().includes(q));
}

type SortValue = string | number | null;

/** 空值（null）始终排在末尾，与排序方向无关；值相同时按 tieBreak 保证结果稳定。 */
function sortRows<T>(
  rows: readonly T[],
  value: (row: T) => SortValue,
  dir: SortDir,
  tieBreak: (a: T, b: T) => number,
): T[] {
  const sign = dir === "asc" ? 1 : -1;
  return [...rows].sort((a, b) => {
    const x = value(a);
    const y = value(b);
    if (x === null || y === null) {
      if (x === null && y === null) return tieBreak(a, b);
      return x === null ? 1 : -1;
    }
    const r =
      typeof x === "number" && typeof y === "number"
        ? x - y
        : String(x).localeCompare(String(y), undefined, { numeric: true, sensitivity: "base" });
    return r === 0 ? tieBreak(a, b) : sign * r;
  });
}

function startedMs(iso: string | null): number | null {
  if (iso === null) return null;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : ms;
}

/** 点击列头的排序切换：同一列翻转方向，换列时从升序开始。 */
export function nextSort<K extends string>(current: SortSpec<K>, key: K): SortSpec<K> {
  return current.key === key ? { key, dir: current.dir === "asc" ? "desc" : "asc" } : { key, dir: "asc" };
}

export function filterProcesses(items: readonly ProcessDTO[], query: string): ProcessDTO[] {
  const q = needle(query);
  return items.filter((p) => matches(q, [p.pid, p.name, p.user, p.commandLine]));
}

const PROCESS_VALUE: Record<ProcessSortKey, (p: ProcessDTO) => SortValue> = {
  pid: (p) => p.pid,
  name: (p) => p.name,
  user: (p) => p.user,
  cpuSeconds: (p) => p.cpuSeconds,
  workingSetBytes: (p) => p.workingSetBytes,
  startedAt: (p) => startedMs(p.startedAt),
  commandLine: (p) => p.commandLine,
};

export function sortProcesses(items: readonly ProcessDTO[], sort: SortSpec<ProcessSortKey>): ProcessDTO[] {
  return sortRows(items, PROCESS_VALUE[sort.key], sort.dir, (a, b) => a.pid - b.pid);
}

/** 运行状态的界面分组：Running、Stopped 之外的 Win32 状态都归为「处理中或其它」。 */
export type ServiceStateKind = "running" | "stopped" | "transitional" | "other";

export function serviceStateKind(state: string): ServiceStateKind {
  switch (state) {
    case "Running":
      return "running";
    case "Stopped":
      return "stopped";
    case "StartPending":
    case "StopPending":
    case "ContinuePending":
    case "PausePending":
    case "Paused":
      return "transitional";
    default:
      return "other";
  }
}

/** 启动类型的界面分组；延迟自动启动单列出来，因为它只读、不能在界面修改。 */
export type StartTypeKind = "automatic" | "delayed" | "manual" | "disabled" | "other";

export function startTypeKind(s: Pick<ServiceDTO, "startType" | "delayedAutoStart">): StartTypeKind {
  if (s.startType === "automatic") return s.delayedAutoStart ? "delayed" : "automatic";
  if (s.startType === "manual" || s.startType === "disabled") return s.startType;
  return "other";
}

export type ServiceStateFilter = "all" | "running" | "stopped" | "other";
export type StartTypeFilter = "all" | StartTypeKind;

export function filterServices(
  items: readonly ServiceDTO[],
  filter: { query: string; state: ServiceStateFilter; startType: StartTypeFilter },
): ServiceDTO[] {
  const q = needle(filter.query);
  return items.filter((s) => {
    if (!matches(q, [s.name, s.displayName])) return false;
    if (filter.state !== "all") {
      const kind = serviceStateKind(s.state);
      const stateOk = filter.state === "other" ? kind === "transitional" || kind === "other" : kind === filter.state;
      if (!stateOk) return false;
    }
    if (filter.startType !== "all" && startTypeKind(s) !== filter.startType) return false;
    return true;
  });
}

const START_TYPE_RANK: Record<StartTypeKind, number> = { automatic: 0, delayed: 1, manual: 2, disabled: 3, other: 4 };

const SERVICE_VALUE: Record<ServiceSortKey, (s: ServiceDTO) => SortValue> = {
  name: (s) => s.name,
  displayName: (s) => s.displayName,
  state: (s) => s.state,
  startType: (s) => START_TYPE_RANK[startTypeKind(s)],
  runAs: (s) => s.runAs,
};

export function sortServices(items: readonly ServiceDTO[], sort: SortSpec<ServiceSortKey>): ServiceDTO[] {
  return sortRows(items, SERVICE_VALUE[sort.key], sort.dir, (a, b) => a.name.localeCompare(b.name));
}

/**
 * 服务可执行的操作（与后端 planControl / planStartType 的拒绝规则一致，后端仍是最终裁决）：
 * - 启动：仅已停止且未禁用的服务；受保护服务允许启动。
 * - 停止、重启：仅运行中的非受保护服务；重启还要求非禁用。
 * - 修改启动类型：仅非受保护、且启动类型为 automatic / manual / disabled 的服务（延迟自动与系统类型只读）。
 */
export interface ServiceActions {
  start: boolean;
  stop: boolean;
  restart: boolean;
  startType: boolean;
}

export function serviceActions(s: ServiceDTO): ServiceActions {
  const state = serviceStateKind(s.state);
  const type = startTypeKind(s);
  return {
    start: state === "stopped" && type !== "disabled",
    stop: state === "running" && !s.protected,
    restart: state === "running" && !s.protected && type !== "disabled",
    startType: !s.protected && (type === "automatic" || type === "manual" || type === "disabled"),
  };
}

/** 写操作的结果分类：确认框取消与未知结果需要单独的界面文案，其余按错误处理。 */
export type WriteOutcome = "cancelled" | "unknown" | "failed";

export function classifyWriteError(code: string): WriteOutcome {
  if (code === "access.confirm_declined") return "cancelled";
  if (code === "remote.state_unknown" || code === "remote.service_timeout") return "unknown";
  return "failed";
}
