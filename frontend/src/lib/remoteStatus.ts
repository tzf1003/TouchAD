import type { Language, MessageKey, Translate } from "@/i18n";
import type { Asset, ProbeService, RemoteStatusDTO } from "@/mygo";

export type OnlineKind = "online" | "offline" | "directory_only" | "unknown";

/**
 * 资产在线状态分类（docs/design/DESIGN-SYSTEM.md §2.4）：
 * - online：最近一次探测有应答（实心绿点）
 * - offline：最近一次探测无应答（实心灰点）
 * - directory_only：目录里有计算机账号但从未探测（空心点）
 * - unknown：手工设备从未探测，或最近一次探测未能判断（如未授权被拒）
 */
export function onlineKindOf(asset: Pick<Asset, "source" | "probe">): OnlineKind {
  if (asset.probe?.online === true) return "online";
  if (asset.probe?.online === false) return "offline";
  if (!asset.probe && asset.source === "ldap") return "directory_only";
  return "unknown";
}

export function onlineLabelKey(kind: OnlineKind): MessageKey {
  switch (kind) {
    case "online":
      return "computers.online.online";
    case "offline":
      return "computers.online.offline";
    case "directory_only":
      return "computers.online.directoryOnly";
    case "unknown":
      return "computers.online.unknown";
  }
}

export type DirStatusKind = "enabled" | "disabled" | "deleted" | "manual";

/** 目录对象维度：独立于在线状态（资产台账的双维度设计）。 */
export function dirStatusOf(asset: Pick<Asset, "source" | "directory">): DirStatusKind {
  if (asset.source === "manual" || !asset.directory) return "manual";
  if (asset.directory.state === "deleted") return "deleted";
  return asset.directory.enabled ? "enabled" : "disabled";
}

export function dirStatusLabelKey(kind: DirStatusKind): MessageKey {
  switch (kind) {
    case "enabled":
      return "computers.dirStatus.enabled";
    case "disabled":
      return "computers.dirStatus.disabled";
    case "deleted":
      return "computers.dirStatus.deleted";
    case "manual":
      return "computers.dirStatus.manual";
  }
}

export type BadgeTone = "default" | "secondary" | "outline" | "success" | "warning" | "destructive" | "info";

export function dirStatusBadgeVariant(kind: DirStatusKind): BadgeTone {
  switch (kind) {
    case "enabled":
      return "success";
    case "disabled":
      return "secondary";
    case "deleted":
      return "destructive";
    case "manual":
      return "outline";
  }
}

export function probeServiceLabel(name: string): string {
  switch (name) {
    case "winrm_https":
      return "WinRM HTTPS";
    case "winrm_http":
      return "WinRM HTTP";
    case "ssh":
      return "SSH";
    default:
      return name;
  }
}

export function probeServiceStateKey(state: string): MessageKey {
  switch (state) {
    case "available":
      return "computers.probe.service.available";
    case "auth_required":
      return "computers.probe.service.authRequired";
    case "untrusted_cert":
      return "computers.probe.service.untrustedCert";
    case "closed":
      return "computers.probe.service.closed";
    case "filtered":
      return "computers.probe.service.filtered";
    default:
      return "computers.probe.service.unidentified";
  }
}

export function probeServiceVariant(svc: ProbeService): BadgeTone {
  switch (svc.state) {
    case "available":
    case "auth_required":
      return "success";
    case "untrusted_cert":
      return "warning";
    case "filtered":
      return "secondary";
    case "closed":
      return "outline";
    default:
      return "secondary";
  }
}

/** 后端 RemoteService 会话状态机的全部 8 个状态（docs/ipc.md §3 RemoteService）。 */
export interface RemoteSessionStateMeta {
  labelKey: MessageKey;
  variant: BadgeTone;
  active: boolean;
}

export function remoteSessionStateMeta(state: string): RemoteSessionStateMeta {
  switch (state) {
    case "idle":
      return { labelKey: "rm.sessionState.idle", variant: "secondary", active: false };
    case "connecting":
      return { labelKey: "rm.sessionState.connecting", variant: "info", active: true };
    case "connected":
      return { labelKey: "rm.sessionState.connected", variant: "success", active: true };
    case "degraded":
      return { labelKey: "rm.sessionState.degraded", variant: "warning", active: true };
    case "disconnected":
      return { labelKey: "rm.sessionState.disconnected", variant: "secondary", active: false };
    case "auth_failed":
      return { labelKey: "rm.sessionState.authFailed", variant: "destructive", active: true };
    case "unreachable":
      return { labelKey: "rm.sessionState.unreachable", variant: "destructive", active: true };
    case "tls_error":
      return { labelKey: "rm.sessionState.tlsError", variant: "destructive", active: true };
    default:
      return { labelKey: "rm.sessionState.unknown", variant: "secondary", active: false };
  }
}

export function isActiveRemoteSession(s: Pick<RemoteStatusDTO, "state">): boolean {
  return s.state !== "disconnected" && s.state !== "idle";
}

export function formatShortTimestamp(iso: string | undefined, lang: Language): string {
  if (!iso) return "";
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toLocaleString(lang === "en" ? "en-US" : "zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatDurationSince(iso: string | undefined, nowMs: number, t: Translate): string {
  if (!iso) return t("common.none");
  const start = Date.parse(iso);
  if (Number.isNaN(start)) return t("common.none");
  const totalSec = Math.max(0, Math.floor((nowMs - start) / 1000));
  const hours = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hours > 0) return t("rm.sessions.duration.hm", { h: hours, m: mins });
  if (mins > 0) return t("rm.sessions.duration.ms", { m: mins, s: secs });
  return t("rm.sessions.duration.s", { s: secs });
}
