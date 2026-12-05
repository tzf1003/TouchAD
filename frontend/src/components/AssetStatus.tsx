import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Unplug,
  WifiOff,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { useI18n } from "@/i18n";
import {
  dirStatusBadgeVariant,
  dirStatusLabelKey,
  dirStatusOf,
  onlineKindOf,
  onlineLabelKey,
  remoteSessionStateMeta,
} from "@/lib/remoteStatus";
import type { Asset } from "@/mygo";

/**
 * 资产在线状态（DESIGN-SYSTEM.md §2.4）：
 * - 实心绿点：在线（最近探测有应答）
 * - 实心灰点：离线（最近探测无应答）
 * - 空心点：仅目录 / 未能判断（从未探测或未授权被拒）
 * 始终带文字，不只靠颜色区分。
 */
export function OnlineStatusDot({ asset }: { asset: Pick<Asset, "source" | "probe"> }) {
  const { t } = useI18n();
  const kind = onlineKindOf(asset);
  const dotClass =
    kind === "online"
      ? "inline-block size-2 shrink-0 rounded-full bg-success"
      : kind === "offline"
        ? "inline-block size-2 shrink-0 rounded-full bg-neutral"
        : "inline-block size-2 shrink-0 rounded-full border border-neutral bg-transparent";
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs">
      <span className={dotClass} aria-hidden="true" />
      <span>{t(onlineLabelKey(kind))}</span>
    </span>
  );
}

/** 目录对象状态徽标：与在线状态严格分列展示。 */
export function DirectoryStatusBadge({ asset }: { asset: Pick<Asset, "source" | "directory"> }) {
  const { t } = useI18n();
  const kind = dirStatusOf(asset);
  return <Badge variant={dirStatusBadgeVariant(kind)}>{t(dirStatusLabelKey(kind))}</Badge>;
}

/** 资产授权状态徽标。 */
export function AuthorizationBadge({
  authorized,
  excluded = false,
}: {
  authorized: boolean;
  excluded?: boolean;
}) {
  const { t } = useI18n();
  if (authorized) {
    return (
      <Badge variant="success">
        <ShieldCheck />
        {t("rm.auth.inScope")}
      </Badge>
    );
  }
  if (excluded) {
    return (
      <Badge variant="destructive">
        <ShieldAlert />
        {t("rm.auth.excluded")}
      </Badge>
    );
  }
  return (
    <Badge variant="secondary">
      <ShieldAlert />
      {t("rm.auth.outOfScope")}
    </Badge>
  );
}

/** RemoteService 连接状态机的 8 个状态徽标（图标 + 文字，不只靠颜色）。 */
export function RemoteSessionStateBadge({ state }: { state: string }) {
  const { t } = useI18n();
  const meta = remoteSessionStateMeta(state);
  const Icon =
    state === "connected"
      ? CheckCircle2
      : state === "connecting"
        ? Loader2
        : state === "degraded" || state === "tls_error" || state === "auth_failed"
          ? AlertTriangle
          : state === "unreachable"
            ? WifiOff
            : Unplug;
  return (
    <Badge variant={meta.variant}>
      <Icon className={state === "connecting" ? "animate-spin" : undefined} />
      {t(meta.labelKey)}
    </Badge>
  );
}
