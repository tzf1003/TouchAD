import { useQuery } from "@tanstack/react-query";
import { FolderKanban, Lock, Monitor, Moon, PencilLine, Sun } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useI18n, type MessageKey } from "@/i18n";
import { useAccessState, useMinutesLeft } from "@/lib/access";
import { useSavePrefs } from "@/lib/prefs";
import { useTheme, type ThemePreference } from "@/lib/theme";
import { SystemService } from "@/mygo";

const THEME_ORDER: ThemePreference[] = ["system", "light", "dark"];
const THEME_KEY: Record<ThemePreference, MessageKey> = { system: "theme.system", light: "theme.light", dark: "theme.dark" };

function ThemeToggle() {
  const { t } = useI18n();
  const { preference } = useTheme();
  const prefs = useSavePrefs();
  const next = THEME_ORDER[(THEME_ORDER.indexOf(preference) + 1) % THEME_ORDER.length] ?? "system";
  const Icon = preference === "system" ? Monitor : preference === "light" ? Sun : Moon;
  return (
    <Button
      variant="ghost"
      size="icon"
      aria-label={t("topbar.theme", { cur: t(THEME_KEY[preference]), next: t(THEME_KEY[next]) })}
      onClick={() => void prefs.setTheme(next).catch(() => undefined)}
    >
      <Icon />
    </Button>
  );
}

/** 后端连接状态：来自 SystemService.Health 的真实结果。 */
function BackendStatus() {
  const { t } = useI18n();
  const q = useQuery({ queryKey: ["system", "health"], queryFn: () => SystemService.health(), refetchInterval: 15_000 });
  const label = t("topbar.backend");
  if (q.isPending) return <Badge variant="secondary">{label}：{t("topbar.backend.connecting")}</Badge>;
  if (q.isError) return <Badge variant="destructive">{label}：{t("topbar.backend.down")}</Badge>;
  return q.data.status === "ok" ? (
    <Badge variant="success">{label}：{t("topbar.backend.ok")}</Badge>
  ) : (
    <Badge variant="warning">{label}：{t("topbar.backend.degraded")}</Badge>
  );
}

/** 读写状态指示：默认只读；写模式显示剩余分钟，到期由后端自动收回。 */
function AccessBadge() {
  const { t } = useI18n();
  const q = useAccessState();
  const left = useMinutesLeft(q.data);
  if (q.data && !q.data.readOnly) {
    return (
      <Badge variant="warning" title={t("topbar.writeModeHint")}>
        <PencilLine className="size-3" />
        {t("topbar.writeMode", { min: left })}
      </Badge>
    );
  }
  return (
    <Badge variant="outline" title={t("topbar.readOnlyHint")}>
      <Lock className="size-3" />
      {t("topbar.readOnly")}
    </Badge>
  );
}

export function Topbar() {
  const { t } = useI18n();
  return (
    <header className="flex h-(--titlebar-height) shrink-0 items-center gap-3 border-b border-sidebar-border bg-sidebar px-3">
      <div className="flex items-center gap-2 text-sm text-muted-foreground">
        <FolderKanban className="size-4" />
        <span>{t("topbar.project")}</span>
      </div>
      <div className="ml-auto flex items-center gap-2">
        <AccessBadge />
        <BackendStatus />
        <ThemeToggle />
      </div>
    </header>
  );
}
