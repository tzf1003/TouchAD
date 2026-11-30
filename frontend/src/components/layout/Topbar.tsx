import { useQuery } from "@tanstack/react-query";
import { FolderKanban, Lock, Monitor, Moon, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { SystemService } from "@/mygo";
import { useTheme, type ThemePreference } from "@/lib/theme";

const THEME_ORDER: ThemePreference[] = ["system", "light", "dark"];
const THEME_LABEL: Record<ThemePreference, string> = { system: "跟随系统", light: "浅色", dark: "深色" };

function ThemeToggle() {
  const { preference, setPreference } = useTheme();
  const next = THEME_ORDER[(THEME_ORDER.indexOf(preference) + 1) % THEME_ORDER.length] ?? "system";
  const Icon = preference === "system" ? Monitor : preference === "light" ? Sun : Moon;
  return (
    <Button variant="ghost" size="icon" aria-label={`主题：${THEME_LABEL[preference]}（点击切换为${THEME_LABEL[next]}）`} onClick={() => setPreference(next)}>
      <Icon />
    </Button>
  );
}

/** 后端连接状态：来自 SystemService.Health 的真实结果。 */
function BackendStatus() {
  const q = useQuery({ queryKey: ["system", "health"], queryFn: () => SystemService.health(), refetchInterval: 15_000 });
  if (q.isPending) return <Badge variant="secondary">后端：连接中</Badge>;
  if (q.isError) return <Badge variant="destructive">后端：不可用</Badge>;
  return q.data.status === "ok" ? <Badge variant="success">后端：正常</Badge> : <Badge variant="warning">后端：降级</Badge>;
}

export function Topbar() {
  return (
    <header className="flex h-12 shrink-0 items-center gap-3 border-b px-4">
      <div className="flex items-center gap-2 text-sm text-muted-foreground">
        <FolderKanban className="size-4" />
        <span>默认项目</span>
        {/* 域切换器在 #10 随域列表接入；P1 无选中域时不渲染假选项 */}
      </div>
      <div className="ml-auto flex items-center gap-2">
        <Badge variant="outline" title="Phase 1 的 Guard 只放行只读操作">
          <Lock className="size-3" />
          只读模式
        </Badge>
        <BackendStatus />
        <ThemeToggle />
      </div>
    </header>
  );
}
