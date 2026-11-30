import { AlertTriangle } from "lucide-react";
import type { AppError } from "@/lib/errors";

/** 统一错误展示：全部按纯文本渲染（React 默认转义；不使用 dangerouslySetInnerHTML）。 */
export function ErrorState({ error, title = "加载失败" }: { error: AppError; title?: string }) {
  return (
    <div role="alert" className="flex items-start gap-3 rounded-lg border border-destructive/40 bg-destructive/10 p-4 text-sm">
      <AlertTriangle className="mt-0.5 size-4 shrink-0 text-destructive" />
      <div className="space-y-1">
        <p className="font-medium">{title}</p>
        <p>{error.message}</p>
        {error.hint ? <p className="text-muted-foreground">{error.hint}</p> : null}
        <p className="font-mono text-xs text-muted-foreground">
          {error.code}
          {error.stage ? ` · ${error.stage}` : ""}
        </p>
      </div>
    </div>
  );
}
