import { AlertTriangle } from "lucide-react";
import { useI18n } from "@/i18n";
import type { AppError } from "@/lib/errors";

/** 统一错误展示：全部按纯文本渲染（React 默认转义；不拼 HTML 字符串）。已知错误码显示本地化文案，否则用后端给的 message。 */
export function ErrorState({ error, title }: { error: AppError; title?: string }) {
  const { t, errorText } = useI18n();
  return (
    <div role="alert" className="flex items-start gap-3 rounded-lg border border-destructive/40 bg-destructive/10 p-4 text-sm">
      <AlertTriangle className="mt-0.5 size-4 shrink-0 text-destructive" />
      <div className="space-y-1">
        <p className="font-medium">{title ?? t("common.loadFailed")}</p>
        <p>{errorText(error.code) ?? error.message}</p>
        {error.hint && !errorText(error.code) ? <p className="text-muted-foreground">{error.hint}</p> : null}
        <p className="font-mono text-xs text-muted-foreground">
          {error.code}
          {error.stage ? ` · ${error.stage}` : ""}
        </p>
      </div>
    </div>
  );
}
