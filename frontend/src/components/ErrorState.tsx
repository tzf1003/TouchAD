import { AlertTriangle } from "lucide-react";
import { Link, useInRouterContext } from "react-router";
import { useI18n } from "@/i18n";
import type { AppError } from "@/lib/errors";
import { classifyOutOfScope } from "@/lib/scopeError";

/** 统一错误展示：全部按纯文本渲染（React 默认转义；不拼 HTML 字符串）。已知错误码显示本地化文案，否则用后端给的 message。 */
export function ErrorState({ error, title }: { error: AppError; title?: string }) {
  const { t, errorText } = useI18n();
  const inRouter = useInRouterContext();
  const oos = classifyOutOfScope(error);

  let body = errorText(error.code) ?? error.message;
  let exitText: string | null = null;
  let showScopeLink = false;
  if (oos === "addr_mismatch") {
    body = t("scope.outOfScope.addrMismatch");
    exitText = t("scope.outOfScope.addrMismatchExit");
  } else if (oos === "changed") {
    body = t("scope.outOfScope.changed");
    exitText = t("scope.outOfScope.changedExit");
  } else if (oos === "not_authorized") {
    body = t("scope.outOfScope.notAuthorized");
    showScopeLink = true;
  }

  const showBackendDetail =
    (oos === "addr_mismatch" && error.message !== "" && error.message !== body) ||
    (error.code === "asset.still_out_of_scope" && Boolean(error.hint));

  return (
    <div role="alert" className="flex items-start gap-2 rounded-md border border-danger-border bg-danger-subtle px-3 py-2 text-sm">
      <AlertTriangle className="mt-0.5 size-4 shrink-0 text-danger" />
      <div className="space-y-1">
        <p className="font-medium">{title ?? t("common.loadFailed")}</p>
        <p>{body}</p>
        {showBackendDetail ? <p className="text-muted-foreground">{error.code === "asset.still_out_of_scope" ? error.hint : error.message}</p> : null}
        {exitText ? <p className="text-muted-foreground">{exitText}</p> : null}
        {showScopeLink ? (
          inRouter ? (
            <p>
              <Link to="/settings" className="text-link underline-offset-4 hover:underline">
                {t("scope.outOfScope.goSettings")}
              </Link>
            </p>
          ) : (
            <p className="text-muted-foreground">{t("scope.outOfScope.goSettings")}</p>
          )
        ) : null}
        {!oos && error.code !== "asset.still_out_of_scope" && error.hint && !errorText(error.code) ? (
          <p className="text-muted-foreground">{error.hint}</p>
        ) : null}
        <p className="font-mono text-xs text-muted-foreground">
          {error.code}
          {error.stage ? ` · ${error.stage}` : ""}
        </p>
      </div>
    </div>
  );
}
