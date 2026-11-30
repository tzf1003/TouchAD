import { MonitorX } from "lucide-react";
import { useI18n } from "@/i18n";

/** 在普通浏览器里打开（没有 MyGo 运行时）时的错误态：不伪造数据（AGENTS.md「真实连接，不造假」）。 */
export function NoRuntime() {
  const { t } = useI18n();
  return (
    <div className="flex h-full items-center justify-center p-8">
      <div role="alert" className="max-w-md space-y-3 text-center">
        <MonitorX className="mx-auto size-10 text-muted-foreground" />
        <h1 className="text-lg font-semibold">{t("runtime.missingTitle")}</h1>
        <p className="text-sm text-muted-foreground">{t("runtime.missingBody")}</p>
      </div>
    </div>
  );
}
