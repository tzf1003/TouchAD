import { Construction } from "lucide-react";
import { useLocation } from "react-router";
import { useI18n } from "@/i18n";
import { NAV_ITEMS } from "@/lib/nav";

/** 未到期页面的空态：注明所属 Phase，不放假数据。 */
export function PlaceholderPage() {
  const { pathname } = useLocation();
  const { t } = useI18n();
  const item = NAV_ITEMS.find((n) => n.path === pathname);
  return (
    <div className="flex h-full flex-col items-center justify-center gap-3 text-center">
      <Construction className="size-10 text-muted-foreground" />
      <h1 className="text-lg font-semibold">{item ? t(item.labelKey) : t("placeholder.title")}</h1>
      <p className="text-sm text-muted-foreground">{t("placeholder.phase", { phase: item?.phase ?? "?" })}</p>
    </div>
  );
}
