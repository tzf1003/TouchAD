import { NavLink } from "react-router";
import { useI18n } from "@/i18n";
import { NAV_ITEMS } from "@/lib/nav";
import { cn } from "@/lib/utils";

export function Sidebar() {
  const { t } = useI18n();
  return (
    <nav aria-label={t("nav.aria")} className="flex w-(--sidebar-width) shrink-0 flex-col gap-0.5 overflow-y-auto border-r border-sidebar-border bg-sidebar p-2 text-sidebar-foreground">
      <div className="px-2 py-2 text-base font-semibold tracking-tight">{t("app.name")}</div>
      {NAV_ITEMS.map(({ path, labelKey, icon: Icon }) => (
        <NavLink
          key={path}
          to={path}
          end={path === "/"}
          className={({ isActive }) =>
            cn(
              "flex h-7 items-center gap-2 rounded-md border-l-2 border-transparent px-2 text-sm text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-sidebar-accent-foreground",
              isActive && "border-selection-border bg-selection font-medium text-foreground",
            )
          }
        >
          <Icon className="size-3.5 shrink-0" />
          <span className="truncate">{t(labelKey)}</span>
        </NavLink>
      ))}
    </nav>
  );
}
