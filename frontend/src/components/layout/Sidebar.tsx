import { NavLink } from "react-router";
import { useI18n } from "@/i18n";
import { NAV_ITEMS } from "@/lib/nav";
import { cn } from "@/lib/utils";

export function Sidebar() {
  const { t } = useI18n();
  return (
    <nav aria-label={t("nav.aria")} className="flex w-56 shrink-0 flex-col gap-0.5 overflow-y-auto border-r bg-sidebar p-2 text-sidebar-foreground">
      <div className="px-3 py-3 text-base font-semibold tracking-tight">{t("app.name")}</div>
      {NAV_ITEMS.map(({ path, labelKey, icon: Icon }) => (
        <NavLink
          key={path}
          to={path}
          end={path === "/"}
          className={({ isActive }) =>
            cn(
              "flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors hover:bg-sidebar-accent",
              isActive && "bg-sidebar-accent font-medium",
            )
          }
        >
          <Icon className="size-4 shrink-0" />
          <span className="truncate">{t(labelKey)}</span>
        </NavLink>
      ))}
    </nav>
  );
}
