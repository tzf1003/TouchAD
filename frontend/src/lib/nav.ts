import {
  Activity,
  Building2,
  Computer,
  FolderTree,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  Network,
  Plug,
  ScrollText,
  Settings,
  Terminal,
  UserRound,
  Users,
  type LucideIcon,
} from "lucide-react";
import type { MessageKey } from "@/i18n/zh-CN";

export interface NavItem {
  path: string;
  /** 文案键，实际文字由 i18n 目录提供。 */
  labelKey: MessageKey;
  icon: LucideIcon;
  /** 页面实际交付的阶段；P1 页面已实现，其余显示注明阶段的空态。 */
  phase: 1 | 2 | 3 | 5 | 6;
}

/** 左侧导航，顺序与 ARCHITECTURE.md §10 一致。 */
export const NAV_ITEMS: readonly NavItem[] = [
  { path: "/", labelKey: "nav.overview", icon: LayoutDashboard, phase: 1 },
  { path: "/domains", labelKey: "nav.domains", icon: Network, phase: 1 },
  { path: "/ldap-explorer", labelKey: "nav.ldapExplorer", icon: FolderTree, phase: 2 },
  { path: "/users", labelKey: "nav.users", icon: UserRound, phase: 2 },
  { path: "/computers", labelKey: "nav.computers", icon: Computer, phase: 2 },
  { path: "/groups", labelKey: "nav.groups", icon: Users, phase: 2 },
  { path: "/organizational-units", labelKey: "nav.organizationalUnits", icon: Building2, phase: 2 },
  { path: "/group-policies", labelKey: "nav.groupPolicies", icon: ScrollText, phase: 2 },
  { path: "/remote-management", labelKey: "nav.remoteManagement", icon: Terminal, phase: 3 },
  { path: "/tasks", labelKey: "nav.tasks", icon: ListChecks, phase: 5 },
  { path: "/credentials", labelKey: "nav.credentials", icon: KeyRound, phase: 1 },
  { path: "/audit-logs", labelKey: "nav.auditLogs", icon: Activity, phase: 1 },
  { path: "/mcp-server", labelKey: "nav.mcpServer", icon: Plug, phase: 6 },
  { path: "/settings", labelKey: "nav.settings", icon: Settings, phase: 1 },
];
