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

export interface NavItem {
  path: string;
  label: string;
  icon: LucideIcon;
  /** 页面实际交付的阶段；P1 页面已实现，其余显示注明阶段的空态。 */
  phase: 1 | 2 | 3 | 5 | 6;
}

/** 左侧导航，顺序与 ARCHITECTURE.md §10 一致。 */
export const NAV_ITEMS: readonly NavItem[] = [
  { path: "/", label: "Overview", icon: LayoutDashboard, phase: 1 },
  { path: "/domains", label: "Domains", icon: Network, phase: 1 },
  { path: "/ldap-explorer", label: "LDAP Explorer", icon: FolderTree, phase: 2 },
  { path: "/users", label: "Users", icon: UserRound, phase: 2 },
  { path: "/computers", label: "Computers", icon: Computer, phase: 2 },
  { path: "/groups", label: "Groups", icon: Users, phase: 2 },
  { path: "/organizational-units", label: "Organizational Units", icon: Building2, phase: 2 },
  { path: "/group-policies", label: "Group Policies", icon: ScrollText, phase: 2 },
  { path: "/remote-management", label: "Remote Management", icon: Terminal, phase: 3 },
  { path: "/tasks", label: "Tasks", icon: ListChecks, phase: 5 },
  { path: "/credentials", label: "Credentials", icon: KeyRound, phase: 1 },
  { path: "/audit-logs", label: "Audit Logs", icon: Activity, phase: 1 },
  { path: "/mcp-server", label: "MCP Server", icon: Plug, phase: 6 },
  { path: "/settings", label: "Settings", icon: Settings, phase: 1 },
];
