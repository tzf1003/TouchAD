import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";
import { HashRouter, Route, Routes } from "react-router";
import { AppShell } from "@/components/layout/AppShell";
import { I18nProvider } from "@/i18n";
import { PreferencesSync } from "@/lib/prefs";
import { ThemeProvider } from "@/lib/theme";
import { NAV_ITEMS } from "@/lib/nav";
import { Audit } from "@/pages/Audit";
import { Credentials } from "@/pages/Credentials";
import { Domains } from "@/pages/Domains";
import { Overview } from "@/pages/Overview";
import { GroupPolicies } from "@/pages/GroupPolicies";
import { Computers } from "@/pages/Computers";
import { ComputerDetail } from "@/pages/computers/ComputerDetail";
import { Groups } from "@/pages/Groups";
import { OrganizationalUnits } from "@/pages/OrganizationalUnits";
import { Users } from "@/pages/Users";
import { LdapExplorer } from "@/pages/LdapExplorer";
import { Settings } from "@/pages/Settings";
import { PlaceholderPage } from "@/pages/PlaceholderPage";
import { RemoteManagement } from "@/pages/RemoteManagement";

/** 已实现的页面；其余导航项显示 PlaceholderPage（说明所属 Phase，不放假数据）。 */
const IMPLEMENTED: Record<string, React.ReactNode> = {
  "/": <Overview />,
  "/domains": <Domains />,
  "/credentials": <Credentials />,
  "/users": <Users />,
  "/computers": <Computers />,
  "/groups": <Groups />,
  "/organizational-units": <OrganizationalUnits />,
  "/ldap-explorer": <LdapExplorer />,
  "/group-policies": <GroupPolicies />,
  "/audit-logs": <Audit />,
  "/settings": <Settings />,
  "/remote-management": <RemoteManagement />,
};

export function App() {
  const [client] = useState(() => new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } }));
  return (
    <I18nProvider>
      <ThemeProvider>
        <QueryClientProvider client={client}>
          <PreferencesSync />
          <HashRouter>
          <Routes>
            <Route element={<AppShell />}>
              {NAV_ITEMS.map((n) => (
                <Route key={n.path} path={n.path} element={IMPLEMENTED[n.path] ?? <PlaceholderPage />} />
              ))}
              <Route path="/computers/:assetId" element={<ComputerDetail />} />
              <Route path="*" element={<PlaceholderPage />} />
            </Route>
          </Routes>
          </HashRouter>
        </QueryClientProvider>
      </ThemeProvider>
    </I18nProvider>
  );
}
