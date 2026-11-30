import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";
import { HashRouter, Route, Routes } from "react-router";
import { AppShell } from "@/components/layout/AppShell";
import { ThemeProvider } from "@/lib/theme";
import { NAV_ITEMS } from "@/lib/nav";
import { Overview } from "@/pages/Overview";
import { PlaceholderPage } from "@/pages/PlaceholderPage";

/** 已实现的页面；其余导航项显示 PlaceholderPage。#10 会把 Domains/Credentials/Audit/Settings 接入。 */
const IMPLEMENTED: Record<string, React.ReactNode> = {
  "/": <Overview />,
};

export function App() {
  const [client] = useState(() => new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } }));
  return (
    <ThemeProvider>
      <QueryClientProvider client={client}>
        <HashRouter>
          <Routes>
            <Route element={<AppShell />}>
              {NAV_ITEMS.map((n) => (
                <Route key={n.path} path={n.path} element={IMPLEMENTED[n.path] ?? <PlaceholderPage />} />
              ))}
              <Route path="*" element={<PlaceholderPage />} />
            </Route>
          </Routes>
        </HashRouter>
      </QueryClientProvider>
    </ThemeProvider>
  );
}
