import { Outlet } from "react-router";
import { NoRuntime } from "@/components/NoRuntime";
import { hasRuntime } from "@/lib/runtime";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";

export function AppShell() {
  if (!hasRuntime()) return <NoRuntime />;
  return (
    <div className="flex h-full">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar />
        <main className="min-h-0 flex-1 overflow-y-auto p-4">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
