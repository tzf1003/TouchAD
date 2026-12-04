import { useEffect, useRef } from "react";
import type { TerminalSession } from "@/lib/terminalSession";

/**
 * 把一个终端会话挂到本组件的容器里（DESIGN.md §3.2）。
 * 会话的 DOM 由 TerminalSession 自己管理：切换标签时 detach/attach 只搬移 DOM，不重启远端会话。
 */
export function TerminalView({ session }: { session: TerminalSession }) {
  const host = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = host.current;
    if (el === null) return;
    session.attach(el);
    return () => session.detach();
  }, [session]);
  return <div ref={host} className="h-80 overflow-hidden rounded-md bg-term p-2" />;
}
