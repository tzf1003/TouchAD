import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { AccessService, events, type AccessStateDTO } from "@/mygo";

const KEY = ["access", "state"] as const;

/** 当前读写状态。后端在写模式到期（或被切换）时广播 access:changed，页面据此即时更新，不靠轮询猜测。 */
export function useAccessState() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: KEY, queryFn: () => AccessService.state() });
  useEffect(() => {
    const off = events.accessChanged.on((s: AccessStateDTO) => qc.setQueryData(KEY, s));
    return () => off();
  }, [qc]);
  return q;
}

export function useAccessQueryKey() {
  return KEY;
}

/** 距到期的剩余整分钟（向上取整）；未处于写模式返回 0。每 15 秒重算一次，到期时间本身来自后端。 */
export function useMinutesLeft(state: AccessStateDTO | undefined): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 15_000);
    return () => window.clearInterval(id);
  }, []);
  if (!state || state.readOnly || !state.writeUntil) return 0;
  return Math.max(0, Math.ceil((Date.parse(state.writeUntil) - now) / 60_000));
}
