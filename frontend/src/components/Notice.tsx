import { Info, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/** 页内提示条。内容一律是纯文本节点（调用方传入的字符串不会被当 HTML 解析）。 */
export function Notice({ tone = "info", children }: { tone?: "info" | "warning"; children: ReactNode }) {
  const Icon = tone === "warning" ? TriangleAlert : Info;
  return (
    <div role={tone === "warning" ? "alert" : "status"} className={cn("flex items-start gap-2 rounded-md border px-3 py-2 text-sm", tone === "warning" ? "border-warning-border bg-warning-subtle" : "border-info-border bg-info-subtle")}>
      <Icon className={cn("mt-0.5 size-4 shrink-0", tone === "warning" ? "text-warning" : "text-info")} />
      <div>{children}</div>
    </div>
  );
}
