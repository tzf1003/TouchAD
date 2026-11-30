import { Info, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/** 页内提示条。内容一律是纯文本节点（调用方传入的字符串不会被当 HTML 解析）。 */
export function Notice({ tone = "info", children }: { tone?: "info" | "warning"; children: ReactNode }) {
  const Icon = tone === "warning" ? TriangleAlert : Info;
  return (
    <div role={tone === "warning" ? "alert" : "status"} className={cn("flex items-start gap-2 rounded-md border p-3 text-sm", tone === "warning" ? "border-warning/50 bg-warning/10" : "bg-muted/40")}>
      <Icon className="mt-0.5 size-4 shrink-0" />
      <div>{children}</div>
    </div>
  );
}
