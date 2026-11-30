import { cva, type VariantProps } from "class-variance-authority";
import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";

// 状态不只靠颜色：调用方需带图标/圆点或文字（DESIGN-SYSTEM.md §8）。
const badgeVariants = cva("inline-flex h-5 shrink-0 items-center gap-1 rounded-sm border px-1.5 text-xs font-medium whitespace-nowrap [&_svg]:size-3", {
  variants: {
    variant: {
      default: "border-primary bg-primary text-primary-foreground",
      secondary: "border-neutral-border bg-neutral-subtle text-muted-foreground",
      outline: "border-border bg-transparent text-muted-foreground",
      success: "border-success-border bg-success-subtle text-success",
      warning: "border-warning-border bg-warning-subtle text-warning",
      destructive: "border-danger-border bg-danger-subtle text-danger",
      info: "border-info-border bg-info-subtle text-info",
      agent: "border-agent-border bg-agent-subtle text-agent",
    },
  },
  defaultVariants: { variant: "secondary" },
});

export function Badge({ className, variant, ...props }: HTMLAttributes<HTMLSpanElement> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
