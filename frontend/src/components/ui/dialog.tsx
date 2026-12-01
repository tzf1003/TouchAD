import * as AlertDialogPrimitive from "@radix-ui/react-alert-dialog";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

/*
 * 对话框（DESIGN-SYSTEM.md §8、§8.1）：基于 Radix，自带 role=dialog / alertdialog、aria-modal、
 * aria-labelledby/-describedby、焦点陷阱、Esc 关闭、关闭后焦点回到触发元素。
 * 破坏性确认用 AlertDialog，并把初始焦点放在「取消」上（见 AlertDialogCancel 的用法）。
 */

const overlay = "fixed inset-0 z-50 bg-overlay";
const panel =
  "fixed top-1/2 left-1/2 z-50 flex max-h-[85vh] w-[calc(100vw-2rem)] max-w-(--dialog-width) -translate-x-1/2 -translate-y-1/2 flex-col rounded-xl border bg-popover text-popover-foreground shadow-dialog outline-none";

export const Dialog = DialogPrimitive.Root;
export const DialogTrigger = DialogPrimitive.Trigger;
export const DialogClose = DialogPrimitive.Close;

export function DialogContent({ className, children, ...props }: ComponentProps<typeof DialogPrimitive.Content>) {
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay className={overlay} />
      <DialogPrimitive.Content className={cn(panel, className)} {...props}>
        {children}
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  );
}
export const DialogTitle = ({ className, ...p }: ComponentProps<typeof DialogPrimitive.Title>) => (
  <DialogPrimitive.Title className={cn("text-base font-semibold", className)} {...p} />
);
export const DialogDescription = ({ className, ...p }: ComponentProps<typeof DialogPrimitive.Description>) => (
  <DialogPrimitive.Description className={cn("text-sm text-muted-foreground", className)} {...p} />
);

export const AlertDialog = AlertDialogPrimitive.Root;
export const AlertDialogTrigger = AlertDialogPrimitive.Trigger;
export const AlertDialogCancel = AlertDialogPrimitive.Cancel;
export const AlertDialogAction = AlertDialogPrimitive.Action;

export function AlertDialogContent({ className, children, ...props }: ComponentProps<typeof AlertDialogPrimitive.Content>) {
  return (
    <AlertDialogPrimitive.Portal>
      <AlertDialogPrimitive.Overlay className={overlay} />
      <AlertDialogPrimitive.Content className={cn(panel, className)} {...props}>
        {children}
      </AlertDialogPrimitive.Content>
    </AlertDialogPrimitive.Portal>
  );
}
export const AlertDialogTitle = ({ className, ...p }: ComponentProps<typeof AlertDialogPrimitive.Title>) => (
  <AlertDialogPrimitive.Title className={cn("text-base font-semibold", className)} {...p} />
);
export const AlertDialogDescription = ({ className, ...p }: ComponentProps<typeof AlertDialogPrimitive.Description>) => (
  <AlertDialogPrimitive.Description className={cn("text-sm text-muted-foreground", className)} {...p} />
);

export const DialogHeader = ({ className, ...p }: ComponentProps<"div">) => <div className={cn("flex flex-col gap-1 border-b px-4 py-3", className)} {...p} />;
export const DialogBody = ({ className, ...p }: ComponentProps<"div">) => <div className={cn("min-h-0 overflow-y-auto px-4 py-3 text-sm", className)} {...p} />;
export const DialogFooter = ({ className, ...p }: ComponentProps<"div">) => <div className={cn("flex justify-end gap-2 border-t px-4 py-3", className)} {...p} />;
