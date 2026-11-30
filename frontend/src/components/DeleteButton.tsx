import { Trash2 } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  AlertDialogTrigger,
  DialogFooter,
  DialogHeader,
} from "@/components/ui/dialog";
import { useI18n } from "@/i18n";

/**
 * 删除前先弹一个页内 AlertDialog（role=alertdialog，焦点陷阱，初始焦点在「取消」，Esc 取消）。
 * 这只是防误触；真正的高风险确认走系统原生确认框（页面内不做输入确认，也不回传确认凭证）。删除本身都会写审计。
 */
export function DeleteButton({ name, onConfirm, disabled }: { name: string; onConfirm: () => void; disabled?: boolean }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  return (
    <AlertDialog open={open} onOpenChange={setOpen}>
      <AlertDialogTrigger asChild>
        <Button size="sm" variant="outline" disabled={disabled} aria-label={`${t("common.delete")} ${name}`}>
          <Trash2 />
          {t("common.delete")}
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <DialogHeader>
          <AlertDialogTitle>{t("common.confirmDelete", { name })}</AlertDialogTitle>
          <AlertDialogDescription>{t("common.confirmDeleteHint")}</AlertDialogDescription>
        </DialogHeader>
        <DialogFooter>
          {/* Radix 会把初始焦点放在 AlertDialogCancel 上；破坏性按钮绝不作默认焦点。 */}
          <AlertDialogCancel asChild>
            <Button variant="outline">{t("common.cancel")}</Button>
          </AlertDialogCancel>
          <Button
            variant="destructive"
            onClick={() => {
              setOpen(false);
              onConfirm();
            }}
          >
            <Trash2 />
            {t("common.delete")}
          </Button>
        </DialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
