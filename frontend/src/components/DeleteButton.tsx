import { Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";

/**
 * 两次点击删除：第一次变成「确认删除 {name}？」，几秒后自动还原。
 * 这只是防误触；真正的高风险确认走系统原生确认框（页面内不做输入确认）。删除本身都会写审计。
 */
export function DeleteButton({ name, onConfirm, disabled }: { name: string; onConfirm: () => void; disabled?: boolean }) {
  const { t } = useI18n();
  const [armed, setArmed] = useState(false);
  useEffect(() => {
    if (!armed) return;
    const id = window.setTimeout(() => setArmed(false), 4000);
    return () => window.clearTimeout(id);
  }, [armed]);
  return (
    <Button
      size="sm"
      variant={armed ? "destructive" : "outline"}
      disabled={disabled}
      onClick={() => {
        if (armed) {
          setArmed(false);
          onConfirm();
        } else setArmed(true);
      }}
      aria-label={`${t("common.delete")} ${name}`}
    >
      <Trash2 />
      {armed ? t("common.confirmDelete", { name }) : t("common.delete")}
    </Button>
  );
}
