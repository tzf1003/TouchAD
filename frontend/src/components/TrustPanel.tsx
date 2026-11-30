import { useQuery } from "@tanstack/react-query";
import { Network } from "lucide-react";
import { useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useI18n, type MessageKey } from "@/i18n";
import { toAppError } from "@/lib/errors";
import { DirectoryService, type Trust } from "@/mygo";

type Translate = (key: MessageKey) => string;

/** 信任特性徽章（文案走 i18n）。「SID 筛选关闭」只在后端判定适用（外部信任等）且确实关闭时告警；林信任在林边界默认筛选。 */
function flagsOf(tr: Trust, t: Translate): { key: string; label: string; warn?: boolean }[] {
  const out: { key: string; label: string; warn?: boolean }[] = [];
  out.push({ key: "tr", label: t(tr.transitive ? "trust.transitive" : "trust.nonTransitive") });
  if (tr.sidFilter === "on") out.push({ key: "sf", label: t("trust.sidFiltering") });
  else if (tr.sidFilter === "off") out.push({ key: "nsf", label: t("trust.noSidFiltering"), warn: true });
  if (tr.selectiveAuth) out.push({ key: "sa", label: t("trust.selectiveAuth") });
  if (tr.authTargetValidationOff) out.push({ key: "atv", label: t("trust.authTargetValidationOff"), warn: true });
  // 下面是 trustAttributes 位的规范名称（来自协议规范的常量名，不翻译）。
  for (const f of tr.attributeFlags ?? []) out.push({ key: f, label: f });
  return out;
}

/** 域的信任关系（只读）。点开才查询；不读取信任口令。 */
export function TrustPanel({ domainId }: { domainId: string }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const q = useQuery({
    queryKey: ["trusts", domainId],
    queryFn: ({ signal }) => DirectoryService.trusts.with({ signal })(domainId),
    enabled: open,
    gcTime: 0,
  });
  return (
    <div className="space-y-2 border-t pt-3">
      <div className="flex items-center gap-2">
        <Network className="size-4 text-muted-foreground" />
        <span className="text-sm font-medium">{t("trust.title")}</span>
        <Badge variant="outline">{t("trust.readonly")}</Badge>
        <Button size="sm" variant="outline" className="ml-auto" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
          {open ? t("trust.hide") : t("trust.show")}
        </Button>
      </div>
      {open ? (
        <>
          {q.isError ? <ErrorState error={toAppError(q.error)} /> : null}
          {q.data ? (
            q.data.trusts.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("trust.empty")}</p>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="text-xs text-muted-foreground">
                  <tr>
                    <th className="py-1 pr-3">{t("trust.col.partner")}</th>
                    <th className="py-1 pr-3">{t("trust.col.direction")}</th>
                    <th className="py-1 pr-3">{t("trust.col.type")}</th>
                    <th className="py-1 pr-3">{t("trust.col.kind")}</th>
                    <th className="py-1 pr-3">{t("trust.col.flags")}</th>
                  </tr>
                </thead>
                <tbody>
                  {q.data.trusts.map((tr) => (
                    <tr key={tr.dn} className="border-t align-top">
                      <td className="py-1 pr-3">
                        <div className="font-mono text-xs">{tr.partner}</div>
                        {tr.flatName ? <div className="text-xs text-muted-foreground">{tr.flatName}</div> : null}
                      </td>
                      <td className="py-1 pr-3">{t(`trust.dir.${tr.directionName}` as MessageKey)}</td>
                      <td className="py-1 pr-3">{t(`trust.type.${tr.typeName}` as MessageKey)}</td>
                      <td className="py-1 pr-3">{t(`trust.kind.${tr.kind}` as MessageKey)}</td>
                      <td className="py-1 pr-3">
                        <div className="flex flex-wrap gap-1">
                          {flagsOf(tr, t).map((f) => (
                            <Badge key={f.key} variant={f.warn ? "warning" : "outline"}>
                              {f.label}
                            </Badge>
                          ))}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          ) : q.isFetching ? (
            <p className="text-sm text-muted-foreground">{t("common.loading")}</p>
          ) : null}
          <Notice>{t("trust.note")}</Notice>
        </>
      ) : null}
    </div>
  );
}
