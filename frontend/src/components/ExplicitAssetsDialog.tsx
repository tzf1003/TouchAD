import { useId } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useI18n } from "@/i18n";
import type { ScopeAssetRule } from "@/mygo";

export interface ExplicitAssetsDialogProps {
  open: boolean;
  assets: ScopeAssetRule[];
  readOnly: boolean;
  onClose: () => void;
  onToggle: (assetId: string, authorize: boolean) => void;
}

/** 展示「按资产」显式授权/排除的设备列表，并提供单台授权或撤销入口。 */
export function ExplicitAssetsDialog({ open, assets, readOnly, onClose, onToggle }: ExplicitAssetsDialogProps) {
  const { t } = useI18n();
  const roId = useId();
  const none = t("common.none");

  return (
    <Dialog open={open} onOpenChange={(o) => (!o ? onClose() : undefined)}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("scope.explicit.title")}</DialogTitle>
          <DialogDescription>{t("scope.explicit.description")}</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          {readOnly ? (
            <p id={roId} className="text-xs text-muted-foreground">
              {t("scope.readOnlyHint")}
            </p>
          ) : null}
          {assets.length === 0 ? (
            <p className="py-4 text-center text-sm text-muted-foreground">{t("scope.explicit.empty")}</p>
          ) : (
            <div className="overflow-x-auto rounded-md border">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b bg-sunken text-xs font-medium text-muted-foreground">
                    <th className="px-2.5 py-1.5">{t("scope.explicit.col.device")}</th>
                    <th className="px-2.5 py-1.5">{t("scope.explicit.col.rule")}</th>
                    <th className="px-2.5 py-1.5">{t("scope.explicit.col.state")}</th>
                    <th className="px-2.5 py-1.5 text-right">{t("scope.explicit.col.actions")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {assets.map((a) => (
                    <tr key={a.ruleId} className="hover:bg-accent">
                      <td className="px-2.5 py-1.5">
                        <div className="selectable font-mono text-sm">{a.hostname}</div>
                        <div className="text-xs text-muted-foreground">
                          {[a.domainName || (a.source === "manual" ? t("scope.plan.tag.manual") : none), a.ip].filter(Boolean).join(" · ")}
                        </div>
                      </td>
                      <td className="px-2.5 py-1.5">
                        {a.effect === "allow" ? (
                          <Badge variant="success">{t("scope.explicit.ruleAllow")}</Badge>
                        ) : (
                          <Badge variant="destructive">{t("scope.explicit.ruleDeny")}</Badge>
                        )}
                      </td>
                      <td className="px-2.5 py-1.5">
                        {a.authorized ? (
                          <Badge variant="success">{t("rm.auth.inScope")}</Badge>
                        ) : (
                          <Badge variant="secondary">{t("rm.auth.outOfScope")}</Badge>
                        )}
                      </td>
                      <td className="px-2.5 py-1.5 text-right">
                        {a.authorized ? (
                          <Button size="sm" variant="destructive-outline" onClick={() => onToggle(a.assetId, false)}>
                            {t("rm.auth.revoke")}
                          </Button>
                        ) : (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={readOnly}
                            aria-describedby={readOnly ? roId : undefined}
                            onClick={() => onToggle(a.assetId, true)}
                          >
                            {t("rm.auth.authorize")}
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
