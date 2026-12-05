import { useId, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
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
import { Field, Select, TextInput } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import { AccessService, type ScopeChange, type ScopeDomainStat, type ScopePlan } from "@/mygo";

export interface AddScopeRuleDialogProps {
  open: boolean;
  readOnly: boolean;
  domains: ScopeDomainStat[];
  onClose: () => void;
  /** 预览通过后进入完整清单与确认对话框。 */
  onProceed: (plan: ScopePlan, change: ScopeChange) => void;
}

type RuleKind = "ou" | "hostname" | "cidr";
type RuleEffect = "allow" | "deny";

function AddScopeRuleForm({ readOnly, domains, onClose, onProceed }: Omit<AddScopeRuleDialogProps, "open">) {
  const { t, lang } = useI18n();
  const roId = useId();
  const [pickedEffect, setPickedEffect] = useState<RuleEffect>(readOnly ? "deny" : "allow");
  const [kind, setKind] = useState<RuleKind>(domains.length > 0 ? "ou" : "cidr");
  const [domainId, setDomainId] = useState<string>(domains[0]?.domainId ?? "");
  const [pattern, setPattern] = useState("");
  const [note, setNote] = useState("");
  const [preview, setPreview] = useState<ScopePlan | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<AppError | null>(null);

  // 只读模式下强制收敛为排除，避免写模式到期时页面仍停留在「允许」。
  const effect: RuleEffect = readOnly ? "deny" : pickedEffect;
  const activePreview = preview && preview.change.effect === effect ? preview : null;

  function clearPreview() {
    setPreview(null);
    setErr(null);
  }

  function buildChange(): ScopeChange {
    return {
      op: "rule_add",
      kind,
      effect,
      domainId,
      pattern: pattern.trim(),
      note: note.trim(),
    };
  }

  const canPreview = pattern.trim() !== "" && (kind !== "ou" || domainId !== "");

  async function runPreview(): Promise<{ plan: ScopePlan; change: ScopeChange } | null> {
    if (!canPreview) return null;
    const change = buildChange();
    setLoading(true);
    setErr(null);
    try {
      const plan = await AccessService.previewScope(change);
      setPreview(plan);
      return { plan, change };
    } catch (e) {
      setPreview(null);
      setErr(toAppError(e));
      return null;
    } finally {
      setLoading(false);
    }
  }

  async function handleContinue() {
    if (activePreview) {
      onProceed(activePreview, buildChange());
      return;
    }
    const res = await runPreview();
    if (res) {
      onProceed(res.plan, res.change);
    }
  }

  const patternHint =
    kind === "ou"
      ? t("scope.add.hint.ou")
      : kind === "hostname"
        ? effect === "allow"
          ? t("scope.add.hint.hostnameAllow")
          : t("scope.add.hint.hostnameDeny")
        : t("scope.add.hint.cidr");

  const patternPlaceholder =
    kind === "ou"
      ? t("scope.add.pattern.placeholder.ou")
      : kind === "hostname"
        ? t("scope.add.pattern.placeholder.hostname")
        : t("scope.add.pattern.placeholder.cidr");

  const dcCount = activePreview ? activePreview.gained.filter((d) => d.isDc).length : 0;
  const previewRisks = activePreview ? (lang === "en" ? activePreview.risksEn : activePreview.risks) : [];

  return (
    <Dialog open onOpenChange={(o) => (!o && !loading ? onClose() : undefined)}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("scope.add.title")}</DialogTitle>
          <DialogDescription>{t("scope.add.description")}</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <div className="space-y-1">
            <span className="block text-xs font-medium text-muted-foreground">{t("scope.add.effect")}</span>
            <div role="radiogroup" aria-label={t("scope.add.effect")} className="flex items-center gap-4">
              <label className="flex items-center gap-1.5 text-sm">
                <input
                  type="radio"
                  name="scope-rule-effect"
                  value="allow"
                  checked={effect === "allow"}
                  disabled={readOnly}
                  aria-describedby={readOnly ? roId : undefined}
                  onChange={() => {
                    setPickedEffect("allow");
                    clearPreview();
                  }}
                />
                <span>{t("scope.rules.effect.allow")}</span>
              </label>
              <label className="flex items-center gap-1.5 text-sm">
                <input
                  type="radio"
                  name="scope-rule-effect"
                  value="deny"
                  checked={effect === "deny"}
                  onChange={() => {
                    setPickedEffect("deny");
                    clearPreview();
                  }}
                />
                <span>{t("scope.rules.effect.deny")}</span>
              </label>
            </div>
            {readOnly ? (
              <p id={roId} className="text-xs text-muted-foreground">
                {t("scope.add.readOnlyAllowDisabled")}
              </p>
            ) : null}
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field id="scope-rule-kind" label={t("scope.add.kind")}>
              <Select
                id="scope-rule-kind"
                value={kind}
                onChange={(e) => {
                  const next = e.target.value as RuleKind;
                  setKind(next);
                  if (next === "ou" && domainId === "" && domains[0]) {
                    setDomainId(domains[0].domainId);
                  }
                  clearPreview();
                }}
              >
                <option value="ou">{t("scope.rules.kind.ou")}</option>
                <option value="hostname">{t("scope.rules.kind.hostname")}</option>
                <option value="cidr">{t("scope.rules.kind.cidr")}</option>
              </Select>
            </Field>

            <Field id="scope-rule-domain" label={t("scope.add.domain")}>
              <Select
                id="scope-rule-domain"
                value={domainId}
                onChange={(e) => {
                  setDomainId(e.target.value);
                  clearPreview();
                }}
              >
                {kind === "ou" ? (
                  <option value="">{t("scope.add.domainRequired")}</option>
                ) : (
                  <option value="">{t("scope.add.domainAll")}</option>
                )}
                {domains.map((d) => (
                  <option key={d.domainId} value={d.domainId}>
                    {d.domainName}
                  </option>
                ))}
              </Select>
            </Field>
          </div>

          <Field id="scope-rule-pattern" label={t("scope.add.pattern")} hint={patternHint}>
            <TextInput
              id="scope-rule-pattern"
              className="font-mono"
              placeholder={patternPlaceholder}
              value={pattern}
              onChange={(e) => {
                setPattern(e.target.value);
                clearPreview();
              }}
            />
          </Field>

          <Field id="scope-rule-note" label={t("scope.add.note")}>
            <TextInput
              id="scope-rule-note"
              placeholder={t("scope.add.notePlaceholder")}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </Field>

          <div className="space-y-2 rounded-md border bg-sunken p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-muted-foreground">{t("scope.add.previewTitle")}</span>
              <Button size="sm" variant="outline" disabled={!canPreview || loading} onClick={() => void runPreview()}>
                {loading ? t("scope.add.previewing") : t("scope.add.preview")}
              </Button>
            </div>
            {activePreview ? (
              <div className="space-y-1.5 text-xs">
                <p>{t("scope.add.previewGained", { count: activePreview.gained.length, dcs: dcCount })}</p>
                <p>{t("scope.add.previewLost", { count: activePreview.lost.length })}</p>
                {activePreview.sessions > 0 ? (
                  <Notice tone="warning">{t("scope.add.previewSessions", { count: activePreview.sessions })}</Notice>
                ) : null}
                {previewRisks.length > 0 ? (
                  <ul className="list-disc space-y-0.5 pl-4 text-muted-foreground">
                    {previewRisks.map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                ) : null}
              </div>
            ) : null}
          </div>

          {err ? <ErrorState error={err} title={t("common.opFailed")} /> : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" disabled={loading} onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button disabled={!canPreview || loading} onClick={() => void handleContinue()}>
            {t("scope.add.continue")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/**
 * 新增范围规则对话框（docs/plans/P3-4-device-scope.md §5.2）：
 * 校验与影响预览全部由后端 AccessService.PreviewScope 计算，前端不自己做范围匹配。
 * 只读模式下禁选「允许」，默认切到「排除」并给出说明。
 */
export function AddScopeRuleDialog({ open, ...rest }: AddScopeRuleDialogProps) {
  if (!open) return null;
  return <AddScopeRuleForm {...rest} />;
}
