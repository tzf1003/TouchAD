import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Circle, Plus, Trash2, TriangleAlert } from "lucide-react";
import { useId, useState } from "react";
import { AddScopeRuleDialog } from "@/components/AddScopeRuleDialog";
import { ErrorState } from "@/components/ErrorState";
import { ExplicitAssetsDialog } from "@/components/ExplicitAssetsDialog";
import { Notice } from "@/components/Notice";
import { ScopePlanDialog } from "@/components/ScopePlanDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useI18n } from "@/i18n";
import { useAccessState } from "@/lib/access";
import { toAppError, type AppError } from "@/lib/errors";
import { scopeKindLabel } from "@/lib/scopeError";
import { AccessService, AssetService, type ScopeChange, type ScopePlan } from "@/mygo";

interface PendingAction {
  plan: ScopePlan;
  refresh: () => Promise<ScopePlan>;
  submit: (plan: ScopePlan) => Promise<number>;
}

/**
 * 设置 →「项目与范围」（docs/plans/P3-4-device-scope.md §5.1）：
 * 管理域闸门（domain_scopes）、允许/排除范围规则（host_scopes）与按资产显式授权。
 * 放宽方向受只读模式限制并走 Go 侧两级原生确认；收紧方向在只读模式下仍可用（T4）。
 */
export function ScopeSection() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const roReasonId = useId();
  const accessState = useAccessState();
  const readOnly = accessState.data?.readOnly ?? true;

  const scopes = useQuery({
    queryKey: ["access", "scopes"],
    queryFn: () => AccessService.listScopes(),
  });

  const [addOpen, setAddOpen] = useState(false);
  const [explicitOpen, setExplicitOpen] = useState(false);
  const [pending, setPending] = useState<PendingAction | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [previewErr, setPreviewErr] = useState<AppError | null>(null);
  const [feedback, setFeedback] = useState<{ closed: number } | null>(null);

  async function invalidateAfterApply() {
    await Promise.all([
      qc.invalidateQueries({ queryKey: ["access", "scopes"] }),
      qc.invalidateQueries({ queryKey: ["remote", "assets"] }),
      qc.invalidateQueries({ queryKey: ["remote", "sessions"] }),
      qc.invalidateQueries({ queryKey: ["asset", "scope"] }),
    ]);
  }

  async function openScopeChange(change: ScopeChange, submitFn: (plan: ScopePlan) => Promise<number>) {
    setPreviewBusy(true);
    setPreviewErr(null);
    setFeedback(null);
    try {
      const plan = await AccessService.previewScope(change);
      setPending({
        plan,
        refresh: () => AccessService.previewScope(change),
        submit: submitFn,
      });
    } catch (e) {
      setPreviewErr(toAppError(e));
    } finally {
      setPreviewBusy(false);
    }
  }

  function handleRuleProceed(plan: ScopePlan, change: ScopeChange) {
    setAddOpen(false);
    setPreviewErr(null);
    setFeedback(null);
    setPending({
      plan,
      refresh: () => AccessService.previewScope(change),
      submit: async (p) => (await AccessService.addScope(change, p.digest)).closedSessions,
    });
  }

  async function handleAssetToggle(assetId: string, authorize: boolean) {
    setPreviewBusy(true);
    setPreviewErr(null);
    setFeedback(null);
    try {
      const plan = await AssetService.authorizePreview(assetId, authorize);
      setExplicitOpen(false);
      setPending({
        plan,
        refresh: () => AssetService.authorizePreview(assetId, authorize),
        submit: async (p) => {
          await AssetService.setAuthorized(assetId, authorize, p.digest);
          return p.sessions;
        },
      });
    } catch (e) {
      setPreviewErr(toAppError(e));
    } finally {
      setPreviewBusy(false);
    }
  }

  const data = scopes.data;
  const domains = data?.domains ?? [];
  const rules = data?.rules ?? [];
  const explicitAssets = data?.explicitAssets ?? [];
  const explicitAllow = explicitAssets.filter((a) => a.effect === "allow");
  const explicitDeny = explicitAssets.filter((a) => a.effect === "deny");
  const hasZeroOuRule = rules.some((r) => r.kind === "ou" && r.matchedCount === 0);
  const none = t("common.none");

  return (
    <Card id="scope">
      <CardHeader>
        <CardTitle>{t("scope.title")}</CardTitle>
        <CardDescription>{t("scope.lead")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {readOnly ? (
          <Notice>
            <span id={roReasonId}>{t("scope.readOnlyHint")}</span>
          </Notice>
        ) : null}

        {scopes.isError ? <ErrorState error={toAppError(scopes.error)} /> : null}
        {previewErr ? <ErrorState error={previewErr} title={t("common.opFailed")} /> : null}
        {feedback ? (
          <Notice>
            {feedback.closed > 0 ? t("scope.updatedClosed", { count: feedback.closed }) : t("scope.updated")}
          </Notice>
        ) : null}

        {scopes.isPending ? <p className="text-sm text-muted-foreground">{t("common.loading")}</p> : null}

        {data ? (
          <>
            <section className="space-y-2">
              <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
                <span>{t("scope.domains.title")}</span>
                <span>{t("scope.domains.col")}</span>
              </div>
              {domains.length === 0 ? (
                <p className="rounded-md border bg-sunken px-3 py-2 text-sm text-muted-foreground">
                  {t("scope.domains.empty")}
                </p>
              ) : (
                <div className="divide-y rounded-md border">
                  {domains.map((d) => (
                    <div key={d.domainId} className="flex flex-wrap items-center justify-between gap-3 px-3 py-2 text-sm">
                      <div className="min-w-0 space-y-0.5">
                        <div className="selectable font-mono font-medium">{d.domainName}</div>
                        <div className="text-xs tabular-nums text-muted-foreground">
                          {t("scope.domains.counts", { synced: d.syncedCount, authorized: d.authorizedCount })}
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        {d.open ? (
                          <Badge variant="success">
                            <CheckCircle2 />
                            {t("scope.domains.open")}
                          </Badge>
                        ) : (
                          <Badge variant="secondary">
                            <Circle />
                            {t("scope.domains.closed")}
                          </Badge>
                        )}
                        {d.open ? (
                          <Button
                            size="sm"
                            variant="destructive-outline"
                            disabled={previewBusy}
                            onClick={() =>
                              void openScopeChange(
                                { op: "domain_close", domainId: d.domainId },
                                async (p) => (await AccessService.setDomainScope(d.domainId, false, p.digest)).closedSessions,
                              )
                            }
                          >
                            {t("scope.domains.action.close")}
                          </Button>
                        ) : (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={readOnly || previewBusy}
                            aria-describedby={readOnly ? roReasonId : undefined}
                            onClick={() =>
                              void openScopeChange(
                                { op: "domain_open", domainId: d.domainId },
                                async (p) => (await AccessService.setDomainScope(d.domainId, true, p.digest)).closedSessions,
                              )
                            }
                          >
                            {t("scope.domains.action.open")}
                          </Button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
              <p className="text-xs text-muted-foreground">{t("scope.domains.manualNote")}</p>
            </section>

            <section className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h4 className="text-xs font-medium text-muted-foreground">{t("scope.rules.title")}</h4>
                <Button size="sm" variant="outline" disabled={previewBusy} onClick={() => setAddOpen(true)}>
                  <Plus />
                  {t("scope.rules.add")}
                </Button>
              </div>

              {rules.length === 0 && explicitAssets.length === 0 ? (
                <p className="rounded-md border bg-sunken px-3 py-3 text-sm text-muted-foreground">
                  {t("scope.rules.empty")}
                </p>
              ) : (
                <div className="overflow-x-auto rounded-md border">
                  <table className="w-full border-collapse text-left text-sm">
                    <thead>
                      <tr className="border-b bg-sunken text-xs font-medium text-muted-foreground">
                        <th className="px-2.5 py-1.5 whitespace-nowrap">{t("scope.rules.col.effect")}</th>
                        <th className="px-2.5 py-1.5 whitespace-nowrap">{t("scope.rules.col.kind")}</th>
                        <th className="px-2.5 py-1.5">{t("scope.rules.col.pattern")}</th>
                        <th className="px-2.5 py-1.5 whitespace-nowrap">{t("scope.rules.col.domain")}</th>
                        <th className="px-2.5 py-1.5 text-right whitespace-nowrap">{t("scope.rules.col.hits")}</th>
                        <th className="px-2.5 py-1.5 text-right whitespace-nowrap">{t("scope.rules.col.actions")}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y">
                      {rules.map((r) => {
                        const deleteRelaxes = r.effect === "deny";
                        return (
                          <tr key={r.id} className="hover:bg-accent">
                            <td className="px-2.5 py-1.5 whitespace-nowrap">
                              {r.effect === "allow" ? (
                                <Badge variant="success">{t("scope.rules.effect.allow")}</Badge>
                              ) : (
                                <Badge variant="destructive">{t("scope.rules.effect.deny")}</Badge>
                              )}
                            </td>
                            <td className="px-2.5 py-1.5 whitespace-nowrap">{scopeKindLabel(t, r.kind)}</td>
                            <td className="px-2.5 py-1.5">
                              <div className="selectable break-all font-mono text-xs">{r.pattern}</div>
                              {r.note ? <div className="text-xs text-muted-foreground">{r.note}</div> : null}
                            </td>
                            <td className="px-2.5 py-1.5 whitespace-nowrap text-xs text-muted-foreground">
                              {r.domainName || t("scope.rules.allDomains")}
                            </td>
                            <td className="px-2.5 py-1.5 text-right tabular-nums whitespace-nowrap">
                              <span className="inline-flex items-center gap-1">
                                <span>{r.matchedCount}</span>
                                {r.matchedCount === 0 ? (
                                  <TriangleAlert
                                    className="size-3.5 text-warning"
                                    aria-label={t("scope.rules.zeroHitsTitle")}
                                  />
                                ) : null}
                              </span>
                            </td>
                            <td className="px-2.5 py-1.5 text-right whitespace-nowrap">
                              <Button
                                size="sm"
                                variant="ghost"
                                disabled={(deleteRelaxes && readOnly) || previewBusy}
                                aria-describedby={deleteRelaxes && readOnly ? roReasonId : undefined}
                                aria-label={`${t("scope.rules.delete")} ${r.pattern}`}
                                onClick={() =>
                                  void openScopeChange(
                                    { op: "rule_delete", ruleId: r.id },
                                    async (p) => (await AccessService.removeScope(r.id, p.digest)).closedSessions,
                                  )
                                }
                              >
                                <Trash2 />
                                {t("scope.rules.delete")}
                              </Button>
                            </td>
                          </tr>
                        );
                      })}

                      {explicitAllow.length > 0 ? (
                        <tr className="hover:bg-accent">
                          <td className="px-2.5 py-1.5 whitespace-nowrap">
                            <Badge variant="success">{t("scope.rules.effect.allow")}</Badge>
                          </td>
                          <td className="px-2.5 py-1.5 whitespace-nowrap">{t("scope.rules.kind.asset")}</td>
                          <td className="px-2.5 py-1.5">
                            <div className="flex items-center gap-2">
                              <span>{t("scope.rules.assetCount", { count: explicitAllow.length })}</span>
                              <Button size="sm" variant="outline" onClick={() => setExplicitOpen(true)}>
                                {t("scope.rules.view")}
                              </Button>
                            </div>
                          </td>
                          <td className="px-2.5 py-1.5 text-xs text-muted-foreground">{none}</td>
                          <td className="px-2.5 py-1.5 text-right tabular-nums">{explicitAllow.length}</td>
                          <td className="px-2.5 py-1.5" />
                        </tr>
                      ) : null}

                      {explicitDeny.length > 0 ? (
                        <tr className="hover:bg-accent">
                          <td className="px-2.5 py-1.5 whitespace-nowrap">
                            <Badge variant="destructive">{t("scope.rules.effect.deny")}</Badge>
                          </td>
                          <td className="px-2.5 py-1.5 whitespace-nowrap">{t("scope.rules.kind.asset")}</td>
                          <td className="px-2.5 py-1.5">
                            <div className="flex items-center gap-2">
                              <span>{t("scope.rules.assetCount", { count: explicitDeny.length })}</span>
                              <Button size="sm" variant="outline" onClick={() => setExplicitOpen(true)}>
                                {t("scope.rules.view")}
                              </Button>
                            </div>
                          </td>
                          <td className="px-2.5 py-1.5 text-xs text-muted-foreground">{none}</td>
                          <td className="px-2.5 py-1.5 text-right tabular-nums">{explicitDeny.length}</td>
                          <td className="px-2.5 py-1.5" />
                        </tr>
                      ) : null}
                    </tbody>
                  </table>
                </div>
              )}

              {hasZeroOuRule ? <Notice tone="warning">{t("scope.rules.zeroOuWarning")}</Notice> : null}
            </section>
          </>
        ) : null}
      </CardContent>

      <AddScopeRuleDialog
        open={addOpen}
        readOnly={readOnly}
        domains={domains}
        onClose={() => setAddOpen(false)}
        onProceed={handleRuleProceed}
      />

      <ExplicitAssetsDialog
        open={explicitOpen}
        assets={explicitAssets}
        readOnly={readOnly}
        onClose={() => setExplicitOpen(false)}
        onToggle={(id, auth) => void handleAssetToggle(id, auth)}
      />

      <ScopePlanDialog
        plan={pending?.plan ?? null}
        readOnly={readOnly}
        onClose={() => setPending(null)}
        onRefresh={async () => {
          if (!pending) return;
          const fresh = await pending.refresh();
          setPending((cur) => (cur ? { ...cur, plan: fresh } : null));
        }}
        onSubmit={async (plan) => {
          if (!pending) return;
          const closed = await pending.submit(plan);
          setPending(null);
          setFeedback({ closed });
          await invalidateAfterApply();
        }}
      />
    </Card>
  );
}
