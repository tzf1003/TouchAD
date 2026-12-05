import { RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { VirtualList } from "@/components/VirtualList";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { TextInput } from "@/components/ui/field";
import { useI18n, type Translate } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import type { ScopeDevice, ScopePlan } from "@/mygo";

export interface ScopePlanDialogProps {
  plan: ScopePlan | null;
  readOnly: boolean;
  onClose: () => void;
  /** 提交该计划；调用方按 plan.change 调用对应的 AccessService / AssetService 方法。 */
  onSubmit: (plan: ScopePlan) => Promise<void>;
  /** 预览过期（asset.scope_stale）时重新调用 PreviewScope / AuthorizePreview 刷新计划。 */
  onRefresh: () => Promise<void>;
}

function describeBasis(t: Translate, plan: ScopePlan): string {
  const c = plan.change;
  const effect = c.effect === "deny" ? t("scope.rules.effect.deny") : t("scope.rules.effect.allow");
  switch (c.op) {
    case "domain_open":
      return t("scope.plan.basis.domainOpen", { domain: plan.domainName || c.domainId || "" });
    case "domain_close":
      return t("scope.plan.basis.domainClose", { domain: plan.domainName || c.domainId || "" });
    case "rule_add":
      return t("scope.plan.basis.ruleAdd", { effect, pattern: c.pattern || "" });
    case "rule_delete":
      return t("scope.plan.basis.ruleDelete", { effect, pattern: c.pattern || "" });
    case "asset_set":
      return c.authorized ? t("scope.plan.basis.assetAuthorize") : t("scope.plan.basis.assetRevoke");
    case "asset_batch_set":
      return c.authorized
        ? t("scope.plan.basis.assetBatchAuthorize", { count: c.assetIds?.length ?? 0 })
        : t("scope.plan.basis.assetBatchRevoke", { count: c.assetIds?.length ?? 0 });
    default:
      return c.op;
  }
}

function DeviceRow({ device, relax }: { device: ScopeDevice; relax: boolean }) {
  const { t } = useI18n();
  const none = t("common.none");
  const ouOrDomain = device.ou || device.domain || none;
  return (
    <div className="grid h-full grid-cols-[minmax(8rem,1.1fr)_minmax(8rem,1.4fr)_minmax(6.5rem,0.9fr)_minmax(6rem,1fr)] items-center gap-2 border-b px-2 text-xs">
      <span className="selectable truncate font-mono text-foreground" title={device.hostname}>
        {device.hostname}
      </span>
      <span className="selectable truncate text-muted-foreground" title={ouOrDomain}>
        {ouOrDomain}
      </span>
      <span className="selectable truncate font-mono text-muted-foreground" title={device.ip || none}>
        {device.ip || none}
      </span>
      <div className="flex min-w-0 items-center gap-1 overflow-hidden">
        {device.isDc ? <Badge variant="warning">{t("scope.plan.tag.dc")}</Badge> : null}
        {device.source === "ldap" && !device.enabled ? <Badge variant="secondary">{t("scope.plan.tag.disabled")}</Badge> : null}
        {device.source === "manual" ? <Badge variant="outline">{t("scope.plan.tag.manual")}</Badge> : null}
        {relax && device.via === "project_rule" ? <Badge variant="info">{t("scope.plan.tag.projectRule")}</Badge> : null}
        {!relax && device.reason ? (
          <span className="truncate text-muted-foreground" title={device.reason}>
            {device.reason}
          </span>
        ) : null}
      </div>
    </div>
  );
}

function ScopePlanDialogInner({
  plan,
  readOnly,
  onClose,
  onSubmit,
  onRefresh,
}: Omit<ScopePlanDialogProps, "plan"> & { plan: ScopePlan }) {
  const { t, lang } = useI18n();
  const roReasonId = useId();
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [stale, setStale] = useState(false);
  const [declined, setDeclined] = useState(false);
  const [err, setErr] = useState<AppError | null>(null);

  const devices = useMemo(() => (plan.relax ? plan.gained : plan.lost), [plan]);
  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return devices;
    return devices.filter(
      (d) =>
        d.hostname.toLowerCase().includes(q) ||
        d.ou.toLowerCase().includes(q) ||
        d.domain.toLowerCase().includes(q) ||
        d.ip.toLowerCase().includes(q),
    );
  }, [devices, filter]);

  const risks = lang === "en" ? plan.risksEn : plan.risks;
  const projectRuleCount = plan.relax ? plan.gained.filter((d) => d.via === "project_rule").length : 0;
  const blocked = Boolean(plan.blocked);
  const blockedByReadOnly = plan.relax && readOnly;
  const canSubmit = !busy && !refreshing && !stale && !blocked && !blockedByReadOnly;

  const title = plan.relax
    ? plan.gained.length > 0
      ? t("scope.plan.title.authorize", { count: plan.gained.length })
      : t("scope.plan.title.authorizeNone")
    : plan.lost.length > 0
      ? t("scope.plan.title.revoke", { count: plan.lost.length })
      : t("scope.plan.title.revokeNone");
  const basis = t("scope.plan.basis", { basis: describeBasis(t, plan) });

  async function submit() {
    if (!canSubmit) return;
    setBusy(true);
    setErr(null);
    setDeclined(false);
    setStale(false);
    try {
      await onSubmit(plan);
    } catch (e) {
      const appErr = toAppError(e);
      if (appErr.code === "access.confirm_declined") {
        setDeclined(true);
      } else if (appErr.code === "asset.scope_stale") {
        setStale(true);
      } else {
        setErr(appErr);
      }
    } finally {
      setBusy(false);
    }
  }

  async function refresh() {
    setRefreshing(true);
    setErr(null);
    setDeclined(false);
    try {
      await onRefresh();
      setStale(false);
    } catch (e) {
      setErr(toAppError(e));
    } finally {
      setRefreshing(false);
    }
  }

  const body = (
    <DialogBody className="space-y-3">
      {plan.relax ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-sunken px-2.5 py-1.5 text-xs">
          <span className="selectable font-mono text-foreground" title={plan.digest}>
            {t("scope.plan.digest", { digest: `${plan.digest.slice(0, 12)}…` })}
          </span>
          <span className="text-muted-foreground">{t("scope.plan.digestHint")}</span>
        </div>
      ) : null}

      {blocked ? (
        <Notice tone="warning">
          <p className="font-medium">{t("scope.plan.blockedTitle")}</p>
          <p>{plan.blocked}</p>
        </Notice>
      ) : null}

      {blockedByReadOnly ? (
        <Notice tone="warning">
          <span id={roReasonId}>{t("scope.readOnlyHint")}</span>
        </Notice>
      ) : null}

      {plan.relax && plan.change.op === "domain_open" && projectRuleCount > 0 ? (
        <Notice tone="warning">{t("scope.plan.projectRuleNotice", { count: projectRuleCount })}</Notice>
      ) : null}

      {plan.relax && risks.length > 0 ? (
        <Notice tone="warning">
          <ul className="list-disc space-y-0.5 pl-4">
            {risks.map((r, idx) => (
              <li key={idx}>{r}</li>
            ))}
          </ul>
        </Notice>
      ) : null}

      {!plan.relax && plan.sessions > 0 ? (
        <Notice tone="warning">{t("scope.plan.sessionsWarning", { count: plan.sessions })}</Notice>
      ) : null}

      {!plan.relax && plan.willDeny ? <Notice>{t("scope.plan.willDenyNote")}</Notice> : null}

      {devices.length === 0 ? (
        <p className="rounded-md border bg-sunken px-3 py-2 text-xs text-muted-foreground">{t("scope.plan.noDevices")}</p>
      ) : (
        <div className="space-y-2">
          {devices.length > 6 ? (
            <TextInput
              aria-label={t("scope.plan.filterPlaceholder")}
              placeholder={t("scope.plan.filterPlaceholder")}
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          ) : null}
          <div className="overflow-hidden rounded-md border">
            <div className="grid grid-cols-[minmax(8rem,1.1fr)_minmax(8rem,1.4fr)_minmax(6.5rem,0.9fr)_minmax(6rem,1fr)] gap-2 border-b bg-sunken px-2 py-1 text-xs font-medium text-muted-foreground">
              <span>{t("scope.plan.col.hostname")}</span>
              <span>{t("scope.plan.col.ou")}</span>
              <span>{t("scope.plan.col.ip")}</span>
              <span>{t("scope.plan.col.remark")}</span>
            </div>
            {filtered.length === 0 ? (
              <p className="px-3 py-4 text-center text-xs text-muted-foreground">{t("scope.plan.noFiltered")}</p>
            ) : (
              <VirtualList
                items={filtered}
                rowHeight={30}
                className="h-52"
                label={title}
                render={(d) => <DeviceRow device={d} relax={plan.relax} />}
              />
            )}
          </div>
        </div>
      )}

      {plan.relax ? <p className="text-xs text-muted-foreground">{t("scope.plan.nativeConfirmNote")}</p> : null}

      {stale ? (
        <Notice tone="warning">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>{t("scope.plan.stale")}</span>
            <Button size="sm" variant="outline" disabled={refreshing} onClick={() => void refresh()}>
              <RefreshCw />
              {t("scope.plan.refresh")}
            </Button>
          </div>
        </Notice>
      ) : null}

      {declined ? <Notice>{t("err.access.confirm_declined")}</Notice> : null}
      {err ? <ErrorState error={err} title={t("common.opFailed")} /> : null}
    </DialogBody>
  );

  // 收紧方向不弹系统框，走页内 AlertDialog（点遮罩不关闭、初始焦点落在取消）。
  if (!plan.relax) {
    return (
      <AlertDialog open onOpenChange={(o) => (!o && !busy ? onClose() : undefined)}>
        <AlertDialogContent className="max-w-2xl">
          <DialogHeader>
            <AlertDialogTitle className="flex items-center gap-2">
              <ShieldAlert className="size-4 text-danger" />
              {title}
            </AlertDialogTitle>
            <AlertDialogDescription>{basis}</AlertDialogDescription>
          </DialogHeader>
          {body}
          <DialogFooter>
            <AlertDialogCancel asChild>
              <Button variant="outline" disabled={busy} onClick={onClose}>
                {t("common.cancel")}
              </Button>
            </AlertDialogCancel>
            <Button variant="destructive" disabled={!canSubmit} onClick={() => void submit()}>
              {busy ? t("scope.plan.submitting") : t("scope.plan.submitRevoke")}
            </Button>
          </DialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    );
  }

  return (
    <Dialog open onOpenChange={(o) => (!o && !busy ? onClose() : undefined)}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-link" />
            {title}
          </DialogTitle>
          <DialogDescription>{basis}</DialogDescription>
        </DialogHeader>
        {body}
        <DialogFooter>
          <Button variant="outline" autoFocus disabled={busy} onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button
            disabled={!canSubmit}
            aria-describedby={blockedByReadOnly ? roReasonId : undefined}
            onClick={() => void submit()}
          >
            {busy ? t("scope.plan.submitting") : t("scope.plan.submitAuthorize")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/**
 * 可复用的授权/撤销确认对话框（docs/plans/P3-4-device-scope.md §5.3）：
 * - 放宽方向（plan.relax = true，asset.authorize）：展示完整受影响清单与摘要，点击提交后由 Go 侧 Guard 弹两级系统原生确认框；
 *   只读模式下禁用提交，并经 aria-describedby 给出原因。
 * - 收紧方向（plan.relax = false，asset.deauthorize）：使用 AlertDialog 做页内确认（初始焦点落在取消），展示将断开的会话数；
 *   只读模式下仍允许执行（T4）。
 * - 发生 asset.scope_stale 时停留在原处，提供「重新预览」刷新摘要（key 随 digest 变化自动重置状态）。
 */
export function ScopePlanDialog({ plan, ...rest }: ScopePlanDialogProps) {
  if (!plan) return null;
  return <ScopePlanDialogInner key={plan.digest} plan={plan} {...rest} />;
}
