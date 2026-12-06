import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, Settings2, ShieldCheck, Unplug } from "lucide-react";
import { useEffect, useId, useMemo, useState } from "react";
import { Link, useInRouterContext, useSearchParams } from "react-router";
import { AuthorizationBadge, OnlineStatusDot, RemoteSessionStateBadge } from "@/components/AssetStatus";
import { DeviceConnDialog } from "@/components/DeviceConnDialog";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { RemoteWorkspace } from "@/components/RemoteWorkspace";
import { ScopePlanDialog } from "@/components/ScopePlanDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, Select } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { useAccessState } from "@/lib/access";
import { toAppError, type AppError } from "@/lib/errors";
import { formatDurationSince, isActiveRemoteSession } from "@/lib/remoteStatus";
import { formatIpSourceMeta, scopeVerdictSummary } from "@/lib/scopeError";
import {
  AssetService,
  CredentialService,
  DeviceConnService,
  events,
  RemoteService,
  type AssetListRequest,
  type DeviceConnDTO,
  type RemoteStatusDTO,
  type ScopePlan,
} from "@/mygo";

/** 设备列表取项目内全部未从目录删除的设备（含目录同步与手工录入）；能否远程操作由后端授权检查决定。 */
const DEVICE_LIST: AssetListRequest = {
  filter: {
    query: "",
    domainId: "",
    noDomain: false,
    ou: "",
    os: "",
    tag: "",
    favoriteOnly: false,
    source: "",
    dirState: "",
    online: "",
    authorization: "",
    group: null,
  },
  sort: "hostname",
  desc: false,
  offset: 0,
  limit: 200,
};

function RouterRemoteManagement() {
  const [searchParams] = useSearchParams();
  return <RemoteManagementInner inRouter initialAssetId={searchParams.get("assetId") ?? ""} />;
}

export function RemoteManagement() {
  return useInRouterContext() ? <RouterRemoteManagement /> : <RemoteManagementInner inRouter={false} initialAssetId="" />;
}

function RemoteManagementInner({ inRouter, initialAssetId }: { inRouter: boolean; initialAssetId: string }) {
  const { t, lang } = useI18n();
  const qc = useQueryClient();
  const roReasonId = useId();
  const unauthReasonId = useId();
  const accessState = useAccessState();
  const readOnly = accessState.data?.readOnly ?? true;

  const assets = useQuery({ queryKey: ["remote", "assets"], queryFn: () => AssetService.list(DEVICE_LIST) });
  const creds = useQuery({ queryKey: ["credentials"], queryFn: () => CredentialService.list() });
  const sessions = useQuery({ queryKey: ["remote", "sessions"], queryFn: () => RemoteService.sessions() });

  const [assetId, setAssetId] = useState(initialAssetId);
  const [pickedCred, setPickedCred] = useState("");
  const [connDialogOpen, setConnDialogOpen] = useState(false);
  const [authPlan, setAuthPlan] = useState<{ plan: ScopePlan; authorized: boolean } | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<AppError | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const visibleAssets = useMemo(
    () => (assets.data?.items ?? []).filter((a) => a.directory?.state !== "deleted"),
    [assets.data],
  );
  const authorizedAssets = useMemo(
    () => visibleAssets.filter((a) => a.authorization === "authorized"),
    [visibleAssets],
  );
  const assetById = useMemo(() => {
    const m = new Map<string, (typeof visibleAssets)[number]>();
    for (const a of visibleAssets) m.set(a.id, a);
    return m;
  }, [visibleAssets]);
  const credById = useMemo(() => {
    const m = new Map<string, string>();
    for (const c of creds.data ?? []) m.set(c.id, `${c.name} (${c.username})`);
    return m;
  }, [creds.data]);

  // 会话持续时间时钟：仅当存在活动会话时刷新。
  const [nowMs, setNowMs] = useState(() => Date.now());
  const allSessions = useMemo(() => sessions.data ?? [], [sessions.data]);
  const hasAnyActive = useMemo(() => allSessions.some(isActiveRemoteSession), [allSessions]);

  useEffect(() => {
    if (!hasAnyActive) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 10_000);
    return () => window.clearInterval(timer);
  }, [hasAnyActive]);

  const conn = useQuery({
    queryKey: ["remote", "conn", assetId],
    queryFn: () => DeviceConnService.get(assetId),
    enabled: assetId !== "",
  });
  const scopeQ = useQuery({
    queryKey: ["asset", "scope", assetId],
    queryFn: () => AssetService.scope(assetId),
    enabled: assetId !== "",
  });
  // 只信任与当前所选设备一致的结果，避免切换设备时短暂显示上一台的状态。
  const cfg: DeviceConnDTO | undefined = conn.data?.assetId === assetId ? conn.data : undefined;
  const configured = cfg?.configured === true;
  const isWinrm = configured && cfg?.protocol === "winrm";
  // 没有手选凭据时用设备的默认凭据；两者都没有则由后端以 remote.credential_required 拒绝。
  const credentialId = pickedCred !== "" ? pickedCred : (cfg?.defaultCredentialId ?? "");
  const selectedAsset = assetById.get(assetId);
  const hostname = selectedAsset?.hostname ?? assetId;
  const verdict = scopeQ.data;
  const isAuthorized = verdict ? verdict.authorized : selectedAsset?.authorization === "authorized";
  const isExcluded = verdict?.excluded === true;
  const activeSessions = allSessions.filter((s) => s.assetId === assetId && isActiveRemoteSession(s));
  const ipMeta = selectedAsset ? formatIpSourceMeta(t, lang, selectedAsset.ip ?? "", selectedAsset.fieldSources?.ip) : null;

  // 订阅后端远程会话状态事件：撤销授权或断开连接后，立即刷新会话与设备授权态。
  useEffect(() => {
    const off = events.remoteStatus.on((st: RemoteStatusDTO) => {
      void qc.invalidateQueries({ queryKey: ["remote", "sessions"] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
      if (st.state === "disconnected") {
        void qc.invalidateQueries({ queryKey: ["remote", "assets"] });
        if (st.assetId === assetId) {
          void qc.invalidateQueries({ queryKey: ["asset", "scope", assetId] });
          if (st.reason) {
            setStatusNotice(t("rm.sessions.disconnected", { reason: st.reason }));
          }
        }
      }
    });
    return () => off();
  }, [qc, assetId, t]);

  async function startAuthToggle(authorize: boolean) {
    if (assetId === "" || authBusy) return;
    setAuthBusy(true);
    setAuthError(null);
    setStatusNotice(null);
    try {
      const plan = await AssetService.authorizePreview(assetId, authorize);
      setAuthPlan({ plan, authorized: authorize });
    } catch (e) {
      setAuthError(toAppError(e));
    } finally {
      setAuthBusy(false);
    }
  }

  const disconnectAll = useMutation({
    mutationFn: () => RemoteService.disconnect(assetId, ""),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["remote", "sessions"] });
      await qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setAuthError(toAppError(e)),
  });

  const disconnectOne = useMutation({
    mutationFn: ({ targetAssetId, targetCredId }: { targetAssetId: string; targetCredId: string }) =>
      RemoteService.disconnect(targetAssetId, targetCredId),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["remote", "sessions"] });
      await qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setAuthError(toAppError(e)),
  });

  function pickDevice(id: string) {
    setAssetId(id);
    setPickedCred("");
    setAuthPlan(null);
    setAuthError(null);
    setStatusNotice(null);
  }

  return (
    <div className="mx-auto max-w-5xl space-y-4">
      <div className="space-y-1">
        <h1 className="text-xl font-semibold">{t("rm.title")}</h1>
        <p className="text-sm text-muted-foreground">{t("rm.lead")}</p>
      </div>

      {assets.isError ? <ErrorState error={toAppError(assets.error)} /> : null}

      {/* 会话总览卡片：覆盖所有已授权设备的连接状态机、协议、凭据名、持续时间与快速断开 */}
      <Card>
        <CardHeader>
          <CardTitle>{t("rm.sessions.overviewTitle")}</CardTitle>
          <CardDescription>{t("rm.sessions.overviewLead")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {sessions.isError ? <ErrorState error={toAppError(sessions.error)} /> : null}
          {allSessions.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("rm.sessions.empty")}</p>
          ) : (
            <div className="overflow-x-auto rounded-md border">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b bg-sunken text-xs font-medium text-muted-foreground">
                    <th className="px-2.5 py-1.5 whitespace-nowrap">{t("rm.sessions.col.device")}</th>
                    <th className="px-2.5 py-1.5 whitespace-nowrap">{t("rm.sessions.col.protocol")}</th>
                    <th className="px-2.5 py-1.5 whitespace-nowrap">{t("rm.sessions.col.credential")}</th>
                    <th className="px-2.5 py-1.5 whitespace-nowrap">{t("rm.sessions.col.state")}</th>
                    <th className="px-2.5 py-1.5 whitespace-nowrap">{t("rm.sessions.col.duration")}</th>
                    <th className="px-2.5 py-1.5 text-right whitespace-nowrap">{t("rm.sessions.col.actions")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {allSessions.map((s) => {
                    const host = assetById.get(s.assetId)?.hostname ?? s.assetId;
                    const credName = credById.get(s.credentialId) ?? s.credentialId;
                    const activeSession = isActiveRemoteSession(s);
                    return (
                      <tr
                        key={`${s.assetId}:${s.credentialId}:${s.protocol}:${s.generation}`}
                        className={s.assetId === assetId ? "bg-selection" : "hover:bg-accent"}
                      >
                        <td className="px-2.5 py-1.5 whitespace-nowrap">
                          <div className="flex items-center gap-2">
                            <span className="selectable font-mono font-medium">{host}</span>
                            {inRouter ? (
                              <Link
                                to={`/computers/${encodeURIComponent(s.assetId)}`}
                                className="text-xs text-link hover:underline"
                                aria-label={`${t("rm.viewDetail")} ${host}`}
                              >
                                <ExternalLink className="size-3.5" />
                              </Link>
                            ) : null}
                          </div>
                        </td>
                        <td className="px-2.5 py-1.5 whitespace-nowrap">
                          <Badge variant="outline">{s.protocol.toUpperCase()}</Badge>
                        </td>
                        <td className="selectable px-2.5 py-1.5 text-xs">{credName}</td>
                        <td className="px-2.5 py-1.5">
                          <div className="flex flex-col gap-0.5">
                            <RemoteSessionStateBadge state={s.state} />
                            {s.reason || s.code ? (
                              <span className="text-2xs text-muted-foreground">
                                {[s.reason, s.code].filter(Boolean).join(" · ")}
                              </span>
                            ) : null}
                          </div>
                        </td>
                        <td className="px-2.5 py-1.5 whitespace-nowrap text-xs tabular-nums text-muted-foreground">
                          {formatDurationSince(s.at, nowMs, t)}
                        </td>
                        <td className="px-2.5 py-1.5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => {
                                pickDevice(s.assetId);
                                if (s.credentialId) setPickedCred(s.credentialId);
                              }}
                            >
                              {t("rm.sessions.focus")}
                            </Button>
                            {activeSession ? (
                              <Button
                                size="sm"
                                variant="ghost"
                                disabled={disconnectOne.isPending}
                                onClick={() =>
                                  disconnectOne.mutate({
                                    targetAssetId: s.assetId,
                                    targetCredId: s.credentialId,
                                  })
                                }
                              >
                                <Unplug />
                                {t("rm.sessions.disconnectOne")}
                              </Button>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* 已授权设备快速选择 */}
          <div className="space-y-1.5 border-t pt-2.5">
            <h3 className="text-xs font-medium text-muted-foreground">{t("rm.quickConnect.title")}</h3>
            {authorizedAssets.length === 0 ? (
              <p className="text-xs text-muted-foreground">{t("rm.quickConnect.empty")}</p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {authorizedAssets.slice(0, 12).map((a) => (
                  <Button
                    key={a.id}
                    size="sm"
                    variant={a.id === assetId ? "default" : "outline"}
                    onClick={() => pickDevice(a.id)}
                  >
                    <ShieldCheck />
                    <span className="font-mono">{a.hostname}</span>
                  </Button>
                ))}
              </div>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex-row items-center justify-between space-y-0">
          <CardTitle>{t("rm.target")}</CardTitle>
          {assetId !== "" && inRouter ? (
            <Link
              to={`/computers/${encodeURIComponent(assetId)}`}
              className="inline-flex items-center gap-1 text-xs text-link underline-offset-4 hover:underline"
            >
              <ExternalLink className="size-3.5" />
              {t("rm.viewDetail")}
            </Link>
          ) : null}
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-2 gap-4">
            <Field id="rm-device" label={t("rm.device")}>
              <Select id="rm-device" value={assetId} onChange={(e) => pickDevice(e.target.value)}>
                <option value="">{t("rm.device.placeholder")}</option>
                {visibleAssets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname}
                    {a.ip ? ` (${a.ip})` : ""}
                  </option>
                ))}
              </Select>
            </Field>
            <Field id="rm-cred" label={t("rm.credential")}>
              <Select
                id="rm-cred"
                value={credentialId}
                disabled={assetId === ""}
                onChange={(e) => setPickedCred(e.target.value)}
              >
                <option value="">{t("rm.credential.placeholder")}</option>
                {(creds.data ?? []).map((c) => (
                  <option key={c.id} value={c.id}>
                    {`${c.name} (${c.username})`}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          {creds.isError ? <ErrorState error={toAppError(creds.error)} /> : null}
          {assets.data && visibleAssets.length === 0 ? <Notice>{t("rm.noDevices")}</Notice> : null}
          {creds.data?.length === 0 ? <Notice>{t("rm.noCredentials")}</Notice> : null}
          {assetId !== "" && selectedAsset ? (
            <div className="space-y-2 rounded-md border bg-sunken p-3 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-medium text-muted-foreground">{t("rm.auth.status")}</span>
                  <AuthorizationBadge authorized={isAuthorized} excluded={isExcluded} />
                  <OnlineStatusDot asset={selectedAsset} />
                  {configured && cfg ? (
                    <Badge variant="outline">
                      {t("rm.conn.summary", {
                        protocol: cfg.protocol.toUpperCase(),
                        port: cfg.port || (cfg.protocol === "ssh" ? 22 : cfg.https ? 5986 : 5985),
                      })}
                    </Badge>
                  ) : null}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {isAuthorized ? (
                    <Button
                      size="sm"
                      variant="destructive-outline"
                      disabled={authBusy}
                      onClick={() => void startAuthToggle(false)}
                    >
                      {t("rm.auth.revoke")}
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={readOnly || authBusy}
                      aria-describedby={readOnly ? roReasonId : undefined}
                      onClick={() => void startAuthToggle(true)}
                    >
                      {t("rm.auth.authorize")}
                    </Button>
                  )}
                  <Button size="sm" variant="outline" onClick={() => setConnDialogOpen(true)}>
                    <Settings2 />
                    {configured ? t("rm.conn.edit") : t("rm.conn.configure")}
                  </Button>
                </div>
              </div>
              {verdict ? <p className="text-xs text-muted-foreground">{scopeVerdictSummary(t, verdict)}</p> : null}
              {ipMeta ? <p className="selectable font-mono text-xs text-muted-foreground">{ipMeta}</p> : null}
              {!isAuthorized && readOnly ? (
                <p id={roReasonId} className="text-xs text-muted-foreground">
                  {t("scope.readOnlyHint")}
                </p>
              ) : null}
              {!isAuthorized ? (
                <p id={unauthReasonId} className="text-xs text-danger">
                  {t("rm.unauthorizedDisabled")}
                </p>
              ) : null}
              {activeSessions.length > 0 ? (
                <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-2 text-xs">
                  <span className="text-muted-foreground">
                    {t("rm.sessions.active", { count: activeSessions.length })}
                  </span>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={disconnectAll.isPending}
                    onClick={() => disconnectAll.mutate()}
                  >
                    <Unplug />
                    {t("rm.sessions.disconnect")}
                  </Button>
                </div>
              ) : null}
            </div>
          ) : null}
          {statusNotice ? <Notice>{statusNotice}</Notice> : null}
          {authError ? <ErrorState error={authError} title={t("common.opFailed")} /> : null}
          {conn.isError ? <ErrorState error={toAppError(conn.error)} /> : null}
          {assetId !== "" && conn.isSuccess && !configured ? <Notice tone="warning">{t("rm.notConfigured")}</Notice> : null}
          {isWinrm ? <Notice>{t("rm.winrmNote")}</Notice> : null}
        </CardContent>
      </Card>

      {assetId !== "" ? (
        <RemoteWorkspace
          assetId={assetId}
          hostname={hostname}
          credentialId={credentialId}
          conn={cfg}
          isAuthorized={isAuthorized}
          unauthorizedReasonId={!isAuthorized ? unauthReasonId : undefined}
        />
      ) : null}

      <ScopePlanDialog
        plan={authPlan?.plan ?? null}
        readOnly={readOnly}
        onClose={() => setAuthPlan(null)}
        onRefresh={async () => {
          if (!authPlan || assetId === "") return;
          const fresh = await AssetService.authorizePreview(assetId, authPlan.authorized);
          setAuthPlan((cur) => (cur ? { ...cur, plan: fresh } : null));
        }}
        onSubmit={async (plan) => {
          if (!authPlan || assetId === "") return;
          await AssetService.setAuthorized(assetId, authPlan.authorized, plan.digest);
          setAuthPlan(null);
          setStatusNotice(
            !plan.relax && plan.sessions > 0
              ? t("scope.updatedClosed", { count: plan.sessions })
              : t("scope.updated"),
          );
          await Promise.all([
            qc.invalidateQueries({ queryKey: ["remote", "assets"] }),
            qc.invalidateQueries({ queryKey: ["asset", "scope", assetId] }),
            qc.invalidateQueries({ queryKey: ["access", "scopes"] }),
            qc.invalidateQueries({ queryKey: ["remote", "sessions"] }),
            qc.invalidateQueries({ queryKey: ["overview"] }),
          ]);
        }}
      />

      {assetId !== "" ? (
        <DeviceConnDialog
          open={connDialogOpen}
          assetId={assetId}
          hostname={hostname}
          current={cfg}
          credentials={creds.data ?? []}
          readOnly={readOnly}
          onClose={() => setConnDialogOpen(false)}
          onSaved={async () => {
            setConnDialogOpen(false);
            setStatusNotice(t("devconn.saved"));
            await Promise.all([
              qc.invalidateQueries({ queryKey: ["remote", "conn", assetId] }),
              qc.invalidateQueries({ queryKey: ["remote", "sessions"] }),
            ]);
          }}
          onDeleted={async () => {
            setConnDialogOpen(false);
            setStatusNotice(t("devconn.deleted"));
            await Promise.all([
              qc.invalidateQueries({ queryKey: ["remote", "conn", assetId] }),
              qc.invalidateQueries({ queryKey: ["remote", "sessions"] }),
            ]);
          }}
        />
      ) : null}
    </div>
  );
}
