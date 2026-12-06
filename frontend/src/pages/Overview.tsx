import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { Link, useInRouterContext } from "react-router";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useI18n } from "@/i18n";
import { toAppError } from "@/lib/errors";
import { isActiveRemoteSession } from "@/lib/remoteStatus";
import { AssetService, DomainService, events, RemoteService, SystemService, type Filter } from "@/mygo";

function emptyFilter(): Filter {
  return {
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
  };
}

function countQuery(patch: Partial<Filter>) {
  return AssetService.list({
    filter: { ...emptyFilter(), ...patch },
    sort: "hostname",
    desc: false,
    offset: 0,
    limit: 1,
  }).then((r) => r.total);
}

function Row({ k, v }: { k: string; v: string }) {
  return (
    <div className="flex justify-between gap-4 py-1.5 text-sm">
      <dt className="text-muted-foreground">{k}</dt>
      <dd className="selectable min-w-0 truncate font-mono">{v}</dd>
    </div>
  );
}

export function Overview() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const inRouter = useInRouterContext();
  const info = useQuery({ queryKey: ["system", "info"], queryFn: () => SystemService.info() });
  const health = useQuery({ queryKey: ["system", "health"], queryFn: () => SystemService.health() });
  // 已固定的证书临近到期（30 天）或已过期：在总览提示，换发前先把新公钥加为备用（#60）。查询失败不在这里报错（域页自己会报）。
  const domains = useQuery({ queryKey: ["domains"], queryFn: () => DomainService.list() });

  // 真实资产与会话统计（禁止假数据）：查询失败时在统计区展示错误态，不阻塞应用信息与健康状态卡。
  const stats = useQuery({
    queryKey: ["overview", "stats"],
    queryFn: async () => {
      const [total, authorized, online, offline, sessions] = await Promise.all([
        countQuery({}),
        countQuery({ authorization: "authorized" }),
        countQuery({ online: "online" }),
        countQuery({ online: "offline" }),
        RemoteService.sessions(),
      ]);
      const activeSessions = sessions.filter(isActiveRemoteSession).length;
      const unknown = Math.max(0, total - online - offline);
      return { total, authorized, online, offline, unknown, activeSessions };
    },
  });

  useEffect(() => {
    const refresh = () => void qc.invalidateQueries({ queryKey: ["overview", "stats"] });
    const offProbe = events.assetProbed.on(refresh);
    const offSync = events.assetSync.on((p) => {
      if (p.phase === "done") refresh();
    });
    const offRemote = events.remoteStatus.on(refresh);
    return () => {
      offProbe();
      offSync();
      offRemote();
    };
  }, [qc]);

  const expiring = (domains.data ?? []).flatMap((d) =>
    d.tlsPins
      .filter((p) => p.expiry !== "ok")
      .map((p) => ({ domain: d.name, host: p.host, expiry: p.expiry, date: p.notAfter.slice(0, 10) })),
  );

  return (
    <div className="mx-auto max-w-5xl space-y-4">
      <h1 className="text-xl font-semibold">{t("overview.title")}</h1>

      {/* 资产、在线与远程会话真实统计（目录数与探测数分开展示） */}
      <section aria-label={t("overview.stats.title")} className="space-y-3">
        {stats.isError ? <ErrorState error={toAppError(stats.error)} title={t("overview.stats.failed")} /> : null}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Card>
            <CardContent className="space-y-1 py-3">
              <p className="text-xs text-muted-foreground">{t("overview.stats.assetsTotal")}</p>
              <p className="text-xl font-semibold tabular-nums">
                {stats.data ? stats.data.total : stats.isPending ? "…" : t("common.none")}
              </p>
              <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                <span>{t("overview.stats.assetsSub")}</span>
                {inRouter ? (
                  <Link to="/computers" className="text-link underline-offset-4 hover:underline">
                    {t("overview.stats.openComputers")}
                  </Link>
                ) : null}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="space-y-1 py-3">
              <p className="text-xs text-muted-foreground">{t("overview.stats.authorized")}</p>
              <p className="text-xl font-semibold tabular-nums">
                {stats.data ? stats.data.authorized : stats.isPending ? "…" : t("common.none")}
              </p>
              <p className="text-xs text-muted-foreground">{t("overview.stats.authorizedSub")}</p>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="space-y-1 py-3">
              <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <span className="inline-block size-2 rounded-full bg-success" aria-hidden="true" />
                {t("overview.stats.online")}
              </p>
              <p className="text-xl font-semibold tabular-nums">
                {stats.data ? stats.data.online : stats.isPending ? "…" : t("common.none")}
              </p>
              <p className="text-xs tabular-nums text-muted-foreground">
                {stats.data
                  ? t("overview.stats.onlineSub", {
                      offline: stats.data.offline,
                      unknown: stats.data.unknown,
                    })
                  : t("common.none")}
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="space-y-1 py-3">
              <p className="text-xs text-muted-foreground">{t("overview.stats.sessions")}</p>
              <p className="text-xl font-semibold tabular-nums">
                {stats.data ? stats.data.activeSessions : stats.isPending ? "…" : t("common.none")}
              </p>
              <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                <span className="tabular-nums">
                  {t("overview.stats.sessionsSub", { domains: domains.data?.length ?? 0 })}
                </span>
                {inRouter ? (
                  <Link to="/remote-management" className="text-link underline-offset-4 hover:underline">
                    {t("overview.stats.openRemote")}
                  </Link>
                ) : null}
              </div>
            </CardContent>
          </Card>
        </div>
      </section>

      {info.isError ? <ErrorState error={toAppError(info.error)} title={t("overview.infoFailed")} /> : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("overview.app")}</CardTitle>
        </CardHeader>
        <CardContent>
          {info.data ? (
            <dl className="divide-y">
              <Row k={t("overview.version")} v={info.data.version} />
              <Row k={t("overview.platform")} v={`${info.data.os}/${info.data.arch}`} />
              <Row k={t("overview.build")} v={info.data.dev ? t("overview.build.dev") : t("overview.build.release")} />
              <Row k={t("overview.dataDir")} v={info.data.dataDir} />
              <Row k={t("overview.operator")} v={info.data.operator} />
            </dl>
          ) : (
            <p className="text-sm text-muted-foreground">{info.isPending ? t("common.loading") : t("common.none")}</p>
          )}
        </CardContent>
      </Card>
      {expiring.length > 0 ? (
        <Notice tone="warning">
          <div className="font-medium">{t("pin.expiry.warn")}</div>
          <ul className="mt-1 list-disc pl-4">
            {expiring.map((e) => (
              <li key={`${e.domain}/${e.host}/${e.date}`}>
                {e.domain} · {e.host} · {e.expiry === "expired" ? t("pin.expiry.expired") : t("pin.expiry.soon")} ({e.date})
              </li>
            ))}
          </ul>
        </Notice>
      ) : null}
      {health.isError ? <ErrorState error={toAppError(health.error)} title={t("overview.healthFailed")} /> : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("overview.health")}</CardTitle>
        </CardHeader>
        <CardContent>
          {health.data && health.data.components.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("overview.healthEmpty")}</p>
          ) : null}
          <ul className="space-y-2">
            {health.data?.components.map((c) => (
              <li key={c.name} className="flex items-center justify-between text-sm">
                <span>{c.name}</span>
                <span className="flex items-center gap-2">
                  {c.detail ? <span className="text-muted-foreground">{c.detail}</span> : null}
                  <Badge variant={c.status === "ok" ? "success" : c.status === "degraded" ? "warning" : "destructive"}>
                    {c.status}
                  </Badge>
                </span>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>
    </div>
  );
}
