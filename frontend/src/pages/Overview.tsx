import { useQuery } from "@tanstack/react-query";
import { ErrorState } from "@/components/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useI18n } from "@/i18n";
import { toAppError } from "@/lib/errors";
import { SystemService } from "@/mygo";

function Row({ k, v }: { k: string; v: string }) {
  return (
    <div className="flex justify-between gap-4 py-1.5 text-sm">
      <dt className="text-muted-foreground">{k}</dt>
      <dd className="min-w-0 truncate font-mono">{v}</dd>
    </div>
  );
}

export function Overview() {
  const { t } = useI18n();
  const info = useQuery({ queryKey: ["system", "info"], queryFn: () => SystemService.info() });
  const health = useQuery({ queryKey: ["system", "health"], queryFn: () => SystemService.health() });

  return (
    <div className="mx-auto max-w-3xl space-y-4">
      <h1 className="text-xl font-semibold">{t("overview.title")}</h1>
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
      {health.isError ? <ErrorState error={toAppError(health.error)} title={t("overview.healthFailed")} /> : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("overview.health")}</CardTitle>
        </CardHeader>
        <CardContent>
          {health.data && health.data.components.length === 0 ? <p className="text-sm text-muted-foreground">{t("overview.healthEmpty")}</p> : null}
          <ul className="space-y-2">
            {health.data?.components.map((c) => (
              <li key={c.name} className="flex items-center justify-between text-sm">
                <span>{c.name}</span>
                <span className="flex items-center gap-2">
                  {c.detail ? <span className="text-muted-foreground">{c.detail}</span> : null}
                  <Badge variant={c.status === "ok" ? "success" : c.status === "degraded" ? "warning" : "destructive"}>{c.status}</Badge>
                </span>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>
    </div>
  );
}
