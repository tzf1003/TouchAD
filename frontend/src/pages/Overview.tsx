import { useQuery } from "@tanstack/react-query";
import { ErrorState } from "@/components/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
  const info = useQuery({ queryKey: ["system", "info"], queryFn: () => SystemService.info() });
  const health = useQuery({ queryKey: ["system", "health"], queryFn: () => SystemService.health() });

  return (
    <div className="mx-auto max-w-3xl space-y-4">
      <h1 className="text-xl font-semibold">Overview</h1>
      {info.isError ? <ErrorState error={toAppError(info.error)} title="无法读取应用信息" /> : null}
      <Card>
        <CardHeader>
          <CardTitle>应用</CardTitle>
        </CardHeader>
        <CardContent>
          {info.data ? (
            <dl className="divide-y">
              <Row k="版本" v={info.data.version} />
              <Row k="平台" v={`${info.data.os}/${info.data.arch}`} />
              <Row k="构建" v={info.data.dev ? "开发" : "正式"} />
              <Row k="数据目录" v={info.data.dataDir} />
              <Row k="当前操作者" v={info.data.operator} />
            </dl>
          ) : (
            <p className="text-sm text-muted-foreground">{info.isPending ? "读取中…" : "—"}</p>
          )}
        </CardContent>
      </Card>
      {health.isError ? <ErrorState error={toAppError(health.error)} title="无法读取健康状态" /> : null}
      <Card>
        <CardHeader>
          <CardTitle>组件健康</CardTitle>
        </CardHeader>
        <CardContent>
          {health.data && health.data.components.length === 0 ? <p className="text-sm text-muted-foreground">暂无已注册的组件检查。</p> : null}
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
