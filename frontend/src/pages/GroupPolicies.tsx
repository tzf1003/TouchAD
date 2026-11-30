import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/field";
import { useI18n, type MessageKey, type Translate } from "@/i18n";
import { toAppError } from "@/lib/errors";
import { DirectoryService, DomainService, type GPO, type GPOLink, type GPOTarget } from "@/mygo";

/** 版本号：高 16 位是用户配置版本，低 16 位是计算机配置版本（已由服务层拆开）。 */
function statusKey(g: GPO): MessageKey {
  if (!g.userEnabled && !g.computerEnabled) return "gpo.status.allDisabled";
  if (!g.userEnabled) return "gpo.status.userDisabled";
  if (!g.computerEnabled) return "gpo.status.computerDisabled";
  return "gpo.status.enabled";
}

function LinkBadges({ l, t }: { l: { disabled: boolean; enforced: boolean; dangling?: boolean; otherDomain?: boolean }; t: Translate }) {
  return (
    <>
      {l.enforced ? <Badge variant="info">{t("gpo.link.enforced")}</Badge> : null}
      {l.disabled ? <Badge variant="warning">{t("gpo.link.disabled")}</Badge> : null}
      {l.dangling ? <Badge variant="destructive">{t("gpo.link.dangling")}</Badge> : null}
      {l.otherDomain ? <Badge variant="outline">{t("gpo.link.otherDomain")}</Badge> : null}
    </>
  );
}

function GpoDetail({ g, t }: { g: GPO; t: Translate }) {
  const row = (k: MessageKey, v?: string) =>
    v ? (
      <div className="grid grid-cols-[9rem_1fr] gap-2 py-0.5">
        <dt className="text-muted-foreground">{t(k)}</dt>
        <dd className="break-all font-mono text-xs">{v}</dd>
      </div>
    ) : null;
  return (
    <div className="space-y-2 rounded-md border p-3 text-sm">
      <div className="font-medium">{g.displayName || g.id}</div>
      <dl>
        {row("gpo.detail.id", g.id)}
        {row("gpo.detail.path", g.fileSysPath)}
        {row("gpo.detail.created", g.created)}
        {row("gpo.detail.changed", g.changed)}
        {g.wmiFilter ? (
          <>
            {row("gpo.col.wmi", g.wmiFilter.name || g.wmiFilter.id)}
            {g.wmiFilter.found ? row("gpo.col.wmi", g.wmiFilter.query) : <div className="text-xs text-muted-foreground">{t("gpo.detail.wmiMissing")}</div>}
          </>
        ) : null}
      </dl>
      <div className="font-medium">{t("gpo.detail.linkedTo")}</div>
      {g.links.length === 0 ? (
        <p className="text-muted-foreground">{t("gpo.noLinks")}</p>
      ) : (
        <ul className="space-y-1">
          {g.links.map((l) => (
            <li key={`${l.targetDn}#${l.index}`} className="flex flex-wrap items-center gap-2">
              <Badge variant="outline">{t(`gpo.kind.${l.targetKind}` as MessageKey)}</Badge>
              <span className="break-all font-mono text-xs">{l.targetName || l.targetDn}</span>
              <span className="text-xs text-muted-foreground">#{l.order}</span>
              <LinkBadges l={l} t={t} />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function GpoTable({ gpos, t }: { gpos: GPO[]; t: Translate }) {
  const [sel, setSel] = useState("");
  const cur = gpos.find((g) => g.id === sel);
  if (gpos.length === 0) return <p className="text-sm text-muted-foreground">{t("gpo.empty")}</p>;
  return (
    <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
      <table className="w-full text-left text-sm">
        <thead className="text-xs text-muted-foreground">
          <tr>
            <th className="py-1 pr-3">{t("gpo.col.name")}</th>
            <th className="py-1 pr-3">{t("gpo.col.version")}</th>
            <th className="py-1 pr-3">{t("gpo.col.status")}</th>
            <th className="py-1 pr-3">{t("gpo.col.wmi")}</th>
            <th className="py-1 pr-3">{t("gpo.col.links")}</th>
          </tr>
        </thead>
        <tbody>
          {gpos.map((g) => (
            <tr key={g.id} className={`cursor-pointer border-t hover:bg-muted/50 ${g.id === sel ? "bg-muted/50" : ""}`} onClick={() => setSel(g.id)}>
              <td className="py-1 pr-3">
                <button type="button" className="text-left font-medium" onClick={() => setSel(g.id)}>
                  {g.displayName || g.id}
                </button>
              </td>
              <td className="py-1 pr-3 font-mono text-xs">
                {g.userVersion}/{g.computerVersion}
              </td>
              <td className="py-1 pr-3">
                <Badge variant={g.userEnabled && g.computerEnabled ? "success" : "warning"}>{t(statusKey(g))}</Badge>
              </td>
              <td className="py-1 pr-3 text-xs">{g.wmiFilter ? g.wmiFilter.name || g.wmiFilter.id : "—"}</td>
              <td className="py-1 pr-3">{g.links.length}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {cur ? <GpoDetail g={cur} t={t} /> : <p className="text-sm text-muted-foreground">{t("gpo.detail.select")}</p>}
    </div>
  );
}

function TargetTable({ targets, t }: { targets: GPOTarget[]; t: Translate }) {
  if (targets.length === 0) return <p className="text-sm text-muted-foreground">{t("gpo.noLinks")}</p>;
  return (
    <div className="space-y-3">
      {targets.map((tg) => (
        <div key={tg.dn} className="rounded-md border p-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline">{t(`gpo.kind.${tg.kind}` as MessageKey)}</Badge>
            <span className="font-medium">{tg.name}</span>
            {tg.blockInheritance ? <Badge variant="warning">{t("gpo.blockInheritance")}</Badge> : null}
          </div>
          <div className="break-all font-mono text-xs text-muted-foreground">{tg.dn}</div>
          {tg.links.length > 0 ? (
            <ol className="mt-2 space-y-1 text-sm">
              {tg.links.map((l: GPOLink) => (
                <li key={`${l.gpoId}#${l.index}`} className="flex flex-wrap items-center gap-2">
                  <span className="w-6 text-xs text-muted-foreground">{l.order}</span>
                  <span>{l.gpoName || l.gpoId}</span>
                  <LinkBadges l={l} t={t} />
                </li>
              ))}
            </ol>
          ) : null}
        </div>
      ))}
    </div>
  );
}

/** 组策略（只读）：GPO 列表与详情、链接位置与顺序。不读 SYSVOL，也不提供任何修改入口。 */
export function GroupPolicies() {
  const { t } = useI18n();
  const domains = useQuery({ queryKey: ["domains"], queryFn: () => DomainService.list() });
  const [picked, setPicked] = useState("");
  const [tab, setTab] = useState<"gpos" | "links">("gpos");
  const domainId = picked || domains.data?.[0]?.id || "";
  const q = useQuery({
    queryKey: ["gpos", domainId],
    queryFn: ({ signal }) => DirectoryService.gpOs.with({ signal })(domainId),
    enabled: !!domainId,
    gcTime: 0,
  });
  if (domains.error) return <div className="p-6"><ErrorState error={toAppError(domains.error)} /></div>;
  if (domains.data && domains.data.length === 0) return <div className="p-6 text-sm text-muted-foreground">{t("gpo.noDomain")}</div>;
  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-xl font-semibold">{t("gpo.title")}</h1>
        <Badge variant="outline">{t("gpo.readonly")}</Badge>
        <div className="ml-auto flex items-center gap-2">
          <span className="text-sm text-muted-foreground">{t("gpo.domain")}</span>
          <Select aria-label={t("gpo.domain")} value={domainId} onChange={(e) => setPicked(e.target.value)}>
            {domains.data?.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
              </option>
            ))}
          </Select>
        </div>
      </div>
      <Notice>{t("gpo.note")}</Notice>
      {q.isError ? <ErrorState error={toAppError(q.error)} /> : null}
      {q.data?.truncated ? <Notice tone="warning">{t("gpo.truncated")}</Notice> : null}
      {q.data?.warnings?.map((w) => (
        <Notice key={w} tone="warning">{w}</Notice>
      ))}
      {q.data ? (
        <>
          <div className="flex gap-1" role="tablist">
            <Button role="tab" aria-selected={tab === "gpos"} size="sm" variant={tab === "gpos" ? "default" : "outline"} onClick={() => setTab("gpos")}>
              {t("gpo.tab.gpos")}
            </Button>
            <Button role="tab" aria-selected={tab === "links"} size="sm" variant={tab === "links" ? "default" : "outline"} onClick={() => setTab("links")}>
              {t("gpo.tab.links")}
            </Button>
          </div>
          {tab === "gpos" ? <GpoTable gpos={q.data.gpos} t={t} /> : <TargetTable targets={q.data.targets} t={t} />}
        </>
      ) : q.isFetching ? (
        <p className="text-sm text-muted-foreground">{t("common.loading")}</p>
      ) : null}
    </div>
  );
}
