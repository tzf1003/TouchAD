import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Check } from "@/components/ui/field";
import { useI18n, type MessageKey } from "@/i18n";
import { toAppError } from "@/lib/errors";
import { DirectoryService, type ACEInfo, type GUIDRef, type Principal } from "@/mygo";

/** 主体：名称（解析不到时显示 SID）。目录里的名称、SID 一律按纯文本渲染。 */
export function PrincipalView({ p }: { p: Principal }) {
  return (
    <div className="min-w-0">
      <div className="break-all text-sm">{p.name || p.sid}</div>
      {p.name ? <div className="break-all font-mono text-[11px] text-muted-foreground">{p.sid}</div> : null}
    </div>
  );
}

function GuidView({ g }: { g?: GUIDRef }) {
  const { t } = useI18n();
  if (!g) return <span className="text-muted-foreground">{t("acl.allObjects")}</span>;
  return (
    <div className="min-w-0">
      <div className="break-all text-sm">{g.name || g.guid}</div>
      <div className="flex flex-wrap items-center gap-1">
        <Badge variant="outline">{t(`acl.guid.${g.kind}` as MessageKey)}</Badge>
        {g.name ? <span className="break-all font-mono text-[11px] text-muted-foreground">{g.guid}</span> : null}
      </div>
    </div>
  );
}

function AceRow({ a }: { a: ACEInfo }) {
  const { t } = useI18n();
  return (
    <tr className="border-t align-top">
      <td className="px-3 py-1.5">
        <Badge variant={a.allow ? "success" : "destructive"}>{a.allow ? t("acl.allow") : t("acl.deny")}</Badge>
        {a.callback ? <div className="mt-1 text-[11px] text-muted-foreground">{t("acl.callback")}</div> : null}
      </td>
      <td className="px-3 py-1.5">
        <PrincipalView p={a.principal} />
      </td>
      <td className="px-3 py-1.5">
        <div className="flex flex-wrap gap-1">
          {a.rights.map((r) => (
            <Badge key={r.name} variant="secondary" title={r.code}>
              {r.name}
            </Badge>
          ))}
        </div>
        <div className="mt-1 font-mono text-[11px] text-muted-foreground">0x{a.mask.toString(16).padStart(8, "0")}</div>
      </td>
      <td className="px-3 py-1.5">
        <GuidView g={a.objectType} />
        {a.inheritedObjectType ? (
          <div className="mt-1 text-[11px] text-muted-foreground">{t("acl.inheritedClass", { name: a.inheritedObjectType.name || a.inheritedObjectType.guid })}</div>
        ) : null}
      </td>
      <td className="px-3 py-1.5 text-sm">
        {t(`acl.applies.${a.appliesTo}` as MessageKey)}
        {a.inheritOnly ? <div className="text-[11px] text-muted-foreground">{t("acl.inheritOnly")}</div> : null}
        {a.noPropagate ? <div className="text-[11px] text-muted-foreground">{t("acl.noPropagate")}</div> : null}
      </td>
      <td className="px-3 py-1.5">
        <Badge variant={a.inherited ? "outline" : "info"}>{a.inherited ? t("acl.inherited") : t("acl.explicit")}</Badge>
      </td>
    </tr>
  );
}

/** 条目的 ACL（只读）：所有者、主组、DACL。按需加载（切到本标签才读），读取经 Guard 并审计；不缓存（gcTime: 0）。 */
export function AclPanel({ domainId, dn }: { domainId: string; dn: string }) {
  const { t } = useI18n();
  const [explicitOnly, setExplicitOnly] = useState(false);
  const [sddl, setSddl] = useState(false);
  const acl = useQuery({
    queryKey: ["ldap-acl", domainId, dn],
    queryFn: ({ signal }) => DirectoryService.acl.with({ signal })(domainId, dn),
    gcTime: 0,
    enabled: !!dn,
  });
  const aces = useMemo(() => (acl.data?.aces ?? []).filter((a) => !explicitOnly || !a.inherited), [acl.data, explicitOnly]);

  if (acl.isLoading) return <div className="p-4 text-sm text-muted-foreground">{t("common.loading")}</div>;
  if (acl.error) return <div className="p-3"><ErrorState error={toAppError(acl.error)} /></div>;
  const d = acl.data;
  if (!d) return null;
  return (
    <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="info">{t("acl.readonly")}</Badge>
        {d.protected ? <Badge variant="warning">{t("acl.protected")}</Badge> : null}
        {d.autoInherited ? <Badge variant="outline">{t("acl.autoInherited")}</Badge> : null}
        <span className="text-xs text-muted-foreground">{t("acl.count", { n: d.aceTotal })}</span>
      </div>
      <Notice>{t("acl.sensitive")}</Notice>
      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <div className="text-xs text-muted-foreground">{t("acl.owner")}</div>
          {d.owner ? <PrincipalView p={d.owner} /> : <span className="text-sm">{t("common.none")}</span>}
        </div>
        <div>
          <div className="text-xs text-muted-foreground">{t("acl.group")}</div>
          {d.group ? <PrincipalView p={d.group} /> : <span className="text-sm">{t("common.none")}</span>}
        </div>
      </div>
      {d.nullDacl ? <Notice tone="warning">{t("acl.nullDacl")}</Notice> : null}
      {!d.daclPresent ? <Notice>{t("acl.noDacl")}</Notice> : null}
      {d.daclPresent && !d.nullDacl && d.aceTotal === 0 ? <Notice>{t("acl.emptyDacl")}</Notice> : null}
      {d.truncated ? <Notice tone="warning">{t("acl.truncated", { n: d.aces.length })}</Notice> : null}
      {d.unresolved > 0 ? <Notice>{t("acl.unresolved", { n: d.unresolved })}</Notice> : null}
      {d.warnings?.map((w) => <Notice key={w} tone="warning">{w}</Notice>)}
      {d.aces.length > 0 ? (
        <>
          <Check id="acl-explicit-only" label={t("acl.hideInherited")} checked={explicitOnly} onChange={setExplicitOnly} />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-muted-foreground">
                <tr>
                  {(["type", "principal", "rights", "object", "appliesTo", "source"] as const).map((c) => (
                    <th key={c} className="px-3 py-1.5 font-medium">{t(`acl.col.${c}` as MessageKey)}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {aces.map((a) => <AceRow key={a.index} a={a} />)}
              </tbody>
            </table>
          </div>
        </>
      ) : null}
      <div>
        <Button variant="outline" size="sm" onClick={() => setSddl((v) => !v)}>
          {sddl ? t("acl.sddl.hide") : t("acl.sddl.show")}
        </Button>
        {sddl ? <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-muted p-2 font-mono text-[11px]">{d.sddl}</pre> : null}
      </div>
    </div>
  );
}
