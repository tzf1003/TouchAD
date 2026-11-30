import { useQuery } from "@tanstack/react-query";
import { Copy, Eye, EyeOff } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { TextInput } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { download, toLdif } from "@/lib/export";
import { toAppError, type AppError } from "@/lib/errors";
import { DirectoryService, type AttrDTO, type ValueDTO } from "@/mygo";
import { AclPanel } from "./AclPanel";
import { EntryActions, type Changed } from "./EntryEditor";
import { className, entryName } from "./helpers";

function Flags({ v }: { v: ValueDTO }) {
  if (!v.flags?.length) return null;
  return (
    <div className="mt-1 flex flex-wrap gap-1">
      {v.flags.map((f) => (
        <Badge key={f.name} variant={f.on ? "default" : "outline"} className={f.on ? "" : "opacity-60"}>
          {f.name}
        </Badge>
      ))}
    </div>
  );
}

function ValueView({ v, decoded, attr }: { v: ValueDTO; decoded: boolean; attr: string }) {
  const { t } = useI18n();
  const text = decoded ? v.display || v.raw : v.raw;
  return (
    <div className="min-w-0">
      <div className="break-all font-mono text-xs">{v.binary && !decoded && v.base64 ? t("ldap.entry.binary", { n: v.base64.length }) : text}</div>
      {decoded && v.display && v.display !== v.raw && !v.binary ? <div className="break-all font-mono text-[11px] text-muted-foreground">{v.raw}</div> : null}
      {decoded ? <Flags v={v} /> : null}
      {decoded && v.notes ? <div className="text-[11px] text-muted-foreground">{v.notes}</div> : null}
      {decoded && attr.toLowerCase() === "lastlogontimestamp" ? <div className="text-[11px] text-muted-foreground">{t("ldap.note.lastLogon")}</div> : null}
    </div>
  );
}

/** 机密属性行：默认遮蔽；「显示」走后端 RevealSecret（原生确认 + 审计），明文只存在于本组件状态里。 */
function SecretRow({ domainId, dn, a, reveal }: { domainId: string; dn: string; a: AttrDTO; reveal: (attr: string) => Promise<ValueDTO[] | null> }) {
  const { t } = useI18n();
  const [vals, setVals] = useState<ValueDTO[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  // 离开该条目/域时清掉明文
  useEffect(() => () => setVals(null), [domainId, dn]);
  // 复制到系统剪贴板的明文：页面无法可靠清除剪贴板（不核对内容会清掉用户后来复制的东西，失焦时写入还会静默失败），
  // 所以不自动清除，只如实提示用户自行清除；原生剪贴板按序号清除与复制审计另见 issue #70。
  const onCopy = (text: string) => {
    void navigator.clipboard?.writeText(text).then(
      () => setNote(t("ldap.reveal.copied")),
      () => setNote(t("ldap.reveal.copyFailed")),
    );
  };
  const onReveal = async () => {
    setBusy(true);
    setNote("");
    const r = await reveal(a.name);
    setBusy(false);
    if (r) setVals(r);
    else setNote(t("ldap.reveal.declined"));
  };
  return (
    <div className="space-y-1">
      {vals ? (
        <>
          {vals.map((v, i) => (
            <div key={i} className="break-all font-mono text-xs">
              {v.binary && v.base64 ? v.base64 : v.display || v.raw}
            </div>
          ))}
          <div className="flex items-center gap-1">
            <Button variant="outline" size="sm" onClick={() => setVals(null)}>
              <EyeOff />
              {t("ldap.reveal.hide")}
            </Button>
            <Button variant="outline" size="sm" onClick={() => onCopy(vals.map((v) => v.display || v.raw).join("\n"))}>
              <Copy />
              {t("ldap.reveal.copy")}
            </Button>
          </div>
          <div className="text-[11px] text-muted-foreground">{note || t("ldap.reveal.note")}</div>
        </>
      ) : (
        <>
          <div className="flex items-center gap-2">
            <Badge variant="warning">{t("ldap.masked")}</Badge>
            <span className="font-mono text-xs tracking-widest text-muted-foreground">••••••••</span>
            <Button variant="outline" size="sm" disabled={busy} onClick={() => void onReveal()}>
              <Eye />
              {t("ldap.reveal")}
            </Button>
          </div>
          <div className="text-[11px] text-muted-foreground">{note || t("ldap.masked.hint")}</div>
        </>
      )}
    </div>
  );
}

/** 右侧属性面板：解码/原始切换、多值、二进制、机密遮蔽与按需显示。 */
export function EntryPanel({ domainId, dn, onError, onChanged }: { domainId: string; dn: string; onError: (e: AppError) => void; onChanged?: Changed }) {
  const { t } = useI18n();
  const [decoded, setDecoded] = useState(true);
  const [q, setQ] = useState("");
  const [tab, setTab] = useState<"attrs" | "acl">("attrs");
  // 注意：条目里的机密值始终是遮蔽标记；明文不经过这个查询，因此不会被 TanStack Query 缓存。
  const entry = useQuery({
    queryKey: ["ldap-entry", domainId, dn],
    queryFn: ({ signal }) => DirectoryService.entry.with({ signal })(domainId, dn, []),
    gcTime: 0,
    enabled: !!dn,
  });
  const attrs = useMemo(() => {
    const all = entry.data?.attributes ?? [];
    const f = q.trim().toLowerCase();
    return f ? all.filter((a) => a.name.toLowerCase().includes(f)) : all;
  }, [entry.data, q]);

  if (!dn) return <div className="p-4 text-sm text-muted-foreground">{t("ldap.entry.none")}</div>;
  if (entry.isLoading) return <div className="p-4 text-sm text-muted-foreground">{t("common.loading")}</div>;
  if (entry.error) return <div className="p-3"><ErrorState error={toAppError(entry.error)} /></div>;
  const e = entry.data;
  if (!e) return null;

  const reveal = async (attr: string): Promise<ValueDTO[] | null> => {
    try {
      const r = await DirectoryService.revealSecret(domainId, dn, attr);
      return r.values;
    } catch (err) {
      const ae = toAppError(err);
      if (ae.code === "access.confirm_declined") return null;
      onError(ae);
      return null;
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="space-y-1 border-b px-3 py-2">
        <div className="flex items-center gap-2">
          <span className="truncate font-medium">{entryName(e)}</span>
          {className(e) ? <Badge variant="secondary">{className(e)}</Badge> : null}
          <Button
            variant="outline"
            size="sm"
            className="ml-auto"
            title={t("ldap.exportNote")}
            onClick={() => download(`${entryName(e)}.ldif`, "text/plain", toLdif([e]))}
          >
            {t("ldap.exportEntry")}
          </Button>
        </div>
        <div className="break-all font-mono text-[11px] text-muted-foreground">{e.dn}</div>
        {onChanged ? <EntryActions domainId={domainId} entry={e} onChanged={onChanged} /> : null}
        <div className="flex gap-1" role="tablist">
          <Button role="tab" aria-selected={tab === "attrs"} variant={tab === "attrs" ? "default" : "outline"} size="sm" onClick={() => setTab("attrs")}>
            {t("ldap.tab.attributes")}
          </Button>
          <Button role="tab" aria-selected={tab === "acl"} variant={tab === "acl" ? "default" : "outline"} size="sm" onClick={() => setTab("acl")}>
            {t("ldap.tab.acl")}
          </Button>
        </div>
        {tab === "attrs" ? (
        <div className="flex items-center gap-2">
          <TextInput aria-label={t("ldap.entry.search")} placeholder={t("ldap.entry.search")} value={q} onChange={(ev) => setQ(ev.target.value)} className="h-8" />
          <Button variant={decoded ? "default" : "outline"} size="sm" onClick={() => setDecoded(true)}>
            {t("ldap.entry.decoded")}
          </Button>
          <Button variant={decoded ? "outline" : "default"} size="sm" onClick={() => setDecoded(false)}>
            {t("ldap.entry.raw")}
          </Button>
        </div>
        ) : null}
      </div>
      {tab === "acl" ? (
        <AclPanel domainId={domainId} dn={dn} />
      ) : (
      <div className="min-h-0 flex-1 overflow-y-auto">
        <table className="w-full text-left text-sm">
          <thead className="sticky top-0 bg-background text-xs text-muted-foreground">
            <tr>
              <th className="px-3 py-1.5 font-medium">{t("ldap.col.attribute")}</th>
              <th className="px-3 py-1.5 font-medium">{t("ldap.col.value")}</th>
            </tr>
          </thead>
          <tbody>
            {attrs.map((a) => (
              <tr key={a.name} className="border-t align-top">
                <td className="whitespace-nowrap px-3 py-1.5 font-mono text-xs">
                  {a.name}
                  {a.count > 1 ? <div className="text-[11px] text-muted-foreground">{t("ldap.entry.values", { n: a.count })}</div> : null}
                </td>
                <td className="px-3 py-1.5">
                  {a.masked ? (
                    <SecretRow domainId={domainId} dn={dn} a={a} reveal={reveal} />
                  ) : (
                    <div className="space-y-1">
                      {a.values.map((v, i) => (
                        <ValueView key={i} v={v} decoded={decoded} attr={a.name} />
                      ))}
                      {a.truncated ? <div className="text-[11px] text-muted-foreground">{t("ldap.entry.truncatedValues", { n: a.values.length })}</div> : null}
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      )}
    </div>
  );
}
