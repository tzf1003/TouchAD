import { useQuery } from "@tanstack/react-query";
import { Copy, Eye, EyeOff } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { TextInput } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { download, toLdif } from "@/lib/export";
import { toAppError, type AppError } from "@/lib/errors";
import { DirectoryService, type AttrDTO, type ValueDTO } from "@/mygo";
import { className, entryName } from "./helpers";

/** 复制的明文在剪贴板里保留的最长时间。 */
export const CLIPBOARD_CLEAR_MS = 30_000;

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
  // 复制到系统剪贴板的明文：到时间（或离开页面）就覆盖清除。尽力而为——剪贴板历史/云同步不受我们控制。
  const clipTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const clipOwned = useRef(false);
  const clearClip = () => {
    if (clipTimer.current) clearTimeout(clipTimer.current);
    clipTimer.current = null;
    if (clipOwned.current) {
      clipOwned.current = false;
      void navigator.clipboard?.writeText("").catch(() => undefined);
    }
  };
  useEffect(() => clearClip, []);
  const onCopy = (text: string) => {
    clearClip();
    void navigator.clipboard?.writeText(text).then(
      () => {
        clipOwned.current = true;
        setNote(t("ldap.reveal.copied", { s: CLIPBOARD_CLEAR_MS / 1000 }));
        clipTimer.current = setTimeout(clearClip, CLIPBOARD_CLEAR_MS);
      },
      () => undefined,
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
export function EntryPanel({ domainId, dn, onError }: { domainId: string; dn: string; onError: (e: AppError) => void }) {
  const { t } = useI18n();
  const [decoded, setDecoded] = useState(true);
  const [q, setQ] = useState("");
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
        <div className="flex items-center gap-2">
          <TextInput aria-label={t("ldap.entry.search")} placeholder={t("ldap.entry.search")} value={q} onChange={(ev) => setQ(ev.target.value)} className="h-8" />
          <Button variant={decoded ? "default" : "outline"} size="sm" onClick={() => setDecoded(true)}>
            {t("ldap.entry.decoded")}
          </Button>
          <Button variant={decoded ? "outline" : "default"} size="sm" onClick={() => setDecoded(false)}>
            {t("ldap.entry.raw")}
          </Button>
        </div>
      </div>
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
    </div>
  );
}
