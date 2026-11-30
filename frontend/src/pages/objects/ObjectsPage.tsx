import { useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Columns3, Plus, RefreshCw, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Check, Select, TextInput } from "@/components/ui/field";
import { useI18n, type MessageKey } from "@/i18n";
import { useAccessState } from "@/lib/access";
import { toAppError } from "@/lib/errors";
import { DomainService, ObjectService, type DirObject } from "@/mygo";
import { accountState, COLUMNS, colsKey, ouTree, type ObjKind } from "./config";
import { CreateDialog, listReq } from "./dialogs";
import { ObjectDetailPanel } from "./Detail";
import { fmtTime } from "./format";

const TIME_COLS = new Set(["lastLogon", "pwdLastSet", "created", "changed"]);

function loadCols(kind: ObjKind): string[] {
  const all = COLUMNS[kind];
  try {
    const raw = window.localStorage.getItem(colsKey(kind));
    if (raw) {
      const ids = (JSON.parse(raw) as unknown[]).filter((x): x is string => typeof x === "string" && all.some((c) => c.id === x));
      if (ids.length > 0) return ids;
    }
  } catch {
    /* 存储不可用或内容损坏：回退默认列 */
  }
  return all.filter((c) => c.on).map((c) => c.id);
}

/** 类型化对象页面外壳：先选域，再进入列表。切换域时整页重建，状态不会串域。 */
export function ObjectsPage({ kind }: { kind: ObjKind }) {
  const { t } = useI18n();
  const domains = useQuery({ queryKey: ["domains"], queryFn: () => DomainService.list() });
  const [picked, setPicked] = useState("");
  const domainId = picked || domains.data?.[0]?.id || "";
  if (domains.error) return <div className="p-6"><ErrorState error={toAppError(domains.error)} /></div>;
  if (domains.data && domains.data.length === 0) return <div className="p-6 text-sm text-muted-foreground">{t("ldap.noDomain")}</div>;
  if (!domainId) return <div className="p-6 text-sm text-muted-foreground">{t("common.loading")}</div>;
  const dom = domains.data?.find((d) => d.id === domainId);
  return <ObjectsView key={`${domainId}|${kind}`} kind={kind} domainId={domainId} baseDn={dom?.baseDn ?? ""} domains={domains.data ?? []} onDomain={setPicked} />;
}

function ObjectsView({ kind, domainId, baseDn, domains, onDomain }: { kind: ObjKind; domainId: string; baseDn: string; domains: { id: string; name: string }[]; onDomain: (id: string) => void }) {
  const { t, lang } = useI18n();
  const qc = useQueryClient();
  const access = useAccessState();
  const readOnly = access.data?.readOnly ?? true;
  const [input, setInput] = useState("");
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const [scope, setScope] = useState("");
  const [security, setSecurity] = useState("");
  const [os, setOs] = useState("");
  const [osInput, setOsInput] = useState("");
  const [sort, setSort] = useState<{ id: string; dir: 1 | -1 } | null>(null);
  const [cols, setCols] = useState<string[]>(() => loadCols(kind));
  const [showCols, setShowCols] = useState(false);
  const [selected, setSelected] = useState("");
  const [creating, setCreating] = useState(false);

  const filters = { query, status, scope, security, os };
  const list = useInfiniteQuery({
    queryKey: ["obj-list", domainId, kind, filters],
    initialPageParam: "",
    queryFn: ({ pageParam }) => ObjectService.list(listReq(domainId, kind, { ...filters, cursor: pageParam })),
    getNextPageParam: (p) => (p.done || !p.cursor ? undefined : p.cursor),
  });
  const pages = useMemo(() => list.data?.pages ?? [], [list.data]);
  const rows: DirObject[] = useMemo(() => pages.flatMap((p) => p.objects), [pages]);
  const truncated = pages.some((p) => p.truncated);
  const columns = COLUMNS[kind];
  const shown = columns.filter((c) => cols.includes(c.id));

  const view = useMemo(() => {
    if (kind === "ou" && !sort) return ouTree(rows, baseDn);
    const out = rows.map((row) => ({ row, depth: 0 }));
    if (sort) {
      const col = columns.find((c) => c.id === sort.id);
      if (col) out.sort((a, b) => sort.dir * col.text(a.row).localeCompare(col.text(b.row), lang, { numeric: true, sensitivity: "base" }));
    }
    return out;
  }, [rows, sort, columns, kind, baseDn, lang]);

  const toggleCol = (id: string) => {
    const next = cols.includes(id) ? cols.filter((c) => c !== id) : columns.map((c) => c.id).filter((c) => c === id || cols.includes(c));
    if (next.length === 0) return;
    setCols(next);
    try {
      window.localStorage.setItem(colsKey(kind), JSON.stringify(next));
    } catch {
      /* 忽略：列选择只是偏好 */
    }
  };
  const onSort = (id: string) => setSort((s) => (s?.id === id ? (s.dir === 1 ? { id, dir: -1 } : null) : { id, dir: 1 }));
  const reload = () => {
    void qc.invalidateQueries({ queryKey: ["obj-list"] });
    void qc.invalidateQueries({ queryKey: ["obj-ou-options"] });
  };
  const cell = (o: DirObject, id: string, text: string) => {
    if (id === "name") {
      return (
        <span className="flex items-center gap-1.5">
          <span className="truncate font-medium">{text}</span>
          {kind === "user" || kind === "computer" ? (
            accountState(o) === "disabled" ? <Badge variant="secondary">{t("obj.status.disabled")}</Badge> : accountState(o) === "locked" ? <Badge variant="warning">{t("obj.status.locked")}</Badge> : null
          ) : null}
          {o.isDomainController ? <Badge variant="info">{t("obj.computer.dc")}</Badge> : null}
        </span>
      );
    }
    if (TIME_COLS.has(id) && text) return fmtTime(text, lang);
    if (id === "scope" && text) return t(`obj.scope.${text}` as MessageKey);
    if (id === "security") return text === "security" ? t("obj.group.security") : t("obj.group.distribution");
    return text;
  };

  const title = t(`obj.title.${kind}` as MessageKey);
  return (
    <div className="flex h-full min-h-0">
      <section className="flex min-w-0 flex-1 flex-col gap-3 p-4" aria-label={title}>
        <header className="flex flex-wrap items-center gap-2">
          <h1 className="text-lg font-semibold">{title}</h1>
          {domains.length > 1 ? (
            <Select aria-label={t("ldap.domain")} value={domainId} onChange={(e) => onDomain(e.target.value)} className="w-auto">
              {domains.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}
                </option>
              ))}
            </Select>
          ) : null}
          <div className="ml-auto flex items-center gap-1.5">
            <Button variant="outline" size="sm" onClick={reload} aria-label={t("common.refresh")}>
              <RefreshCw />
            </Button>
            <Button variant="outline" size="sm" aria-pressed={showCols} onClick={() => setShowCols((v) => !v)}>
              <Columns3 />
              {t("obj.columns")}
            </Button>
            <Button size="sm" disabled={readOnly} title={readOnly ? t("ldap.write.readOnlyTip") : undefined} onClick={() => setCreating(true)}>
              <Plus />
              {t(`obj.create.${kind}` as MessageKey)}
            </Button>
          </div>
        </header>

        {kind === "computer" ? <Notice>{t("obj.computer.directoryOnly")}</Notice> : null}

        <form
          className="flex flex-wrap items-center gap-2"
          role="search"
          onSubmit={(e) => {
            e.preventDefault();
            setQuery(input.trim());
            setOs(osInput.trim());
          }}
        >
          <TextInput aria-label={t("obj.search")} placeholder={t(`obj.searchPlaceholder.${kind}` as MessageKey)} value={input} onChange={(e) => setInput(e.target.value)} className="w-72" />
          <Button type="submit" variant="outline" size="sm">
            <Search />
            {t("obj.search")}
          </Button>
          {kind === "user" || kind === "computer" ? (
            <Select aria-label={t("obj.filter.status")} value={status} onChange={(e) => setStatus(e.target.value)} className="w-auto">
              <option value="">{t("obj.filter.statusAny")}</option>
              <option value="enabled">{t("obj.status.enabled")}</option>
              <option value="disabled">{t("obj.status.disabled")}</option>
              {kind === "user" ? <option value="locked">{t("obj.status.locked")}</option> : null}
            </Select>
          ) : null}
          {kind === "group" ? (
            <>
              <Select aria-label={t("obj.col.scope")} value={scope} onChange={(e) => setScope(e.target.value)} className="w-auto">
                <option value="">{t("obj.filter.scopeAny")}</option>
                <option value="global">{t("obj.scope.global")}</option>
                <option value="domainLocal">{t("obj.scope.domainLocal")}</option>
                <option value="universal">{t("obj.scope.universal")}</option>
              </Select>
              <Select aria-label={t("obj.col.groupType")} value={security} onChange={(e) => setSecurity(e.target.value)} className="w-auto">
                <option value="">{t("obj.filter.typeAny")}</option>
                <option value="security">{t("obj.group.security")}</option>
                <option value="distribution">{t("obj.group.distribution")}</option>
              </Select>
            </>
          ) : null}
          {kind === "computer" ? <TextInput aria-label={t("obj.col.os")} placeholder={t("obj.filter.os")} value={osInput} onChange={(e) => setOsInput(e.target.value)} className="w-48" /> : null}
        </form>

        {showCols ? (
          <div className="flex flex-wrap gap-3 rounded-md border p-2" role="group" aria-label={t("obj.columns")}>
            {columns.map((c) => (
              <Check key={c.id} id={`col-${c.id}`} label={t(c.labelKey)} checked={cols.includes(c.id)} onChange={() => toggleCol(c.id)} />
            ))}
          </div>
        ) : null}

        {list.error ? <ErrorState error={toAppError(list.error)} /> : null}
        {truncated ? <Notice tone="warning">{t("obj.listTruncated")}</Notice> : null}

        <div className="min-h-0 flex-1 overflow-auto rounded-md border">
          <table className="w-full border-collapse text-sm">
            <thead className="sticky top-0 bg-muted text-left">
              <tr>
                {shown.map((c) => (
                  <th key={c.id} scope="col" aria-sort={sort?.id === c.id ? (sort.dir === 1 ? "ascending" : "descending") : "none"} className="whitespace-nowrap px-2 py-1.5 font-medium">
                    <button type="button" className="inline-flex items-center gap-1" onClick={() => onSort(c.id)}>
                      {t(c.labelKey)}
                      {sort?.id === c.id ? sort.dir === 1 ? <ArrowUp className="size-3" /> : <ArrowDown className="size-3" /> : null}
                    </button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {view.map(({ row, depth }) => (
                <tr key={row.dn} aria-selected={selected === row.dn} className={`cursor-pointer border-t hover:bg-accent ${selected === row.dn ? "bg-accent" : ""}`} onClick={() => setSelected(row.dn)}>
                  {shown.map((c, i) => (
                    <td key={c.id} className={`max-w-[22rem] truncate px-2 py-1 ${c.mono ? "font-mono text-xs" : ""}`} style={i === 0 && depth > 0 ? { paddingLeft: `${0.5 + depth * 1.1}rem` } : undefined} title={c.text(row)}>
                      {i === 0 ? (
                        <button type="button" className="max-w-full text-left" onClick={() => setSelected(row.dn)}>
                          {cell(row, c.id, c.text(row))}
                        </button>
                      ) : (
                        cell(row, c.id, c.text(row))
                      )}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          {list.isPending ? <p className="p-3 text-sm text-muted-foreground">{t("common.loading")}</p> : null}
          {!list.isPending && rows.length === 0 && !list.error ? <p className="p-3 text-sm text-muted-foreground">{t("obj.empty")}</p> : null}
        </div>

        <footer className="flex items-center gap-3 text-xs text-muted-foreground">
          <span>{t("obj.count", { n: rows.length })}</span>
          {list.hasNextPage ? (
            <Button variant="outline" size="sm" disabled={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>
              {t("obj.loadMore")}
            </Button>
          ) : null}
        </footer>
      </section>

      {selected ? (
        <aside className="w-[28rem] shrink-0 overflow-y-auto border-l p-4" aria-label={t("obj.detail.aria")}>
          <ObjectDetailPanel
            key={selected}
            domainId={domainId}
            baseDn={baseDn}
            kind={kind}
            dn={selected}
            onChanged={reload}
            onGone={() => setSelected("")}
          />
        </aside>
      ) : null}

      {creating ? (
        <CreateDialog
          kind={kind}
          domainId={domainId}
          baseDn={baseDn}
          onDone={(r) => {
            reload();
            setSelected(r.dn);
          }}
          onClose={() => setCreating(false)}
        />
      ) : null}
    </div>
  );
}
