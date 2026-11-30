import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bookmark, Download, Play, Trash2 } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { VirtualList } from "@/components/VirtualList";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, TextInput } from "@/components/ui/field";
import { useI18n, type MessageKey, type Translate } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import { download, entryValues, hasTruncatedValues, LIST_VALUES_PER_ATTR, toCsv, toLdif } from "@/lib/export";
import { DirectoryService, DomainService, events, type DirEntryDTO, type DomainDTO, type DirConnectionDTO, type FilterCheckDTO } from "@/mygo";
import { EntryPanel } from "./ldap/EntryPanel";
import { LdifExportButton, LdifImportButton } from "./ldap/LdifDialogs";
import { DirTree } from "./ldap/Tree";
import { className, entryName, mergeConn, parentDn, parseAttrList, TEMPLATES } from "./ldap/helpers";

const PAGE = 500;
const MAX_RESULTS = 10000;
const ROW = 30;
const SCOPES = ["base", "one", "sub"] as const;

/** 过滤器编辑与校验：每次输入后短延迟调用后端校验（语法错误带位置，且不发目录请求）。 */
const FILTER_ERR_CODES = new Set([
  "empty", "too_long", "bad_attr", "bad_extensible", "bad_op", "empty_set", "missing_close", "missing_open",
  "no_attr", "not_single", "too_deep", "trailing", "unexpected_end", "bad_escape", "bad_wildcard", "unescaped",
]);

/** 过滤器错误的界面文案：按错误码本地化；未知码在中文界面回退到服务端给的说明，英文界面给通用说明。 */
function filterIssueText(issue: { code: string; message: string }, lang: string, t: Translate): string {
  const code = issue.code.replace(/^ldap\.filter\./, "");
  if (FILTER_ERR_CODES.has(code)) return t(`ldap.filter.err.${code}` as MessageKey);
  return lang === "zh-CN" && issue.message ? issue.message : t("ldap.filter.err.unknown");
}

function useFilterCheck(domainId: string, filter: string): FilterCheckDTO | undefined {
  const [res, setRes] = useState<FilterCheckDTO>();
  useEffect(() => {
    if (!domainId) return;
    let live = true;
    const h = setTimeout(() => {
      DirectoryService.validateFilter(domainId, filter)
        .then((r) => live && setRes(r))
        .catch(() => live && setRes(undefined));
    }, 200);
    return () => {
      live = false;
      clearTimeout(h);
    };
  }, [domainId, filter]);
  return res;
}

export function LdapExplorer() {
  const { t } = useI18n();
  const domains = useQuery({ queryKey: ["domains"], queryFn: () => DomainService.list() });
  const [picked, setPicked] = useState("");
  const domainId = picked || domains.data?.[0]?.id || "";
  if (domains.error) return <div className="p-6"><ErrorState error={toAppError(domains.error)} /></div>;
  if (domains.data && domains.data.length === 0) return <div className="p-6 text-sm text-muted-foreground">{t("ldap.noDomain")}</div>;
  if (!domainId) return <div className="p-6 text-sm text-muted-foreground">{t("common.loading")}</div>;
  // 切换域时整页重建：结果、选择、游标等状态不会串到另一个域
  return <Explorer key={domainId} domainId={domainId} domains={domains.data ?? []} onDomain={setPicked} />;
}

function Explorer({ domainId, domains, onDomain }: { domainId: string; domains: DomainDTO[]; onDomain: (id: string) => void }) {
  const { t, lang } = useI18n();
  const qc = useQueryClient();
  const [err, setErr] = useState<AppError | null>(null);
  const onError = useCallback((e: AppError) => setErr(e), []);

  const connect = useQuery({
    queryKey: ["ldap-conn", domainId],
    queryFn: () => DirectoryService.connect(domainId),
    enabled: !!domainId,
    gcTime: 0,
    retry: false,
  });
  // 连接事件只带状态字段（不含命名上下文与服务器）：与 connect 的结果合并，事件只更新状态、不丢目录树与服务器名。
  const [live, setLive] = useState<DirConnectionDTO>();
  useEffect(() => events.domainConnection.on((c) => c.domainId === domainId && setLive(c)), [domainId]);
  const conn = useMemo(() => mergeConn(connect.data, live), [connect.data, live]);
  const disconnected = !!conn && !["connected", "connecting"].includes(conn.state);
  const dom = domains.find((d) => d.id === domainId);
  // 空闲/降级时 Search 会经连接池按需重拨，不需要用户先点「重新连接」；只有连接中和确定失败的状态才拦住。
  const canRun = (st?: string) => st === "connected" || st === "idle" || st === "degraded";

  const [baseDn, setBaseDn] = useState("");
  const [scope, setScope] = useState<(typeof SCOPES)[number]>("sub");
  const [filter, setFilter] = useState("(objectClass=*)");
  const [attrTxt, setAttrTxt] = useState("");
  const [selected, setSelected] = useState("");
  const [epoch, setEpoch] = useState(0);
  const base = baseDn || dom?.baseDn || "";
  const check = useFilterCheck(domainId, filter);

  // 结果
  const [rows, setRows] = useState<DirEntryDTO[]>([]);
  const truncatedValues = useMemo(() => hasTruncatedValues(rows), [rows]);
  const [page, setPage] = useState<{ cursor: string; done: boolean; truncated: boolean; ms: number; pages: number } | null>(null);
  const [running, setRunning] = useState(false);
  const cursorRef = useRef("");
  const abortRef = useRef<AbortController | null>(null);
  useEffect(
    () => () => {
      abortRef.current?.abort(); // 卸载时取消进行中的搜索，避免返回后留下没人关闭的游标
      if (cursorRef.current) void DirectoryService.closeCursor(cursorRef.current).catch(() => undefined);
    },
    [],
  );

  const attrs = useMemo(() => parseAttrList(attrTxt), [attrTxt]);
  const run = async (more: boolean) => {
    if (running) return;
    setRunning(true);
    setErr(null);
    try {
      const cursor = more ? (page?.cursor ?? "") : "";
      if (!more && cursorRef.current) void DirectoryService.closeCursor(cursorRef.current).catch(() => undefined);
      const ac = new AbortController();
      abortRef.current = ac;
      const p = await DirectoryService.search.with({ signal: ac.signal })({ domainId, baseDn: base, scope, filter, attributes: attrs, pageSize: PAGE, maxResults: MAX_RESULTS, cursor });
      cursorRef.current = p.done ? "" : (p.cursor ?? "");
      setRows((r) => (more ? [...r, ...p.entries] : p.entries));
      setPage((s) => ({ cursor: p.cursor ?? "", done: p.done, truncated: !!p.truncated, ms: (more ? (s?.ms ?? 0) : 0) + p.elapsedMs, pages: (more ? (s?.pages ?? 0) : 0) + 1 }));
    } catch (e) {
      setErr(toAppError(e));
    } finally {
      setRunning(false);
    }
  };

  // 保存的查询
  const saved = useQuery({ queryKey: ["ldap-queries", domainId], queryFn: () => DirectoryService.listQueries(domainId), enabled: !!domainId });
  const [qname, setQname] = useState("");
  const [msg, setMsg] = useState("");
  // 写入已执行但结果审计没写进去：不是「失败」，要明确告诉用户，免得重复提交。
  const [auditNotice, setAuditNotice] = useState(false);
  const save = useMutation({
    mutationFn: () => DirectoryService.saveQuery({ id: "", domainId, name: qname.trim(), baseDn: base, scope, filter, attributes: attrs }),
    onSuccess: (q) => {
      setMsg(t("ldap.saved.saved", { name: q.name }));
      setQname("");
      void qc.invalidateQueries({ queryKey: ["ldap-queries", domainId] });
    },
    onError: (e) => setErr(toAppError(e)),
  });
  const del = useMutation({
    mutationFn: (id: string) => DirectoryService.deleteQuery(id),
    onSuccess: () => {
      setMsg(t("ldap.saved.deleted"));
      void qc.invalidateQueries({ queryKey: ["ldap-queries", domainId] });
    },
    onError: (e) => setErr(toAppError(e)),
  });
  const pick = (id: string) => {
    const q = saved.data?.find((x) => x.id === id);
    if (!q) return;
    setBaseDn(q.baseDn);
    setScope(SCOPES.includes(q.scope as never) ? (q.scope as (typeof SCOPES)[number]) : "sub");
    setFilter(q.filter);
    setAttrTxt(q.attributes.join(", "));
  };

  const cols = useMemo(() => ["name", "objectClass", ...attrs], [attrs]);
  const grid = { gridTemplateColumns: `minmax(140px,1.2fr) minmax(90px,.7fr) minmax(200px,2fr)${attrs.map(() => " minmax(100px,1fr)").join("")}` };

  const stateKey = conn ? (`ldap.state.${conn.state}` as MessageKey) : null;
  const filterBad = check && !check.ok;

  return (
    <div className="flex h-full min-h-0 flex-col gap-3 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-lg font-semibold">{t("ldap.title")}</h1>
        <Select aria-label={t("ldap.domain")} value={domainId} onChange={(e) => onDomain(e.target.value)} className="h-8 w-56">
          {domains.map((d) => (
            <option key={d.id} value={d.id}>
              {d.name}
            </option>
          ))}
        </Select>
        {stateKey ? <Badge variant={conn?.state === "connected" ? "success" : "warning"}>{t(stateKey)}</Badge> : connect.isFetching ? <Badge variant="outline">{t("ldap.connecting")}</Badge> : null}
        {conn?.server ? <span className="text-xs text-muted-foreground">{conn.server}</span> : null}
        {disconnected || connect.error ? (
          <Button size="sm" variant="outline" disabled={connect.isFetching} onClick={() => void connect.refetch()}>
            {t("ldap.reconnect")}
          </Button>
        ) : null}
        <Badge variant="outline">{t("ldap.readOnlySearch")}</Badge>
        <div className="ml-auto flex items-center gap-2">
          <LdifImportButton domainId={domainId} onDone={() => setEpoch((n) => n + 1)} />
          <LdifExportButton domainId={domainId} defaultBase={base} defaultScope={scope} defaultFilter={filter} />
        </div>
      </div>

      {connect.error ? <ErrorState error={toAppError(connect.error)} /> : null}
      {err ? <ErrorState error={err} title={t("common.opFailed")} /> : null}
      {auditNotice ? (
        <p role="alert" className="text-sm text-danger">
          {t("ldap.write.auditFailed")}
        </p>
      ) : null}

      <div className="space-y-2 rounded-lg border p-3">
        <div className="grid grid-cols-[1fr_auto_1fr] items-end gap-2">
          <label className="text-xs text-muted-foreground">
            {t("ldap.baseDn")}
            <TextInput aria-label={t("ldap.baseDn")} value={base} onChange={(e) => setBaseDn(e.target.value)} className="mt-1 font-mono text-xs" />
          </label>
          <div role="group" aria-label={t("ldap.scope")} className="flex gap-1">
            {SCOPES.map((s) => (
              <Button key={s} variant={scope === s ? "default" : "outline"} size="sm" aria-pressed={scope === s} onClick={() => setScope(s)}>
                {t(`ldap.scope.${s}` as MessageKey)}
              </Button>
            ))}
          </div>
          <label className="text-xs text-muted-foreground">
            {t("ldap.attributes")}
            <TextInput aria-label={t("ldap.attributes")} value={attrTxt} onChange={(e) => setAttrTxt(e.target.value)} className="mt-1 font-mono text-xs" placeholder="sAMAccountName, mail" />
          </label>
        </div>
        <div className="flex items-center gap-2">
          <TextInput
            aria-label={t("ldap.filter")}
            aria-invalid={filterBad || undefined}
            value={filter}
            spellCheck={false}
            onChange={(e) => setFilter(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && !filterBad && void run(false)}
            className={`font-mono text-sm ${filterBad ? "border-destructive" : ""}`}
          />
          {check ? <Badge variant={check.ok ? "success" : "destructive"}>{check.ok ? t("ldap.filter.valid") : t("ldap.filter.invalid")}</Badge> : null}
          <Button onClick={() => void run(false)} disabled={running || !!filterBad || !canRun(conn?.state)}>
            <Play />
            {t("ldap.run")}
          </Button>
        </div>
        {check?.ok && check.reads && lang === "zh-CN" ? <div className="text-xs text-muted-foreground">{t("ldap.filter.reads", { text: check.reads })}</div> : null}
        {filterBad && check?.issue ? (
          <div role="alert" className="text-xs text-destructive">
            {t("ldap.filter.at", { pos: check.issue.pos + 1, message: filterIssueText(check.issue, lang, t) })}
          </div>
        ) : null}
        {check?.sensitive?.length ? <Notice tone="warning">{t("ldap.filter.sensitive", { names: check.sensitive.join(", ") })}</Notice> : null}
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-muted-foreground">{t("ldap.templates")}</span>
          {TEMPLATES.map((tp) => (
            <Button key={tp.key} variant="outline" size="sm" className="text-xs" onClick={() => setFilter(tp.filter)}>
              {t(`ldap.tpl.${tp.key}` as MessageKey)}
            </Button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Bookmark className="size-4 text-muted-foreground" />
          <Select aria-label={t("ldap.saved")} value="" onChange={(e) => pick(e.target.value)} className="h-8 w-56">
            <option value="">{saved.data?.length ? t("ldap.saved.pick") : t("ldap.saved.none")}</option>
            {(saved.data ?? []).map((q) => (
              <option key={q.id} value={q.id}>
                {q.name}
              </option>
            ))}
          </Select>
          <TextInput aria-label={t("ldap.saved.name")} placeholder={t("ldap.saved.name")} value={qname} onChange={(e) => setQname(e.target.value)} className="h-8 w-48" />
          <Button variant="outline" size="sm" disabled={!qname.trim() || !!filterBad || save.isPending} onClick={() => save.mutate()}>
            {t("ldap.saved.save")}
          </Button>
          {saved.data?.map((q) => (
            <span key={q.id} className="inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-xs">
              {q.name}
              <button type="button" aria-label={`${t("common.delete")} ${q.name}`} onClick={() => del.mutate(q.id)}>
                <Trash2 className="size-3" />
              </button>
            </span>
          ))}
          {msg ? <span className="text-xs text-muted-foreground">{msg}</span> : null}
        </div>
      </div>

      <div className="grid min-h-0 flex-1 grid-cols-[260px_1fr_380px] gap-3">
        <div className="min-h-0 overflow-hidden rounded-lg border">
          {domainId ? <DirTree domainId={domainId} conn={conn} selected={selected} onSelect={setSelected} onError={onError} epoch={epoch} /> : null}
        </div>

        <div className="flex min-h-0 flex-col overflow-hidden rounded-lg border">
          <div className="flex items-center gap-2 border-b px-3 py-2 text-xs">
            <span className="font-medium uppercase tracking-wide text-muted-foreground">{t("ldap.results")}</span>
            {page ? <Badge variant="secondary">{rows.length}</Badge> : null}
            {page ? <span className="text-muted-foreground">{t("ldap.results.summary", { n: rows.length, ms: page.ms, pages: page.pages })}</span> : null}
            <div className="ml-auto flex items-center gap-1" title={t("ldap.exportNote")}>
              <Download className="size-3.5 text-muted-foreground" />
              <span>{t("ldap.export")}</span>
              <Button variant="outline" size="sm" disabled={!rows.length} onClick={() => download("results.csv", "text/csv", toCsv(rows, cols))}>
                {t("ldap.export.csv")}
              </Button>
              <Button variant="outline" size="sm" disabled={!rows.length} onClick={() => download("results.ldif", "text/plain", toLdif(rows))}>
                {t("ldap.export.ldif")}
              </Button>
            </div>
          </div>
          {truncatedValues ? <div className="border-b border-warning-border bg-warning-subtle px-3 py-1.5 text-xs">{t("ldap.results.valuesTruncated", { n: LIST_VALUES_PER_ATTR })}</div> : null}
          {page?.truncated ? <div className="border-b border-warning-border bg-warning-subtle px-3 py-1.5 text-xs">{t("ldap.results.truncated", { n: MAX_RESULTS })}</div> : null}
          {!page ? (
            <div className="p-4 text-sm text-muted-foreground">{t("ldap.results.idle")}</div>
          ) : rows.length === 0 ? (
            <div className="p-4 text-sm text-muted-foreground">{t("ldap.results.empty")}</div>
          ) : (
            <>
              <div className="grid gap-2 border-b px-3 py-1.5 text-xs font-medium text-muted-foreground" style={grid}>
                <span>{t("ldap.col.name")}</span>
                <span>{t("ldap.col.class")}</span>
                <span>{t("ldap.col.dn")}</span>
                {attrs.map((a) => (
                  <span key={a}>{a}</span>
                ))}
              </div>
              <VirtualList
                label={t("ldap.results")}
                className="min-h-0 flex-1"
                items={rows}
                rowHeight={ROW}
                render={(r) => (
                  <button
                    type="button"
                    onClick={() => setSelected(r.dn)}
                    className={`grid h-full w-full items-center gap-2 px-3 text-left text-xs ${selected === r.dn ? "bg-accent" : "hover:bg-accent/50"}`}
                    style={grid}
                  >
                    <span className="truncate">{entryName(r)}</span>
                    <span className="truncate text-muted-foreground">{className(r)}</span>
                    <span className="truncate font-mono text-[11px]" title={r.dn}>
                      {r.dn}
                    </span>
                    {attrs.map((a) => (
                      <span key={a} className="truncate">
                        {entryValues(r, a).join("; ")}
                      </span>
                    ))}
                  </button>
                )}
              />
            </>
          )}
          {page && !page.done ? (
            <div className="border-t p-2">
              <Button variant="outline" size="sm" disabled={running} onClick={() => void run(true)}>
                {t("ldap.results.more")}
              </Button>
            </div>
          ) : null}
        </div>

        <div className="min-h-0 overflow-hidden rounded-lg border">
          <EntryPanel
            key={`${domainId}|${selected}|${epoch}`}
            domainId={domainId}
            dn={selected}
            onError={onError}
            onChanged={(kind, r) => {
              setEpoch((n) => n + 1);
              setAuditNotice(!!r.auditFailed);
              if (kind === "delete") setSelected(parentDn(selected));
              else if (kind === "rename" || kind === "move") setSelected(r.dn);
            }}
          />
        </div>
      </div>
    </div>
  );
}
