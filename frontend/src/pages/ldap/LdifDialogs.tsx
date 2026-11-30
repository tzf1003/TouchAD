import { useQuery } from "@tanstack/react-query";
import { FileDown, FileUp } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Check, Field, Select, TextInput } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { useAccessState } from "@/lib/access";
import { toAppError, type AppError } from "@/lib/errors";
import { DirectoryService, events, LdifService, type LdifExportResultDTO, type LdifFileDTO, type LdifPlanDTO, type LdifProgressDTO, type LdifResultDTO } from "@/mygo";

/*
 * LDIF 导入 / 导出（#19）。
 * - 文件只经 Go 侧的原生对话框选择/保存，页面拿到的是句柄，拿不到路径。
 * - 导入分三步：选文件 → 预览（试运行，列出每条记录的变更，不写目录）→ 确认导入（高风险：随后弹出系统原生确认框）。
 * - 预览里的 DN、属性与值、失败原因都来自文件/目录，一律按纯文本渲染。
 */

const MAX_SHOWN = 200;

function fmtSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}

type Stage = "idle" | "previewing" | "previewed" | "running" | "done";

export function LdifImportButton({ domainId, onDone }: { domainId: string; onDone?: () => void }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
        <FileUp className="size-3.5" />
        {t("ldif.import.open")}
      </Button>
      {open ? <ImportDialog domainId={domainId} onClose={() => setOpen(false)} onDone={onDone} /> : null}
    </>
  );
}

function ImportDialog({ domainId, onClose, onDone }: { domainId: string; onClose: () => void; onDone?: () => void }) {
  const { t, lang } = useI18n();
  const access = useAccessState();
  const readOnly = access.data?.readOnly ?? true;
  const [file, setFile] = useState<LdifFileDTO | null>(null);
  const [plan, setPlan] = useState<LdifPlanDTO | null>(null);
  const [stage, setStage] = useState<Stage>("idle");
  const [err, setErr] = useState<AppError | null>(null);
  const [skipInvalid, setSkipInvalid] = useState(false);
  const [cont, setCont] = useState(false);
  const [progress, setProgress] = useState<LdifProgressDTO | null>(null);
  const [result, setResult] = useState<LdifResultDTO | null>(null);
  const fileRef = useRef<LdifFileDTO | null>(null);
  useEffect(() => {
    fileRef.current = file;
  }, [file]);

  useEffect(() => events.ldifProgress.on((p) => setProgress(p)), []);
  // 关闭时释放句柄（导入进行中不允许关闭，见 onOpenChange）。
  useEffect(
    () => () => {
      const h = fileRef.current?.handle;
      if (h) void LdifService.releaseFile(h).catch(() => undefined);
    },
    [],
  );

  const preview = async (f: LdifFileDTO) => {
    setStage("previewing");
    setErr(null);
    setPlan(null);
    setResult(null);
    try {
      setPlan(await LdifService.preview(domainId, f.handle));
      setStage("previewed");
    } catch (e) {
      setErr(toAppError(e));
      setStage("idle");
    }
  };

  const pick = async () => {
    setErr(null);
    try {
      const f = await LdifService.pickFile();
      if (!f.handle) return; // 操作员取消
      if (file?.handle) void LdifService.releaseFile(file.handle).catch(() => undefined);
      setFile(f);
      await preview(f);
    } catch (e) {
      setErr(toAppError(e));
    }
  };

  const run = async () => {
    if (!file || !plan) return;
    setStage("running");
    setErr(null);
    setProgress({ done: 0, total: plan.counts.total, failed: 0, skipped: 0 });
    try {
      const r = await LdifService.import(domainId, file.handle, { planDigest: plan.planDigest, skipInvalid, continueOnError: cont });
      setResult(r);
      setStage("done");
      onDone?.();
    } catch (e) {
      setErr(toAppError(e));
      setStage("previewed");
    }
  };

  const running = stage === "running";
  const c = plan?.counts;
  const blockedByInvalid = !!c && c.invalid > 0 && !skipInvalid;
  const nothing = !!c && c.total - c.invalid - c.skipped <= 0;
  const tooManyHighRisk = !!plan && plan.highRiskLimit > 0 && plan.counts.highRisk > plan.highRiskLimit;
  const canRun = stage === "previewed" && !!plan && plan.secure && !readOnly && !blockedByInvalid && !nothing && !tooManyHighRisk;

  return (
    <Dialog open onOpenChange={(o) => !o && !running && onClose()}>
      <DialogContent className="max-w-3xl" aria-describedby="ldif-import-desc">
        <DialogHeader>
          <DialogTitle>{t("ldif.import.title")}</DialogTitle>
          <DialogDescription id="ldif-import-desc">{t("ldif.import.desc")}</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="outline" onClick={() => void pick()} disabled={running || stage === "previewing"}>
              {file ? t("ldif.import.pickAgain") : t("ldif.import.pick")}
            </Button>
            {file ? (
              <span className="text-xs text-muted-foreground">
                {file.name} · {fmtSize(file.size)}
              </span>
            ) : null}
            {file && !running ? (
              <Button size="sm" variant="ghost" onClick={() => void preview(file)} disabled={stage === "previewing"}>
                {t("ldif.import.repreview")}
              </Button>
            ) : null}
          </div>
          {err ? <ErrorState error={err} title={t("common.opFailed")} /> : null}
          {stage === "previewing" ? <p className="text-sm text-muted-foreground">{t("ldif.import.previewing")}</p> : null}

          {plan && c ? (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant="outline">{t("ldif.import.dryRun")}</Badge>
                <Badge>{t("ldif.count.total", { n: c.total })}</Badge>
                <Badge variant="secondary">{t("ldif.count.add", { n: c.add })}</Badge>
                <Badge variant="secondary">{t("ldif.count.modify", { n: c.modify })}</Badge>
                <Badge variant="secondary">{t("ldif.count.delete", { n: c.delete })}</Badge>
                <Badge variant="secondary">{t("ldif.count.rename", { n: c.rename })}</Badge>
                {c.skipped > 0 ? <Badge variant="outline">{t("ldif.count.skipped", { n: c.skipped })}</Badge> : null}
                {c.invalid > 0 ? <Badge variant="destructive">{t("ldif.count.invalid", { n: c.invalid })}</Badge> : null}
                {c.highRisk > 0 ? <Badge variant="warning">{t("ldif.count.highRisk", { n: c.highRisk })}</Badge> : null}
                <span className="ml-auto font-mono text-xs text-muted-foreground" title={plan.digest}>
                  SHA-256 {plan.digest.slice(0, 12)}
                </span>
              </div>

              {plan.risks.length > 0 ? (
                <div className="rounded-md border border-warning-border bg-warning-subtle px-3 py-2 text-xs">
                  <p className="font-medium">{t("ldif.import.risks")}</p>
                  <ul className="list-disc pl-5">
                    {plan.risks.map((r) => (
                      <li key={r.text}>
                        {lang === "zh-CN" ? r.text : r.textEn} ({t("ldif.import.records", { n: r.count })})
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
              {!plan.secure ? <p role="alert" className="text-sm text-danger">{t("ldif.import.insecure")}</p> : null}
              {readOnly ? <p role="alert" className="text-sm text-danger">{t("ldif.import.readOnly")}</p> : null}
              {tooManyHighRisk && plan ? (
                <p role="alert" className="text-sm text-danger">
                  {t("ldif.import.tooManyHighRisk", { n: plan.counts.highRisk, max: plan.highRiskLimit })}
                </p>
              ) : null}
              {plan.itemsTruncated ? <p className="text-xs text-muted-foreground">{t("ldif.import.listTruncated")}</p> : null}

              <ul aria-label={t("ldif.import.items")} className="max-h-72 divide-y overflow-y-auto rounded-md border text-xs">
                {plan.items.slice(0, MAX_SHOWN).map((it) => (
                  <li key={it.index} className="space-y-1 px-3 py-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-muted-foreground">#{it.index} · {t("ldif.import.line", { n: it.line })}</span>
                      {it.type ? <Badge variant="secondary">{t(`ldif.type.${it.type}` as never)}</Badge> : null}
                      {it.status === "invalid" ? <Badge variant="destructive">{t("ldif.status.invalid")}</Badge> : null}
                      {it.status === "skip" ? <Badge variant="outline">{t("ldif.status.skip")}</Badge> : null}
                      {it.highRisk ? <Badge variant="warning">{t("ldif.status.highRisk")}</Badge> : null}
                      <span className="break-all font-mono">{it.dn}</span>
                    </div>
                    {it.reason ? <p className="text-danger">{it.reason}</p> : null}
                    {it.lines.length > 0 ? <pre className="max-h-24 overflow-auto whitespace-pre-wrap break-all rounded bg-muted px-2 py-1 font-mono">{it.lines.join("\n")}</pre> : null}
                  </li>
                ))}
              </ul>
              {plan.items.length > MAX_SHOWN ? <p className="text-xs text-muted-foreground">{t("ldif.import.shownFirst", { n: MAX_SHOWN, total: plan.items.length })}</p> : null}

              {stage !== "done" ? (
                <div className="space-y-1.5">
                  <Check id="ldif-skip" label={t("ldif.import.skipInvalid")} checked={skipInvalid} onChange={setSkipInvalid} disabled={running || c.invalid === 0} />
                  <Check id="ldif-cont" label={t("ldif.import.continueOnError")} checked={cont} onChange={setCont} disabled={running} />
                </div>
              ) : null}
            </div>
          ) : null}

          {running && progress ? (
            <div role="status" aria-live="polite" className="space-y-1">
              <progress className="h-2 w-full" max={Math.max(progress.total, 1)} value={progress.done} aria-label={t("ldif.import.progress")} />
              <p className="text-xs text-muted-foreground">{t("ldif.import.progressText", { done: progress.done, total: progress.total, failed: progress.failed })}</p>
            </div>
          ) : null}

          {result ? <ImportResult r={result} /> : null}
        </DialogBody>
        <DialogFooter>
          {running ? (
            <Button variant="outline" onClick={() => void LdifService.cancelImport().catch(() => undefined)}>
              {t("ldif.import.stop")}
            </Button>
          ) : (
            <Button variant="outline" onClick={onClose}>
              {stage === "done" ? t("common.close") : t("common.cancel")}
            </Button>
          )}
          {stage !== "done" ? (
            <Button onClick={() => void run()} disabled={!canRun || running}>
              {t("ldif.import.run", { n: c ? c.total - c.invalid - c.skipped : 0 })}
            </Button>
          ) : null}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ImportResult({ r }: { r: LdifResultDTO }) {
  const { t } = useI18n();
  const bad = r.failed > 0 || r.stopped;
  return (
    <div role="status" className={`space-y-2 rounded-md border px-3 py-2 text-sm ${bad ? "border-warning-border bg-warning-subtle" : "border-success-border bg-success-subtle"}`}>
      <p className="font-medium">{bad ? t("ldif.result.partial") : t("ldif.result.ok")}</p>
      <p>{t("ldif.result.summary", { ok: r.succeeded, failed: r.failed, skipped: r.skipped, notExecuted: r.notExecuted })}</p>
      {r.stopped ? <p>{t("ldif.result.stopped")}{r.stopReason ? `：${r.stopReason}` : ""}</p> : null}
      {r.auditFailed > 0 ? <p role="alert" className="text-danger">{t("ldif.result.auditFailed", { n: r.auditFailed })}</p> : null}
      {r.failures.length > 0 ? (
        <ul aria-label={t("ldif.result.failures")} className="max-h-40 divide-y overflow-y-auto rounded border bg-card text-xs">
          {r.failures.map((f) => (
            <li key={f.index} className="px-2 py-1">
              <span className="text-muted-foreground">#{f.index} · {t("ldif.import.line", { n: f.line })} · </span>
              <span className="break-all font-mono">{f.dn}</span>
              <p className="text-danger">{f.message} <span className="font-mono text-muted-foreground">{f.code}</span></p>
            </li>
          ))}
        </ul>
      ) : null}
      {r.failuresTruncated ? <p className="text-xs text-muted-foreground">{t("ldif.result.failuresTruncated")}</p> : null}
    </div>
  );
}

/* ---------- 导出 ---------- */

const SCOPES = ["base", "one", "sub"] as const;

export function LdifExportButton({ domainId, defaultBase, defaultScope, defaultFilter }: { domainId: string; defaultBase: string; defaultScope: string; defaultFilter: string }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
        <FileDown className="size-3.5" />
        {t("ldif.export.open")}
      </Button>
      {open ? <ExportDialog domainId={domainId} base={defaultBase} scope={defaultScope} filter={defaultFilter} onClose={() => setOpen(false)} /> : null}
    </>
  );
}

function ExportDialog({ domainId, base, scope, filter, onClose }: { domainId: string; base: string; scope: string; filter: string; onClose: () => void }) {
  const { t } = useI18n();
  const [b, setB] = useState(base);
  const [sc, setSc] = useState(SCOPES.includes(scope as never) ? scope : "sub");
  const [f, setF] = useState(filter || "(objectClass=*)");
  const [attrs, setAttrs] = useState("");
  const [max, setMax] = useState("10000");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<AppError | null>(null);
  const [res, setRes] = useState<LdifExportResultDTO | null>(null);
  const chk = useQuery({ queryKey: ["ldif-filter", domainId, f], queryFn: () => DirectoryService.validateFilter(domainId, f), retry: false });
  const bad = chk.data && !chk.data.ok;

  const go = async () => {
    setBusy(true);
    setErr(null);
    setRes(null);
    try {
      const n = Number.parseInt(max, 10);
      const r = await LdifService.export({
        domainId,
        baseDn: b.trim(),
        scope: sc,
        filter: f.trim() || "(objectClass=*)",
        attributes: attrs.split(/[,\s]+/).filter(Boolean),
        maxResults: Number.isFinite(n) && n > 0 ? n : 0,
      });
      if (!r.cancelled) setRes(r);
    } catch (e) {
      setErr(toAppError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(o) => !o && !busy && onClose()}>
      <DialogContent aria-describedby="ldif-export-desc">
        <DialogHeader>
          <DialogTitle>{t("ldif.export.title")}</DialogTitle>
          <DialogDescription id="ldif-export-desc">{t("ldif.export.desc")}</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <Field id="ldif-ex-base" label={t("ldap.baseDn")}>
            <TextInput id="ldif-ex-base" value={b} onChange={(e) => setB(e.target.value)} spellCheck={false} />
          </Field>
          <Field id="ldif-ex-scope" label={t("ldap.scope")}>
            <Select id="ldif-ex-scope" value={sc} onChange={(e) => setSc(e.target.value)}>
              {SCOPES.map((s) => (
                <option key={s} value={s}>
                  {t(`ldap.scope.${s}` as never)}
                </option>
              ))}
            </Select>
          </Field>
          <Field id="ldif-ex-filter" label={t("ldap.filter")}>
            <TextInput id="ldif-ex-filter" value={f} onChange={(e) => setF(e.target.value)} spellCheck={false} aria-invalid={!!bad} className="font-mono" />
          </Field>
          <Field id="ldif-ex-attrs" label={t("ldif.export.attrs")} hint={t("ldif.export.attrsHint")}>
            <TextInput id="ldif-ex-attrs" value={attrs} onChange={(e) => setAttrs(e.target.value)} spellCheck={false} />
          </Field>
          <Field id="ldif-ex-max" label={t("ldif.export.max")}>
            <TextInput id="ldif-ex-max" inputMode="numeric" value={max} onChange={(e) => setMax(e.target.value)} />
          </Field>
          <p className="rounded-md border bg-muted px-3 py-2 text-xs">{t("ldif.export.sensitive")}</p>
          {err ? <ErrorState error={err} title={t("common.opFailed")} /> : null}
          {res ? (
            <div role="status" className="space-y-1 rounded-md border border-success-border bg-success-subtle px-3 py-2 text-sm">
              <p className="font-medium">{t("ldif.export.done", { n: res.entries, name: res.name })}</p>
              <p className="text-xs">{res.excludedAttributes.length > 0 ? t("ldif.export.excluded", { list: res.excludedAttributes.join(", ") }) : t("ldif.export.noneExcluded")}</p>
              {res.truncated ? <p className="text-xs text-warning">{t("ldif.export.truncated")}</p> : null}
            </div>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={busy}>
            {t("common.close")}
          </Button>
          <Button onClick={() => void go()} disabled={busy || !!bad || !b.trim()}>
            {busy ? t("ldif.export.running") : t("ldif.export.run")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
