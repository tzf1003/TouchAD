import { Upload } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Check, Field, TextArea, TextInput } from "@/components/ui/field";
import { useI18n, type MessageKey } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import {
  AssetService,
  type Asset,
  type AssetFileDTO,
  type ImportPreview,
  type ImportResult,
  type ManualInput,
} from "@/mygo";

export interface ManualAssetDialogProps {
  open: boolean;
  editing?: Asset | null;
  onClose: () => void;
  onSaved: (asset: Asset, created: boolean) => void;
}

function ManualAssetForm({
  editing,
  onClose,
  onSaved,
}: Omit<ManualAssetDialogProps, "open">) {
  const { t } = useI18n();
  const isLdap = editing?.source === "ldap";
  const [hostname, setHostname] = useState(editing?.hostname ?? "");
  const [fqdn, setFqdn] = useState(editing?.fqdn ?? "");
  const [ip, setIp] = useState(editing?.ip ?? "");
  const [os, setOs] = useState(editing?.os ?? "");
  const [osVersion, setOsVersion] = useState(editing?.osVersion ?? "");
  const [domainName, setDomainName] = useState(editing?.domainName ?? "");
  const [ou, setOu] = useState(editing?.ou ?? "");
  const [tagsText, setTagsText] = useState(editing?.tags.join(", ") ?? "");
  const [note, setNote] = useState(editing?.note ?? "");
  const [busy, setBusy] = useState(false);
  const [declined, setDeclined] = useState(false);
  const [err, setErr] = useState<AppError | null>(null);

  async function submit() {
    if (busy) return;
    setBusy(true);
    setErr(null);
    setDeclined(false);
    const tags = tagsText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const input: ManualInput = {
      hostname: hostname.trim(),
      fqdn: fqdn.trim(),
      ip: ip.trim(),
      os: os.trim(),
      osVersion: osVersion.trim(),
      domainName: domainName.trim(),
      ou: ou.trim(),
      note: note.trim(),
      tags,
    };
    try {
      const saved = editing
        ? await AssetService.update(editing.id, input)
        : await AssetService.create(input);
      onSaved(saved, !editing);
    } catch (e) {
      const appErr = toAppError(e);
      if (appErr.code === "access.confirm_declined") {
        setDeclined(true);
      } else {
        setErr(appErr);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open onOpenChange={(o) => (!o && !busy ? onClose() : undefined)}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {editing ? t("computers.manual.editTitle") : t("computers.manual.createTitle")}
          </DialogTitle>
          <DialogDescription>{t("computers.manual.description")}</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field id="asset-hostname" label={t("computers.manual.hostname")}>
              <TextInput
                id="asset-hostname"
                className="font-mono"
                value={hostname}
                disabled={busy || isLdap}
                onChange={(e) => setHostname(e.target.value)}
              />
            </Field>
            <Field id="asset-ip" label={t("computers.manual.ip")}>
              <TextInput
                id="asset-ip"
                className="font-mono"
                value={ip}
                disabled={busy}
                onChange={(e) => setIp(e.target.value)}
              />
            </Field>
          </div>
          {!isLdap ? (
            <>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Field id="asset-fqdn" label={t("computers.manual.fqdn")}>
                  <TextInput
                    id="asset-fqdn"
                    className="font-mono"
                    value={fqdn}
                    disabled={busy}
                    onChange={(e) => setFqdn(e.target.value)}
                  />
                </Field>
                <Field id="asset-domain" label={t("computers.manual.domainName")}>
                  <TextInput
                    id="asset-domain"
                    value={domainName}
                    disabled={busy}
                    onChange={(e) => setDomainName(e.target.value)}
                  />
                </Field>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Field id="asset-os" label={t("computers.manual.os")}>
                  <TextInput id="asset-os" value={os} disabled={busy} onChange={(e) => setOs(e.target.value)} />
                </Field>
                <Field id="asset-osver" label={t("computers.manual.osVersion")}>
                  <TextInput
                    id="asset-osver"
                    value={osVersion}
                    disabled={busy}
                    onChange={(e) => setOsVersion(e.target.value)}
                  />
                </Field>
              </div>
              <Field id="asset-ou" label={t("computers.manual.ou")}>
                <TextInput id="asset-ou" value={ou} disabled={busy} onChange={(e) => setOu(e.target.value)} />
              </Field>
              <Field id="asset-tags" label={t("computers.manual.tags")}>
                <TextInput
                  id="asset-tags"
                  value={tagsText}
                  disabled={busy}
                  onChange={(e) => setTagsText(e.target.value)}
                />
              </Field>
              <Field id="asset-note" label={t("computers.manual.note")}>
                <TextArea id="asset-note" rows={2} value={note} disabled={busy} onChange={(e) => setNote(e.target.value)} />
              </Field>
            </>
          ) : null}
          {declined ? <Notice>{t("common.cancelled")}</Notice> : null}
          {err ? <ErrorState error={err} title={t("common.opFailed")} /> : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button disabled={busy || hostname.trim() === ""} onClick={() => void submit()}>
            {t("computers.manual.save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function ManualAssetDialog({ open, ...rest }: ManualAssetDialogProps) {
  if (!open) return null;
  return <ManualAssetForm key={rest.editing?.id ?? "new"} {...rest} />;
}

export interface AssetImportDialogProps {
  open: boolean;
  onClose: () => void;
  onImported: (result: ImportResult) => void;
}

function AssetImportDialogInner({ onClose, onImported }: Omit<AssetImportDialogProps, "open">) {
  const { t } = useI18n();
  const [file, setFile] = useState<AssetFileDTO | null>(null);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [skipInvalid, setSkipInvalid] = useState(false);
  const [busy, setBusy] = useState(false);
  const [declined, setDeclined] = useState(false);
  const [err, setErr] = useState<AppError | null>(null);
  const handleRef = useRef("");

  useEffect(() => {
    return () => {
      if (handleRef.current) {
        void AssetService.releaseImportFile(handleRef.current).catch(() => {});
        handleRef.current = "";
      }
    };
  }, []);

  async function pick() {
    setBusy(true);
    setErr(null);
    setDeclined(false);
    try {
      const picked = await AssetService.pickImportFile();
      if (!picked.handle) return;
      if (handleRef.current && handleRef.current !== picked.handle) {
        void AssetService.releaseImportFile(handleRef.current).catch(() => {});
      }
      handleRef.current = picked.handle;
      setFile(picked);
      // 换文件时先清掉上一份文件的预览：新文件预览失败时，界面不能留着旧摘要去提交新文件。
      setPreview(null);
      const pv = await AssetService.importPreview(picked.handle);
      setPreview(pv);
    } catch (e) {
      setErr(toAppError(e));
    } finally {
      setBusy(false);
    }
  }

  async function submit() {
    if (!file?.handle || !preview || busy) return;
    setBusy(true);
    setErr(null);
    setDeclined(false);
    try {
      const res = await AssetService.import(file.handle, {
        expectDigest: preview.digest,
        skipInvalid,
      });
      void AssetService.releaseImportFile(file.handle).catch(() => {});
      handleRef.current = "";
      onImported(res);
    } catch (e) {
      const appErr = toAppError(e);
      if (appErr.code === "access.confirm_declined") {
        setDeclined(true);
      } else {
        setErr(appErr);
      }
    } finally {
      setBusy(false);
    }
  }

  const canSubmit = Boolean(file?.handle && preview && !busy && (preview.invalid === 0 || skipInvalid));

  return (
    <Dialog open onOpenChange={(o) => (!o && !busy ? onClose() : undefined)}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("computers.import.title")}</DialogTitle>
          <DialogDescription>{t("computers.import.description")}</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" disabled={busy} onClick={() => void pick()}>
              <Upload />
              {t("computers.import.pick")}
            </Button>
            {file ? (
              <span className="selectable text-xs text-muted-foreground">
                {t("computers.import.file", { name: file.name, size: file.size })}
              </span>
            ) : null}
          </div>

          {preview ? (
            <div className="space-y-3">
              <div className="space-y-1 rounded-md border bg-sunken p-2.5 text-xs">
                <p className="font-medium text-foreground">
                  {t("computers.import.summary", {
                    total: preview.total,
                    create: preview.create,
                    update: preview.update,
                    unchanged: preview.unchanged,
                    invalid: preview.invalid,
                  })}
                </p>
                <p className="selectable font-mono text-muted-foreground" title={preview.digest}>
                  {t("computers.import.digest", { digest: `${preview.digest.slice(0, 12)}…` })}
                </p>
                {preview.ignoredColumns.length > 0 ? (
                  <p className="text-muted-foreground">
                    {t("computers.import.ignoredCols", { cols: preview.ignoredColumns.join(", ") })}
                  </p>
                ) : null}
              </div>

              {preview.rows.length > 0 ? (
                <div className="max-h-56 overflow-auto rounded-md border">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead className="sticky top-0 border-b bg-sunken text-muted-foreground">
                      <tr>
                        <th className="px-2 py-1 whitespace-nowrap">{t("computers.import.col.line")}</th>
                        <th className="px-2 py-1 whitespace-nowrap">{t("computers.import.col.hostname")}</th>
                        <th className="px-2 py-1 whitespace-nowrap">{t("computers.import.col.action")}</th>
                        <th className="px-2 py-1">{t("computers.import.col.detail")}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y">
                      {preview.rows.map((r) => (
                        <tr key={`${r.line}-${r.hostname}`}>
                          <td className="px-2 py-1 tabular-nums">{r.line}</td>
                          <td className="selectable px-2 py-1 font-mono">{r.hostname || t("common.none")}</td>
                          <td className="px-2 py-1 whitespace-nowrap">
                            <Badge
                              variant={
                                r.action === "error"
                                  ? "destructive"
                                  : r.action === "create"
                                    ? "success"
                                    : r.action === "update"
                                      ? "info"
                                      : "secondary"
                              }
                            >
                              {t(`computers.import.action.${r.action}` as MessageKey)}
                            </Badge>
                          </td>
                          <td className="px-2 py-1 text-muted-foreground">
                            {r.errors && r.errors.length > 0
                              ? r.errors.map((e) => (e.field ? `${e.field}: ${e.message}` : e.message)).join("; ")
                              : r.warnings && r.warnings.length > 0
                                ? r.warnings.join("; ")
                                : t("common.none")}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : null}

              {preview.invalid > 0 ? (
                <Check
                  id="asset-import-skip"
                  label={t("computers.import.skipInvalid")}
                  checked={skipInvalid}
                  disabled={busy}
                  onChange={setSkipInvalid}
                />
              ) : null}
            </div>
          ) : null}

          {declined ? <Notice>{t("common.cancelled")}</Notice> : null}
          {err ? <ErrorState error={err} title={t("common.opFailed")} /> : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button disabled={!canSubmit} onClick={() => void submit()}>
            {t("computers.import.submit")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function AssetImportDialog({ open, ...rest }: AssetImportDialogProps) {
  if (!open) return null;
  return <AssetImportDialogInner {...rest} />;
}
