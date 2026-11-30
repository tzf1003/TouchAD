import { useMutation, useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import { DomainService, type CertDTO, type DomainDTO, type PinDTO, type PinMismatchDTO } from "@/mygo";

const DECLINED = "access.confirm_declined";
const MAX_PINS = 2;

/** 64 位十六进制 → 大写、冒号分隔（与原生确认框、Windows 证书管理器的显示一致，便于逐字节带外核对）。纯文本。 */
export function fmtFingerprint(hex: string): string {
  return (hex.toUpperCase().match(/.{1,2}/g) ?? []).join(":");
}

const day = (iso: string) => (iso ? iso.slice(0, 10) : "—");

function Fingerprint({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <span className="text-muted-foreground">{label}</span>
      <div className="break-all font-mono text-xs">{value ? fmtFingerprint(value) : "—"}</div>
    </div>
  );
}

function ExpiryBadge({ expiry }: { expiry: string }) {
  const { t } = useI18n();
  if (expiry === "expired") return <Badge variant="destructive">{t("pin.expiry.expired")}</Badge>;
  if (expiry === "soon") return <Badge variant="warning">{t("pin.expiry.soon")}</Badge>;
  return null;
}

/** 域详情里的「已固定证书」：按服务器主机列出 pin，提供固定 / 替换 / 加备用 / 移除。指纹与确认都在 Go 侧完成，这里只发起请求。 */
export function PinPanel({ domain, onError, onNotice }: { domain: DomainDTO; onError: (e: AppError | null) => void; onNotice: (s: string | null) => void }) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const done = async () => {
    onError(null);
    await qc.invalidateQueries({ queryKey: ["domains"] });
  };
  const fail = (e: unknown) => {
    const ae = toAppError(e);
    if (ae.code === DECLINED) {
      onNotice(t("common.cancelled"));
      onError(null);
      return;
    }
    onNotice(null);
    onError(ae);
  };
  const pin = useMutation({
    mutationFn: (a: { host: string; mode: "replace" | "add" }) => DomainService.pinCertificate(domain.id, a.host, a.mode),
    onSuccess: done,
    onError: fail,
  });
  const unpin = useMutation({
    mutationFn: (a: { host: string; spki: string }) => DomainService.unpinCertificate(domain.id, a.host, a.spki),
    onSuccess: done,
    onError: fail,
  });

  if (domain.transport === "ldap") {
    return domain.tlsPins.length ? <Notice tone="warning">{t("pin.plaintextNote")}</Notice> : null;
  }
  const hosts = domain.servers.map((s) => s.host).filter(Boolean);
  if (hosts.length === 0) return null;
  const busy = pin.isPending || unpin.isPending;
  return (
    <div className="space-y-2 rounded-md border p-3" aria-label={t("pin.title")}>
      <div className="flex items-center gap-2 text-sm font-medium">
        <KeyRound className="size-4" />
        {t("pin.title")}
      </div>
      <p className="text-xs text-muted-foreground">{t("pin.hint")}</p>
      {hosts.map((host) => {
        const pins = domain.tlsPins.filter((p) => p.host.toLowerCase() === host.toLowerCase());
        return (
          <div key={host} className="space-y-1.5 border-t pt-2 text-sm first:border-t-0 first:pt-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono">{host}</span>
              {pins.length === 0 ? <span className="text-muted-foreground">{t("pin.none")}</span> : null}
              <div className="ml-auto flex gap-1">
                {pins.length === 0 ? (
                  <Button size="sm" variant="outline" disabled={busy} onClick={() => pin.mutate({ host, mode: "replace" })}>
                    {t("pin.pinThis")}
                  </Button>
                ) : (
                  <>
                    <Button size="sm" variant="outline" disabled={busy} onClick={() => pin.mutate({ host, mode: "replace" })}>
                      {t("pin.replace")}
                    </Button>
                    {pins.length < MAX_PINS ? (
                      <Button size="sm" variant="outline" disabled={busy} onClick={() => pin.mutate({ host, mode: "add" })}>
                        {t("pin.addSpare")}
                      </Button>
                    ) : null}
                  </>
                )}
              </div>
            </div>
            {pins.map((p: PinDTO, i) => (
              <div key={p.spkiSha256} className="space-y-1 rounded border bg-muted/30 p-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={i === 0 ? "success" : "secondary"}>{i === 0 ? t("pin.current") : t("pin.spare")}</Badge>
                  <ExpiryBadge expiry={p.expiry} />
                  <span className="text-xs text-muted-foreground">
                    {p.subject || "—"} · {t("pin.validUntil", { date: day(p.notAfter) })}
                  </span>
                  <Button size="sm" variant="ghost" className="ml-auto" disabled={busy} onClick={() => unpin.mutate({ host, spki: p.spkiSha256 })}>
                    {t("pin.remove")}
                  </Button>
                </div>
                <Fingerprint label={t("pin.spki")} value={p.spkiSha256} />
                {p.reissuedAt ? <p className="text-xs text-muted-foreground">{t("pin.reissued", { date: day(p.reissuedAt) })}</p> : null}
              </div>
            ))}
          </div>
        );
      })}
    </div>
  );
}

function CertColumn({ title, cert }: { title: string; cert: { subject: string; issuer: string; notBefore: string; notAfter: string; spkiSha256: string; certSha256: string } }) {
  const { t } = useI18n();
  return (
    <div className="min-w-0 space-y-1 rounded border p-2 text-sm">
      <div className="font-medium">{title}</div>
      <div className="break-words">{cert.subject || "—"}</div>
      <div className="break-words text-xs text-muted-foreground">
        {t("pin.issuer")}: {cert.issuer || "—"}
      </div>
      <div className="text-xs text-muted-foreground">
        {day(cert.notBefore)} → {day(cert.notAfter)}
      </div>
      <Fingerprint label={t("pin.spki")} value={cert.spkiSha256} />
      {cert.certSha256 ? <Fingerprint label={t("pin.cert")} value={cert.certSha256} /> : null}
    </div>
  );
}

/**
 * pin 不符的诊断卡：并排显示已固定的与对端这次出示的证书。
 * 出路只有「核对后替换 pin」与「导入 CA」；有意不提供「跳过证书校验」（pin 优先，开了也不会放行）。
 */
export function PinMismatchCard({ domain, mismatch, onChanged }: { domain: DomainDTO; mismatch: PinMismatchDTO; onChanged: () => void }) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const [err, setErr] = useState<AppError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const replace = useMutation({
    mutationFn: () => DomainService.pinCertificate(domain.id, mismatch.host, "replace"),
    onSuccess: async () => {
      setErr(null);
      await qc.invalidateQueries({ queryKey: ["domains"] });
      onChanged();
    },
    onError: (e) => {
      const ae = toAppError(e);
      if (ae.code === DECLINED) {
        setNotice(t("common.cancelled"));
        setErr(null);
      } else {
        setNotice(null);
        setErr(ae);
      }
    },
  });
  const peer: CertDTO = mismatch.peer;
  const pinned = mismatch.pinned[0];
  return (
    <div className="space-y-2 rounded-md border border-destructive/50 p-3" role="alert">
      <div className="font-medium text-destructive">{t("pin.mismatch.title", { host: mismatch.host })}</div>
      <p className="text-sm">{t("pin.mismatch.body")}</p>
      <div className="grid grid-cols-2 gap-2">
        {pinned ? <CertColumn title={t("pin.mismatch.pinned")} cert={pinned} /> : null}
        <CertColumn title={t("pin.mismatch.peer")} cert={peer} />
      </div>
      <p className="text-xs text-muted-foreground">{t("pin.mismatch.exits")}</p>
      {notice ? <Notice>{notice}</Notice> : null}
      {err ? <ErrorState error={err} title={t("common.opFailed")} /> : null}
      <Button size="sm" variant="outline" disabled={replace.isPending} onClick={() => replace.mutate()}>
        {t("pin.mismatch.replace")}
      </Button>
    </div>
  );
}

/**
 * 诊断里的「按指纹固定此证书」（UI-DESIGN 3.2）：TLS 校验失败（内部 CA / 自签）且不是 pin 不符时出现，只对已保存的域。
 * 点击后由 Go 侧取指纹并弹原生确认框；页面不传指纹。
 */
export function PinFromDiagnostics({ domain, server, onChanged }: { domain: DomainDTO; server?: string; onChanged: () => void }) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const [err, setErr] = useState<AppError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const host = domain.servers.find((s) => s.host.toLowerCase() === (server ?? "").toLowerCase())?.host ?? domain.servers[0]?.host ?? "";
  const run = useMutation({
    mutationFn: () => DomainService.pinCertificate(domain.id, host, "replace"),
    onSuccess: async () => {
      setErr(null);
      await qc.invalidateQueries({ queryKey: ["domains"] });
      onChanged();
    },
    onError: (e) => {
      const ae = toAppError(e);
      setNotice(ae.code === DECLINED ? t("common.cancelled") : null);
      setErr(ae.code === DECLINED ? null : ae);
    },
  });
  if (!host || domain.transport === "ldap") return null;
  return (
    <div className="space-y-2">
      <p className="text-xs text-muted-foreground">{t("pin.diag.hint")}</p>
      {notice ? <Notice>{notice}</Notice> : null}
      {err ? <ErrorState error={err} title={t("common.opFailed")} /> : null}
      <Button size="sm" variant="outline" disabled={run.isPending} onClick={() => run.mutate()}>
        <KeyRound />
        {t("pin.diag.pin", { host })}
      </Button>
    </div>
  );
}
