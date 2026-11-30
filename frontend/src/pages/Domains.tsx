import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Play, Plus } from "lucide-react";
import { useEffect, useState } from "react";
import { Channel } from "mygo-runtime";
import { DeleteButton } from "@/components/DeleteButton";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { TrustPanel } from "@/components/TrustPanel";
import { PinFromDiagnostics, PinMismatchCard, PinPanel } from "@/components/PinPanel";
import { StageList } from "@/components/StageList";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Check, Field, Select, TextArea, TextInput } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import { CredentialService, DomainService, events, type DomainDTO, type DomainInputDTO, type StageDTO, type TestResultDTO } from "@/mygo";

const DECLINED = "access.confirm_declined";

/** 新建域的安全默认值：加密传输、校验证书、不允许明文绑定。 */
export function emptyInput(): DomainInputDTO {
  return {
    name: "", dnsName: "", baseDn: "", netbiosName: "", servers: [], port: 0, transport: "ldaps", useGc: false, authType: "simple",
    credentialId: "", realm: "", kdcs: [], tlsCaPem: "", timeoutSec: 10, tlsSkipVerify: false, allowPlaintextBind: false, readOnly: true,
  };
}

function toInput(d: DomainDTO): DomainInputDTO {
  // 显式取字段而不是解构丢弃：新增只读字段不会被误当成输入，新增输入字段漏拷时类型检查会报错。
  return {
    name: d.name, dnsName: d.dnsName, baseDn: d.baseDn, netbiosName: d.netbiosName, servers: d.servers, port: d.port,
    transport: d.transport, useGc: d.useGc, authType: d.authType, credentialId: d.credentialId, realm: d.realm, kdcs: d.kdcs,
    tlsCaPem: d.tlsCaPem, timeoutSec: d.timeoutSec, tlsSkipVerify: d.tlsSkipVerify, allowPlaintextBind: d.allowPlaintextBind, readOnly: d.readOnly,
  };
}

export function parseServers(text: string): { host: string; addr?: string }[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => {
      const [host, addr] = l.split("=").map((x) => x.trim());
      return addr ? { host: host ?? "", addr } : { host: host ?? "" };
    });
}

export function serversText(s: { host: string; addr?: string }[]): string {
  return s.map((x) => (x.addr ? `${x.host}=${x.addr}` : x.host)).join("\n");
}

const lines = (t: string) => t.split("\n").map((l) => l.trim()).filter(Boolean);

function DomainBadges({ d }: { d: DomainDTO }) {
  const { t } = useI18n();
  return (
    <div className="flex flex-wrap gap-1">
      {d.readOnly ? <Badge variant="outline">{t("domains.badge.readOnly")}</Badge> : null}
      {d.tlsSkipVerify ? <Badge variant="destructive">{t("domains.badge.skipVerify")}</Badge> : null}
      {d.allowPlaintextBind ? <Badge variant="destructive">{t("domains.badge.plaintext")}</Badge> : null}
    </div>
  );
}

/** 测试结果面板：阶段列表 + 结论。阶段经 Channel 实时推送，结束后以返回值为准。 */
function TestPanel({ stages, result, running, domain }: { stages: StageDTO[]; result: TestResultDTO | null; running: boolean; domain?: DomainDTO }) {
  const { t, errorText } = useI18n();
  if (!running && stages.length === 0 && !result) return null;
  const shown = result?.stages.length ? result.stages : stages;
  return (
    <div className="space-y-2 rounded-md border p-3">
      {running ? <p className="text-sm text-muted-foreground">{t("domains.testing")}</p> : null}
      <StageList stages={shown} />
      {result ? (
        <p className={result.ok ? "text-sm font-medium text-success" : "text-sm font-medium text-danger"}>
          {result.ok ? t("domains.test.ok", { ms: result.elapsedMs }) : (result.error ? (errorText(result.error.code) ?? result.error.message) : t("domains.test.failed"))}
          {result.ok ? ` · ${result.secure ? t("domains.test.secure") : t("domains.test.insecure")}` : ""}
        </p>
      ) : null}
      {result?.auditFailed ? <p role="alert" className="text-sm text-danger">{t("domains.test.auditFailed")}</p> : null}
      {result?.pinMismatch && domain ? <PinMismatchCard domain={domain} mismatch={result.pinMismatch} onChanged={() => undefined} /> : null}
      {domain && result && !result.ok && !result.pinMismatch && result.error?.code.startsWith("ldap.tls.") ? (
        <PinFromDiagnostics domain={domain} server={result.server} onChanged={() => undefined} />
      ) : null}
      {result?.discovery ? (
        <p className="text-sm text-muted-foreground">{t("domains.discovered", { dns: result.discovery.dnsName || "—", netbios: result.discovery.netbiosName || "—" })}</p>
      ) : null}
    </div>
  );
}

function DomainForm({ domain, onDone, onCancel }: { domain: DomainDTO | null; onDone: () => void; onCancel: () => void }) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const saved = domain ? toInput(domain) : emptyInput();
  const [form, setForm] = useState<DomainInputDTO>(saved);
  const [serversTxt, setServersTxt] = useState(serversText(saved.servers));
  const [kdcsTxt, setKdcsTxt] = useState(saved.kdcs.join("\n"));
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<AppError | null>(null);
  const [stages, setStages] = useState<StageDTO[]>([]);
  const [result, setResult] = useState<TestResultDTO | null>(null);
  const [running, setRunning] = useState(false);
  const creds = useQuery({ queryKey: ["credentials"], queryFn: () => CredentialService.list() });

  const set = <K extends keyof DomainInputDTO>(k: K, v: DomainInputDTO[K]) => setForm((f) => ({ ...f, [k]: v }));
  const payload = (): DomainInputDTO => ({ ...form, servers: parseServers(serversTxt), kdcs: lines(kdcsTxt), port: Number(form.port) || 0, timeoutSec: Number(form.timeoutSec) || 10 });

  const save = useMutation({
    mutationFn: () => (domain ? DomainService.update(domain.id, payload()) : DomainService.create(payload())),
    onSuccess: async () => {
      setError(null);
      await qc.invalidateQueries({ queryKey: ["domains"] });
      onDone();
    },
    onError: (e) => {
      const ae = toAppError(e);
      if (ae.code === DECLINED) {
        // 原生确认框被取消：安全开关恢复为已保存的值（新建则为安全默认），并明确提示「已取消」。
        setForm((f) => ({ ...f, tlsSkipVerify: saved.tlsSkipVerify, allowPlaintextBind: saved.allowPlaintextBind, readOnly: saved.readOnly }));
        setNotice(t("common.cancelled"));
        setError(null);
        return;
      }
      setNotice(null);
      setError(ae);
    },
  });

  const run = async (call: (diag: Channel<StageDTO>) => Promise<TestResultDTO>) => {
    setRunning(true);
    setStages([]);
    setResult(null);
    setError(null);
    try {
      const res = await call(new Channel<StageDTO>((s) => setStages((cur) => [...cur, s])));
      setResult(res);
      return res;
    } catch (e) {
      setError(toAppError(e));
      return null;
    } finally {
      setRunning(false);
    }
  };

  const discover = async () => {
    const res = await run((ch) => DomainService.discover(payload(), ch));
    const d = res?.discovery;
    if (d) {
      setForm((f) => ({ ...f, dnsName: f.dnsName || d.dnsName, baseDn: f.baseDn || d.baseDn, netbiosName: f.netbiosName || d.netbiosName }));
    }
  };

  const kerberos = form.authType === "kerberos";
  return (
    <Card>
      <CardHeader>
        <CardTitle>{domain ? t("domains.edit") : t("domains.new")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-2 gap-4">
          <Field id="d-name" label={t("domains.field.name")}>
            <TextInput id="d-name" value={form.name} onChange={(e) => set("name", e.target.value)} />
          </Field>
          <Field id="d-dns" label={t("domains.field.dnsName")}>
            <TextInput id="d-dns" value={form.dnsName} onChange={(e) => set("dnsName", e.target.value)} />
          </Field>
          <Field id="d-base" label={t("domains.field.baseDn")}>
            <TextInput id="d-base" value={form.baseDn} onChange={(e) => set("baseDn", e.target.value)} />
          </Field>
          <Field id="d-netbios" label={t("domains.field.netbios")}>
            <TextInput id="d-netbios" value={form.netbiosName} onChange={(e) => set("netbiosName", e.target.value)} />
          </Field>
          <Field id="d-servers" label={t("domains.field.servers")}>
            <TextArea id="d-servers" value={serversTxt} onChange={(e) => setServersTxt(e.target.value)} />
          </Field>
          <div className="space-y-4">
            <Field id="d-transport" label={t("domains.field.transport")}>
              <Select id="d-transport" value={form.transport} onChange={(e) => set("transport", e.target.value)}>
                <option value="ldaps">{t("domains.transport.ldaps")}</option>
                <option value="starttls">{t("domains.transport.starttls")}</option>
                <option value="ldap">{t("domains.transport.ldap")}</option>
              </Select>
            </Field>
            <Field id="d-port" label={t("domains.field.port")}>
              <TextInput id="d-port" type="number" min={0} max={65535} value={form.port} onChange={(e) => set("port", Number(e.target.value))} />
            </Field>
          </div>
          <Field id="d-auth" label={t("domains.field.authType")}>
            <Select id="d-auth" value={form.authType} onChange={(e) => set("authType", e.target.value)}>
              <option value="simple">{t("domains.auth.simple")}</option>
              <option value="kerberos">{t("domains.auth.kerberos")}</option>
            </Select>
          </Field>
          <Field id="d-cred" label={t("domains.field.credential")}>
            <Select id="d-cred" value={form.credentialId} onChange={(e) => set("credentialId", e.target.value)}>
              <option value="">{t("domains.credential.none")}</option>
              {creds.data?.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.username})
                </option>
              ))}
            </Select>
          </Field>
          {kerberos ? (
            <>
              <Field id="d-realm" label={t("domains.field.realm")}>
                <TextInput id="d-realm" value={form.realm} onChange={(e) => set("realm", e.target.value)} />
              </Field>
              <Field id="d-kdcs" label={t("domains.field.kdcs")}>
                <TextArea id="d-kdcs" value={kdcsTxt} onChange={(e) => setKdcsTxt(e.target.value)} />
              </Field>
            </>
          ) : null}
          <Field id="d-ca" label={t("domains.field.caPem")}>
            <TextArea id="d-ca" value={form.tlsCaPem} onChange={(e) => set("tlsCaPem", e.target.value)} />
          </Field>
          <Field id="d-timeout" label={t("domains.field.timeout")}>
            <TextInput id="d-timeout" type="number" min={1} max={120} value={form.timeoutSec} onChange={(e) => set("timeoutSec", Number(e.target.value))} />
          </Field>
        </div>

        <fieldset className="space-y-2 rounded-md border p-3">
          <Check id="d-gc" label={t("domains.field.useGc")} checked={form.useGc} onChange={(v) => set("useGc", v)} />
          <Check id="d-ro" label={t("domains.field.readOnly")} checked={form.readOnly} onChange={(v) => set("readOnly", v)} />
          <Check id="d-skip" label={t("domains.field.skipVerify")} checked={form.tlsSkipVerify} onChange={(v) => set("tlsSkipVerify", v)} />
          <Check id="d-plain" label={t("domains.field.plaintext")} checked={form.allowPlaintextBind} onChange={(v) => set("allowPlaintextBind", v)} />
          <p className="text-xs text-muted-foreground">{t("domains.securityNote")}</p>
        </fieldset>
        {form.allowPlaintextBind ? <Notice tone="warning">{t("domains.warn.plaintext")}</Notice> : null}
        {form.tlsSkipVerify ? <Notice tone="warning">{t("domains.warn.skipVerify")}</Notice> : null}

        {notice ? <Notice>{notice}</Notice> : null}
        {error ? <ErrorState error={error} title={t("common.opFailed")} /> : null}
        <TestPanel stages={stages} result={result} running={running} />

        <div className="flex flex-wrap gap-2">
          <Button onClick={() => save.mutate()} disabled={save.isPending || running}>
            {t("common.save")}
          </Button>
          <Button variant="outline" onClick={() => void run((ch) => DomainService.testDraft(payload(), ch))} disabled={running}>
            {t("domains.testDraft")}
          </Button>
          <Button variant="outline" onClick={() => void discover()} disabled={running}>
            {t("domains.discover")}
          </Button>
          <Button variant="ghost" onClick={onCancel}>
            {t("common.cancel")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

function StatusBadge({ d }: { d: DomainDTO }) {
  const { t } = useI18n();
  if (d.lastTestStatus === "ok") return <Badge variant="success">{t("domains.status.ok")}</Badge>;
  if (d.lastTestStatus === "tls_error") return <Badge variant="destructive" title={d.lastTestError}>{t("domains.status.tlsError")}</Badge>;
  if (d.lastTestStatus === "failed") return <Badge variant="destructive" title={d.lastTestError}>{t("domains.status.failed")}</Badge>;
  return <Badge variant="secondary">{t("domains.status.untested")}</Badge>;
}

export function Domains() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const [editing, setEditing] = useState<DomainDTO | "new" | null>(null);
  const [testing, setTesting] = useState<{ id: string; stages: StageDTO[]; result: TestResultDTO | null; running: boolean } | null>(null);
  const [opError, setOpError] = useState<AppError | null>(null);
  const [opNotice, setOpNotice] = useState<string | null>(null);
  const list = useQuery({ queryKey: ["domains"], queryFn: () => DomainService.list() });

  useEffect(() => {
    const off = events.domainStatus.on(() => void qc.invalidateQueries({ queryKey: ["domains"] }));
    return () => off();
  }, [qc]);

  const test = async (d: DomainDTO) => {
    setTesting({ id: d.id, stages: [], result: null, running: true });
    setOpError(null);
    try {
      const res = await DomainService.test(d.id, new Channel<StageDTO>((s) => setTesting((cur) => (cur ? { ...cur, stages: [...cur.stages, s] } : cur))));
      setTesting((cur) => (cur ? { ...cur, result: res, running: false } : cur));
    } catch (e) {
      setOpError(toAppError(e));
      setTesting(null);
    }
    await qc.invalidateQueries({ queryKey: ["domains"] });
  };

  const remove = useMutation({
    mutationFn: (d: DomainDTO) => DomainService.delete(d.id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["domains"] }),
    onError: (e) => setOpError(toAppError(e)),
  });

  if (editing) {
    return (
      <div className="mx-auto max-w-4xl">
        <DomainForm domain={editing === "new" ? null : editing} onDone={() => setEditing(null)} onCancel={() => setEditing(null)} />
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-5xl space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">{t("domains.title")}</h1>
        <Button onClick={() => setEditing("new")}>
          <Plus />
          {t("domains.new")}
        </Button>
      </div>
      {list.isError ? <ErrorState error={toAppError(list.error)} /> : null}
      {opError ? <ErrorState error={opError} title={t("common.opFailed")} /> : null}
      {opNotice ? <Notice>{opNotice}</Notice> : null}
      {list.data?.length === 0 ? <p className="text-sm text-muted-foreground">{t("domains.empty")}</p> : null}
      <div className="space-y-3">
        {list.data?.map((d) => (
          <Card key={d.id}>
            <CardContent className="space-y-3 pt-6">
              <div className="flex flex-wrap items-center gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-medium">{d.name}</span>
                    <StatusBadge d={d} />
                  </div>
                  <div className="truncate text-sm text-muted-foreground">
                    {d.dnsName || "—"} · {d.servers.map((s) => s.host).join(", ")}:{d.effectivePort} · {d.transport} · {d.authType}
                  </div>
                  <DomainBadges d={d} />
                </div>
                <div className="flex gap-1">
                  <Button size="sm" variant="outline" onClick={() => void test(d)} disabled={testing?.running}>
                    <Play />
                    {t("common.test")}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => setEditing(d)}>
                    <Pencil />
                    {t("common.edit")}
                  </Button>
                  <DeleteButton name={d.name} onConfirm={() => remove.mutate(d)} />
                </div>
              </div>
              {d.allowPlaintextBind ? <Notice tone="warning">{t("domains.warn.plaintext")}</Notice> : null}
              {d.tlsSkipVerify ? <Notice tone="warning">{t("domains.warn.skipVerify")}</Notice> : null}
              {d.tlsPins.some((p) => p.expiry !== "ok") ? <Notice tone="warning">{t("pin.expiry.warn")}</Notice> : null}
              <PinPanel domain={d} onError={setOpError} onNotice={setOpNotice} />
              <TrustPanel domainId={d.id} />
              {testing?.id === d.id ? <TestPanel stages={testing.stages} result={testing.result} running={testing.running} domain={d} /> : null}
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}
