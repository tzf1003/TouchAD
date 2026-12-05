import { useId, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Button } from "@/components/ui/button";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Check, Field, Select, TextArea, TextInput } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import { DeviceConnService, type CredentialDTO, type DeviceConnDTO } from "@/mygo";

export interface DeviceConnDialogProps {
  open: boolean;
  assetId: string;
  hostname: string;
  current?: DeviceConnDTO;
  credentials: CredentialDTO[];
  readOnly: boolean;
  onClose: () => void;
  onSaved: (cfg: DeviceConnDTO) => void;
  onDeleted: () => void;
}

function DeviceConnForm({
  assetId,
  hostname,
  current,
  credentials,
  readOnly,
  onClose,
  onSaved,
  onDeleted,
}: Omit<DeviceConnDialogProps, "open">) {
  const { t } = useI18n();
  const roId = useId();
  const configured = current?.configured === true;
  const [protocol, setProtocol] = useState<"ssh" | "winrm">(configured && current.protocol === "winrm" ? "winrm" : "ssh");
  const [port, setPort] = useState(configured && current.port > 0 ? String(current.port) : "");
  const [https, setHttps] = useState(configured ? current.https : true);
  const [winrmAuth, setWinrmAuth] = useState<"ntlm" | "kerberos" | "basic">(
    configured && (current.winrmAuth === "kerberos" || current.winrmAuth === "basic") ? current.winrmAuth : "ntlm",
  );
  const [skipVerify, setSkipVerify] = useState(configured ? current.skipVerify : false);
  const [caPem, setCaPem] = useState(configured ? current.caPem : "");
  const [defaultCredentialId, setDefaultCredentialId] = useState(configured ? current.defaultCredentialId : "");
  const [busy, setBusy] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [declined, setDeclined] = useState(false);
  const [err, setErr] = useState<AppError | null>(null);

  const defaultPort = protocol === "ssh" ? 22 : https ? 5986 : 5985;

  async function save() {
    if (readOnly || busy) return;
    setBusy(true);
    setErr(null);
    setDeclined(false);
    const dto: DeviceConnDTO = {
      assetId,
      configured: true,
      protocol,
      port: port.trim() === "" ? 0 : Number(port),
      https: protocol === "winrm" ? https : false,
      winrmAuth: protocol === "winrm" ? winrmAuth : "",
      skipVerify: protocol === "winrm" && https ? skipVerify : false,
      caPem: protocol === "winrm" && https ? caPem : "",
      defaultCredentialId,
    };
    try {
      const saved = await DeviceConnService.save(dto);
      onSaved(saved);
    } catch (e) {
      const appErr = toAppError(e);
      if (appErr.code === "access.confirm_declined") {
        setDeclined(true);
        // 取消原生确认后把高风险开关恢复为已保存状态（默认关）。
        setSkipVerify(configured ? current.skipVerify : false);
      } else {
        setErr(appErr);
      }
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (readOnly || busy) return;
    setBusy(true);
    setErr(null);
    setDeclined(false);
    try {
      await DeviceConnService.delete(assetId);
      setConfirmDelete(false);
      onDeleted();
    } catch (e) {
      setConfirmDelete(false);
      setErr(toAppError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Dialog open onOpenChange={(o) => (!o && !busy ? onClose() : undefined)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("devconn.title")}</DialogTitle>
            <DialogDescription>{t("devconn.description", { name: hostname })}</DialogDescription>
          </DialogHeader>
          <DialogBody className="space-y-3">
            {readOnly ? (
              <Notice tone="warning">
                <span id={roId}>{t("devconn.readOnlyHint")}</span>
              </Notice>
            ) : null}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field id="devconn-protocol" label={t("devconn.protocol")}>
                <Select
                  id="devconn-protocol"
                  value={protocol}
                  disabled={readOnly || busy}
                  onChange={(e) => setProtocol(e.target.value as "ssh" | "winrm")}
                >
                  <option value="ssh">{t("devconn.protocol.ssh")}</option>
                  <option value="winrm">{t("devconn.protocol.winrm")}</option>
                </Select>
              </Field>

              <Field id="devconn-port" label={t("devconn.port")}>
                <TextInput
                  id="devconn-port"
                  inputMode="numeric"
                  disabled={readOnly || busy}
                  placeholder={t("devconn.portPlaceholder", { port: defaultPort })}
                  value={port}
                  onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))}
                />
              </Field>
            </div>

            <Field id="devconn-cred" label={t("devconn.defaultCred")}>
              <Select
                id="devconn-cred"
                value={defaultCredentialId}
                disabled={readOnly || busy}
                onChange={(e) => setDefaultCredentialId(e.target.value)}
              >
                <option value="">{t("devconn.defaultCredNone")}</option>
                {credentials.map((c) => (
                  <option key={c.id} value={c.id}>
                    {`${c.name} (${c.username})`}
                  </option>
                ))}
              </Select>
            </Field>

            {protocol === "winrm" ? (
              <div className="space-y-3 rounded-md border bg-sunken p-3">
                <Check
                  id="devconn-https"
                  label={t("devconn.https")}
                  checked={https}
                  disabled={readOnly || busy}
                  onChange={(on) => {
                    setHttps(on);
                    if (!on) {
                      setSkipVerify(false);
                      if (winrmAuth === "basic") setWinrmAuth("ntlm");
                    }
                  }}
                />

                <Field id="devconn-auth" label={t("devconn.winrmAuth")}>
                  <Select
                    id="devconn-auth"
                    value={winrmAuth}
                    disabled={readOnly || busy}
                    onChange={(e) => setWinrmAuth(e.target.value as "ntlm" | "kerberos" | "basic")}
                  >
                    <option value="ntlm">{t("devconn.winrmAuth.ntlm")}</option>
                    <option value="kerberos">{t("devconn.winrmAuth.kerberos")}</option>
                    {https ? <option value="basic">{t("devconn.winrmAuth.basic")}</option> : null}
                  </Select>
                </Field>

                {https ? (
                  <>
                    <Field id="devconn-ca" label={t("devconn.caPem")}>
                      <TextArea
                        id="devconn-ca"
                        rows={3}
                        disabled={readOnly || busy}
                        value={caPem}
                        onChange={(e) => setCaPem(e.target.value)}
                      />
                    </Field>
                    <div className="space-y-1">
                      <Check
                        id="devconn-skip-verify"
                        label={t("devconn.skipVerify")}
                        checked={skipVerify}
                        disabled={readOnly || busy}
                        onChange={setSkipVerify}
                      />
                      <p className="text-xs text-muted-foreground">{t("devconn.skipVerifyHint")}</p>
                    </div>
                  </>
                ) : null}
              </div>
            ) : null}

            {declined ? <Notice>{t("common.cancelled")}</Notice> : null}
            {err ? <ErrorState error={err} title={t("common.opFailed")} /> : null}
          </DialogBody>
          <DialogFooter className="justify-between">
            <div>
              {configured ? (
                <Button
                  variant="destructive-outline"
                  disabled={readOnly || busy}
                  aria-describedby={readOnly ? roId : undefined}
                  onClick={() => setConfirmDelete(true)}
                >
                  {t("devconn.delete")}
                </Button>
              ) : null}
            </div>
            <div className="flex gap-2">
              <Button variant="outline" disabled={busy} onClick={onClose}>
                {t("common.cancel")}
              </Button>
              <Button disabled={readOnly || busy} aria-describedby={readOnly ? roId : undefined} onClick={() => void save()}>
                {t("devconn.save")}
              </Button>
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={confirmDelete} onOpenChange={(o) => (!o && !busy ? setConfirmDelete(false) : undefined)}>
        <AlertDialogContent>
          <DialogHeader>
            <AlertDialogTitle>{t("devconn.deleteConfirmTitle")}</AlertDialogTitle>
            <AlertDialogDescription>{t("devconn.deleteConfirmBody", { name: hostname })}</AlertDialogDescription>
          </DialogHeader>
          <DialogFooter>
            <AlertDialogCancel asChild>
              <Button variant="outline" disabled={busy} onClick={() => setConfirmDelete(false)}>
                {t("common.cancel")}
              </Button>
            </AlertDialogCancel>
            <Button variant="destructive" disabled={busy} onClick={() => void remove()}>
              {t("devconn.delete")}
            </Button>
          </DialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

/**
 * 设备远程连接配置对话框（DeviceConnService.Save / Delete）：
 * 刻意不含主机地址、realm 或 KDC 输入——拨号目标只来自台账并经 Guard 判定。
 * 勾选跳过证书校验时由 Go 侧 access.Confirmer 弹系统原生确认框，取消后回复原状并提示「已取消」。
 */
export function DeviceConnDialog({ open, ...rest }: DeviceConnDialogProps) {
  if (!open) return null;
  return <DeviceConnForm key={`${rest.assetId}:${rest.current?.updatedAt ?? ""}`} {...rest} />;
}
