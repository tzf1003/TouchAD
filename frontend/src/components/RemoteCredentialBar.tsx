import { Settings2 } from "lucide-react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Field, Select } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import type { AppError } from "@/lib/errors";
import type { CredentialDTO } from "@/mygo";

export interface RemoteCredentialBarProps {
  credentialId: string;
  onCredentialChange: (id: string) => void;
  credentials: readonly CredentialDTO[];
  /** 设备远程连接是否已配置（有连接参数）。 */
  configured: boolean;
  protocol?: string;
  /** 读取设备连接配置失败时的错误。 */
  connError: AppError | null;
  /** 设备连接配置是否已读取成功。 */
  connLoaded: boolean;
  onConfigure: () => void;
}

/**
 * 远程操作（终端、进程、服务）共用的凭据选择与连接配置入口。
 * 所有远程 Tab 都在这里选凭据，避免每个 Tab 各自一套入口。
 */
export function RemoteCredentialBar({
  credentialId,
  onCredentialChange,
  credentials,
  configured,
  protocol,
  connError,
  connLoaded,
  onConfigure,
}: RemoteCredentialBarProps) {
  const { t } = useI18n();
  return (
    <Card>
      <CardContent className="space-y-3 py-3">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="min-w-60 flex-1">
            <Field id="detail-cred" label={t("rm.credential")}>
              <Select id="detail-cred" value={credentialId} onChange={(e) => onCredentialChange(e.target.value)}>
                <option value="">{t("rm.credential.placeholder")}</option>
                {credentials.map((c) => (
                  <option key={c.id} value={c.id}>
                    {`${c.name} (${c.username})`}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <Button size="sm" variant="outline" onClick={onConfigure}>
            <Settings2 />
            {configured ? t("rm.conn.edit") : t("rm.conn.configure")}
          </Button>
        </div>
        {connError ? <ErrorState error={connError} /> : null}
        {connLoaded && !configured ? <Notice tone="warning">{t("rm.notConfigured")}</Notice> : null}
        {configured && protocol === "winrm" ? <Notice>{t("rm.winrmNote")}</Notice> : null}
      </CardContent>
    </Card>
  );
}
