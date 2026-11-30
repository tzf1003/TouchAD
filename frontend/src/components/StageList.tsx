import { CircleCheck, CircleMinus, CircleX } from "lucide-react";
import { useI18n, type MessageKey } from "@/i18n";
import type { StageDTO } from "@/mygo";

const KNOWN = new Set(["dns", "tcp", "tls", "kerberos", "bind", "rootdse"]);

/** 连接测试的分阶段结果：每个阶段的耗时与失败原因（后端已脱敏），全部按纯文本渲染。 */
export function StageList({ stages }: { stages: StageDTO[] }) {
  const { t, errorText } = useI18n();
  return (
    <ol className="space-y-1.5 text-sm" aria-label="stages">
      {stages.map((s, i) => {
        const Icon = s.status === "ok" ? CircleCheck : s.status === "failed" ? CircleX : CircleMinus;
        const name = KNOWN.has(s.stage) ? t(`domains.stage.${s.stage}` as MessageKey) : s.stage;
        const status = ["ok", "failed", "skipped"].includes(s.status) ? t(`domains.stage.status.${s.status}` as MessageKey) : s.status;
        return (
          <li key={`${s.server}-${s.stage}-${i}`} className="flex items-start gap-2">
            <Icon className={s.status === "ok" ? "mt-0.5 size-4 text-success" : s.status === "failed" ? "mt-0.5 size-4 text-destructive" : "mt-0.5 size-4 text-muted-foreground"} />
            <div className="min-w-0">
              <span className="font-medium">{name}</span> <span className="text-muted-foreground">{status} · {s.elapsedMs} ms · {s.server}</span>
              {s.detail ? <div className="truncate font-mono text-xs text-muted-foreground">{s.detail}</div> : null}
              {s.error ? (
                <div className="text-destructive">
                  {errorText(s.error.code) ?? s.error.message}
                  {s.error.hint && !errorText(s.error.code) ? <span className="text-muted-foreground"> — {s.error.hint}</span> : null}
                  <span className="ml-2 font-mono text-xs text-muted-foreground">{s.error.code}</span>
                </div>
              ) : null}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
