import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Field, Select, TextInput } from "@/components/ui/field";
import { useI18n, type MessageKey } from "@/i18n";
import { toAppError } from "@/lib/errors";
import { AuditService, events, type AuditRecordDTO, type AuditVerifyDTO } from "@/mygo";

const PAGE = 50;

/** 一次请求的审计视图：决定记录 + 结果记录按 requestId 合并。 */
export interface AuditRow {
  requestId: string;
  decision?: AuditRecordDTO;
  outcome?: AuditRecordDTO;
  /** 用于排序与展示的代表记录（决定记录优先，其次结果记录）。 */
  head: AuditRecordDTO;
}

/**
 * 合并规则（ARCHITECTURE §8.3 两段式审计）：同一 requestId 的 decision 与 outcome 合成一行；
 * 只有 decision 且结果为 allowed（放行但没有后续结果）→ 界面显示「结果未知」，因为程序可能在操作中途退出。
 * 被拒绝（denied）的决定本身就是终态，不算未知。
 */
export function mergeRows(records: AuditRecordDTO[]): AuditRow[] {
  const byId = new Map<string, AuditRow>();
  const order: string[] = [];
  for (const r of records) {
    const key = r.requestId || `seq-${r.seq}`;
    let row = byId.get(key);
    if (!row) {
      row = { requestId: key, head: r };
      byId.set(key, row);
      order.push(key);
    }
    if (r.phase === "outcome") row.outcome = r;
    else row.decision = r;
    row.head = row.decision ?? row.outcome ?? r;
  }
  return order.map((k) => byId.get(k)!);
}

export function isUnknown(row: AuditRow): boolean {
  return !!row.decision && row.decision.result === "allowed" && !row.outcome;
}

const RESULT_KEY: Record<string, MessageKey> = {
  allowed: "audit.result.allowed",
  denied: "audit.result.denied",
  ok: "audit.result.ok",
  error: "audit.result.error",
  cancelled: "audit.result.cancelled",
};

function ResultBadge({ row }: { row: AuditRow }) {
  const { t } = useI18n();
  if (isUnknown(row)) {
    return (
      <Badge variant="warning" title={t("audit.unknownHint")}>
        {t("audit.unknown")}
      </Badge>
    );
  }
  const r = (row.outcome ?? row.decision ?? row.head).result;
  const key = RESULT_KEY[r];
  const variant = r === "ok" ? "success" : r === "denied" || r === "error" ? "destructive" : "secondary";
  return <Badge variant={variant}>{key ? t(key) : r}</Badge>;
}

export function Audit() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const [action, setAction] = useState("");
  const [result, setResult] = useState("");
  const [offset, setOffset] = useState(0);
  const [verify, setVerify] = useState<AuditVerifyDTO | null>(null);
  const [verifyError, setVerifyError] = useState<unknown>(null);

  const q = useQuery({
    queryKey: ["audit", action, result, offset],
    queryFn: () =>
      AuditService.list({ actor: "", action, domainId: "", requestId: "", result, phase: "", since: "", until: "" }, offset, PAGE),
  });

  // 后端追加记录时刷新；用广播而不是轮询。
  useEffect(() => {
    const off = events.auditAppended.on(() => void qc.invalidateQueries({ queryKey: ["audit"] }));
    return () => off();
  }, [qc]);

  const rows = useMemo(() => mergeRows(q.data?.records ?? []), [q.data]);
  const total = q.data?.total ?? 0;

  async function runVerify() {
    setVerifyError(null);
    try {
      setVerify(await AuditService.verify());
    } catch (e) {
      setVerify(null);
      setVerifyError(e);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">{t("audit.title")}</h1>
        <Button variant="outline" onClick={() => void runVerify()}>
          <ShieldCheck />
          {t("audit.verify")}
        </Button>
      </div>

      {verify ? (
        <Notice tone={verify.ok ? "info" : "warning"}>
          {verify.ok ? t("audit.verify.ok", { n: verify.checked }) : t("audit.verify.broken", { seq: verify.brokenSeq, reason: verify.reason ?? "" })}
        </Notice>
      ) : null}
      {verifyError ? <ErrorState error={toAppError(verifyError)} title={t("common.opFailed")} /> : null}

      <div className="grid max-w-xl grid-cols-2 gap-3">
        <Field id="audit-action" label={t("audit.filter.action")}>
          <TextInput
            id="audit-action"
            value={action}
            onChange={(e) => {
              setAction(e.target.value);
              setOffset(0);
            }}
          />
        </Field>
        <Field id="audit-result" label={t("audit.filter.result")}>
          <Select
            id="audit-result"
            value={result}
            onChange={(e) => {
              setResult(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">{t("audit.filter.all")}</option>
            {Object.entries(RESULT_KEY).map(([k, m]) => (
              <option key={k} value={k}>
                {t(m)}
              </option>
            ))}
          </Select>
        </Field>
      </div>

      {q.isError ? <ErrorState error={toAppError(q.error)} /> : null}
      {q.isSuccess && rows.length === 0 ? <p className="text-sm text-muted-foreground">{t("audit.empty")}</p> : null}

      {rows.length > 0 ? (
        <Card className="overflow-x-auto p-0">
          <table className="w-full text-sm">
            <thead className="border-b text-left text-muted-foreground">
              <tr>
                {(["audit.col.time", "audit.col.actor", "audit.col.action", "audit.col.target", "audit.col.risk", "audit.col.result"] as const).map((k) => (
                  <th key={k} className="px-3 py-2 font-medium">
                    {t(k)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.requestId} className="border-b last:border-0 align-top">
                  <td className="whitespace-nowrap px-3 py-2">{new Date(row.head.ts).toLocaleString()}</td>
                  <td className="px-3 py-2">{row.head.actor}</td>
                  <td className="px-3 py-2 font-mono text-xs">{row.head.action}</td>
                  <td className="px-3 py-2">
                    {row.head.targetType}
                    {row.head.targetId ? ` · ${row.head.targetId}` : ""}
                  </td>
                  <td className="px-3 py-2">{row.head.risk}</td>
                  <td className="px-3 py-2">
                    <ResultBadge row={row} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      ) : null}

      {total > 0 ? (
        <div className="flex items-center justify-between text-sm text-muted-foreground">
          <span>{t("audit.page", { from: offset + 1, to: Math.min(offset + PAGE, total), total })}</span>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
              {t("audit.prev")}
            </Button>
            <Button variant="outline" size="sm" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
              {t("audit.next")}
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
