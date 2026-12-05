import type { Language, Translate } from "@/i18n";
import type { AppError } from "@/lib/errors";
import type { FieldSource, ScopeVerdict } from "@/mygo";

export type OutOfScopeKind = "addr_mismatch" | "changed" | "not_authorized";

/**
 * 把 access.out_of_scope 按后端 Reason 分为三类（docs/plans/P3-4-device-scope.md §5）：
 * - addr_mismatch：设备已授权，但实际解析地址不在范围内；
 * - changed：确认期间授权范围已变化，操作未执行；
 * - not_authorized：设备未授权或所在域尚未纳入范围。
 */
export function classifyOutOfScope(error: AppError): OutOfScopeKind | null {
  if (error.code !== "access.out_of_scope") return null;
  if (error.message.includes("地址不符")) return "addr_mismatch";
  if (error.message.includes("确认期间授权已变化")) return "changed";
  return "not_authorized";
}

export function scopeKindLabel(t: Translate, kind: string): string {
  switch (kind) {
    case "ou":
      return t("scope.rules.kind.ou");
    case "hostname":
      return t("scope.rules.kind.hostname");
    case "cidr":
      return t("scope.rules.kind.cidr");
    case "asset":
      return t("scope.rules.kind.asset");
    default:
      return kind;
  }
}

export function scopeVerdictSummary(t: Translate, v: ScopeVerdict): string {
  if (v.authorized) {
    if (v.ruleKind === "asset") return t("rm.auth.verdict.allowedAsset");
    if (v.ruleKind && v.rulePattern) {
      return t("rm.auth.verdict.allowedRule", { kind: scopeKindLabel(t, v.ruleKind), pattern: v.rulePattern });
    }
    return t("rm.auth.inScope");
  }
  if (v.excluded) {
    if (v.ruleKind === "asset") return t("rm.auth.verdict.excludedAsset");
    if (v.rulePattern) return t("rm.auth.verdict.excludedRule", { pattern: v.rulePattern });
    return t("rm.auth.excluded");
  }
  if (v.reason === "域不在范围内") return t("rm.auth.verdict.domainOut");
  return t("rm.auth.verdict.unauthorized");
}

export function formatScopeTimestamp(iso: string, lang: Language): string {
  if (!iso) return "";
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toLocaleString(lang === "en" ? "en-US" : "zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatIpSourceMeta(t: Translate, lang: Language, ip: string, fs?: FieldSource): string | null {
  if (!ip) return null;
  if (!fs?.source) return ip;
  const sourceLabel =
    fs.source === "ldap"
      ? t("rm.auth.ipSource.ldap")
      : fs.source === "probe"
        ? t("rm.auth.ipSource.probe")
        : fs.source === "manual"
          ? t("rm.auth.ipSource.manual")
          : fs.source;
  const at = fs.at ? formatScopeTimestamp(fs.at, lang) : "";
  return at ? t("rm.auth.ipMeta", { ip, source: sourceLabel, at }) : t("rm.auth.ipMetaNoTime", { ip, source: sourceLabel });
}
