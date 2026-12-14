import type { Language } from "@/i18n";

/** 字节数按 IEC 二进制单位格式化为 GiB，保留一位小数（与远程管理的系统信息展示一致）。 */
export function formatGiB(bytes: number): string {
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}

/** 字节数按 MiB 格式化，保留一位小数。 */
export function formatMiB(bytes: number): string {
  return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
}

/** 工作集：不足 1 GiB 时用 MiB，否则用 GiB。 */
export function formatWorkingSet(bytes: number): string {
  return bytes >= 1024 ** 3 ? formatGiB(bytes) : formatMiB(bytes);
}

/** 累计 CPU 秒数，保留一位小数，按界面语言的千分位习惯显示。 */
export function formatCpuSeconds(seconds: number, lang: Language): string {
  return seconds.toLocaleString(lang === "en" ? "en-US" : "zh-CN", {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  });
}
