/** RFC3339 → 本地可读时间；无法解析时原样返回（纯文本）。 */
export function fmtTime(iso: string, lang: string): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toLocaleString(lang === "zh-CN" ? "zh-CN" : "en-US", { hour12: false });
}
