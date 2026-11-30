import type { DirEntryDTO } from "@/mygo";

/**
 * 导出（CSV / LDIF）。只导出页面上已有的数据：被遮蔽的敏感属性一律不导出，
 * 「揭示」得到的明文值不在这些数据里（它只存在于组件内存，不进查询缓存与导出，见 ARCHITECTURE §8.3）。
 */

/** CSV 公式注入防护：以 = + - @ 制表符/回车开头的单元格前加单引号。 */
function csvCell(v: string): string {
  let s = v;
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  if (/[",\r\n]/.test(s)) s = `"${s.replace(/"/g, '""')}"`;
  return s;
}

/** 列表结果里每个属性最多带多少个值（服务端 ListValuesPerAttr）。 */
export const LIST_VALUES_PER_ATTR = 100;

/** 属性描述的基名：去掉 `;option`（如 `member;range=0-1499` → `member`），小写。 */
export function attrBase(name: string): string {
  const i = name.indexOf(";");
  return (i < 0 ? name : name.slice(0, i)).toLowerCase();
}

/** 按列名找属性：先精确（忽略大小写），再按基名——AD 范围检索会把 `member` 返回成 `member;range=0-1499`，不能因此变成空列。 */
export function findAttr(e: DirEntryDTO, name: string): DirEntryDTO["attributes"][number] | undefined {
  const n = name.toLowerCase();
  return e.attributes.find((x) => x.name.toLowerCase() === n) ?? e.attributes.find((x) => attrBase(x.name) === attrBase(name));
}

/** 是 AD 范围检索的中间分段（末端不是 `*`）：值一定不全。 */
function openRange(name: string): boolean {
  const m = /;range=\d+-([^;]*)/i.exec(name);
  return !!m && m[1] !== "*";
}

export function entryValues(e: DirEntryDTO, attr: string): string[] {
  const a = findAttr(e, attr);
  if (!a || a.masked) return [];
  return a.values.map((v) => (v.binary ? (v.base64 ?? v.raw) : v.raw));
}

/** 列表结果里每个属性最多带 LIST_VALUES_PER_ATTR 个值：有属性被截断时，导出文件必须带标记，不能悄悄缺值。 */
export function truncationMarker(shown: number, total: number, more = false): string {
  return `[truncated: ${shown} of ${total}${more ? "+" : ""} values]`;
}

/** 结果集里是否有被截断的属性（界面据此在导出按钮旁提示）。 */
export function hasTruncatedValues(entries: DirEntryDTO[]): boolean {
  return entries.some((e) => e.attributes.some((a) => !a.masked && a.truncated));
}

function csvValues(e: DirEntryDTO, attr: string): string[] {
  const vals = entryValues(e, attr);
  const a = findAttr(e, attr);
  if (a && !a.masked && a.truncated) vals.push(truncationMarker(a.values.length, a.count, openRange(a.name)));
  return vals;
}

/** CSV：首列 dn，其后是 columns；多值用 `; ` 连接。 */
export function toCsv(entries: DirEntryDTO[], columns: string[]): string {
  const head = ["dn", ...columns].map(csvCell).join(",");
  const rows = entries.map((e) => [e.dn, ...columns.map((c) => csvValues(e, c).join("; "))].map(csvCell).join(","));
  return [head, ...rows].join("\r\n") + "\r\n";
}

const SAFE_INIT = /^[^\0\n\r :<]/;

function b64(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function ldifLine(name: string, value: string, base64Already = false): string {
  const safe = !base64Already && value === "" ? true : !base64Already && SAFE_INIT.test(value) && !/[\0\n\r]/.test(value) && !value.endsWith(" ") && /^[\x20-\x7e]*$/.test(value);
  const line = safe ? `${name}: ${value}` : `${name}:: ${base64Already ? value : b64(value)}`;
  // RFC 2849：每行不超过 76 列，续行以单个空格开头。
  const out: string[] = [];
  for (let i = 0; i < line.length; i += i === 0 ? 76 : 75) out.push((i === 0 ? "" : " ") + line.slice(i, i + (i === 0 ? 76 : 75)));
  return out.join("\n");
}

/** LDIF：被遮蔽的属性被省略；二进制值用 base64；被截断的属性在值前加一行 `#` 注释标记（导入器会忽略注释，所以不要把它当完整备份）。 */
export function toLdif(entries: DirEntryDTO[]): string {
  const blocks = entries.map((e) => {
    const lines = [ldifLine("dn", e.dn)];
    for (const a of e.attributes) {
      if (a.masked) continue;
      if (a.truncated) lines.push(`# ${a.name}: ${truncationMarker(a.values.length, a.count, openRange(a.name))}`);
      for (const v of a.values) {
        if (v.binary && (v.base64 ?? "") !== "") lines.push(ldifLine(a.name, v.base64 as string, true));
        else lines.push(ldifLine(a.name, v.raw));
      }
    }
    return lines.join("\n");
  });
  return `version: 1\n\n${blocks.join("\n\n")}\n`;
}

/** 触发浏览器下载（只用 Blob，不加载外部资源）。 */
export function download(filename: string, mime: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
