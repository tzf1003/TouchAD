import type { AttrDTO, DirEntryDTO } from "@/mygo";

/** 取 DN 的第一段（RDN）值作为显示名：`CN=Alice\, A,OU=x` → `Alice, A`。 */
export function rdnName(dn: string): string {
  let out = "";
  let i = dn.indexOf("=") + 1;
  for (; i < dn.length; i++) {
    const c = dn[i];
    if (c === "\\" && i + 1 < dn.length) {
      out += dn[++i];
      continue;
    }
    if (c === ",") break;
    out += c;
  }
  return out || dn;
}

export function attrOf(e: DirEntryDTO, name: string): AttrDTO | undefined {
  const n = name.toLowerCase();
  return e.attributes.find((a) => a.name.toLowerCase() === n);
}

/** 条目的显示名：优先 name 属性，其次 RDN。 */
export function entryName(e: DirEntryDTO): string {
  return attrOf(e, "name")?.values[0]?.display || rdnName(e.dn);
}

/** 对象类型图标键：按 objectClass 里最具体的已知类。 */
export type ClassKind = "domain" | "ou" | "container" | "user" | "computer" | "group" | "other";

export function classKind(e: DirEntryDTO): ClassKind {
  const cls = (attrOf(e, "objectClass")?.values ?? []).map((v) => v.raw.toLowerCase());
  if (cls.includes("computer")) return "computer";
  if (cls.includes("user") || cls.includes("inetorgperson")) return "user";
  if (cls.includes("group")) return "group";
  if (cls.includes("organizationalunit")) return "ou";
  if (cls.includes("domaindns")) return "domain";
  if (cls.includes("container") || cls.includes("builtindomain")) return "container";
  return "other";
}

export function className(e: DirEntryDTO): string {
  const v = attrOf(e, "objectClass")?.values ?? [];
  return v.at(-1)?.raw ?? "";
}

/** 常用查询模板（只是预填过滤器，不改变任何数据）。 */
export const TEMPLATES: { key: "users" | "computers" | "groups" | "disabled" | "adminCount" | "unconstrained" | "ous"; filter: string }[] = [
  { key: "users", filter: "(&(objectCategory=person)(objectClass=user))" },
  { key: "computers", filter: "(objectClass=computer)" },
  { key: "groups", filter: "(objectClass=group)" },
  { key: "disabled", filter: "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))" },
  { key: "adminCount", filter: "(adminCount=1)" },
  { key: "unconstrained", filter: "(userAccountControl:1.2.840.113556.1.4.803:=524288)" },
  { key: "ous", filter: "(objectClass=organizationalUnit)" },
];

export function parseAttrList(s: string): string[] {
  return s
    .split(/[,\s]+/)
    .map((x) => x.trim())
    .filter(Boolean);
}
