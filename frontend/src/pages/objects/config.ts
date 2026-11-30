import type { MessageKey } from "@/i18n";
import type { DirObject, Kind } from "@/mygo";

/** 类型化页面支持的对象类型（与后端 directory.Kind 一致）。 */
export type ObjKind = Extract<Kind, "user" | "computer" | "group" | "ou">;

export interface Column {
  id: string;
  labelKey: MessageKey;
  /** 排序与导出用的纯文本值（来自目标环境的字符串一律按纯文本渲染）。 */
  text: (o: DirObject) => string;
  /** 默认是否显示。 */
  on: boolean;
  mono?: boolean;
}

const s = (v?: string) => v ?? "";
const parent = (o: DirObject) => s(o.parentDn);

const name: Column = { id: "name", labelKey: "obj.col.name", text: (o) => o.name, on: true };
const sam: Column = { id: "sam", labelKey: "obj.col.sam", text: (o) => s(o.samAccountName), on: true, mono: true };
const desc: Column = { id: "description", labelKey: "obj.col.description", text: (o) => s(o.description), on: true };
const ou: Column = { id: "parent", labelKey: "obj.col.parent", text: parent, on: true, mono: true };
const created: Column = { id: "created", labelKey: "obj.col.created", text: (o) => s(o.whenCreated), on: false };
const changed: Column = { id: "changed", labelKey: "obj.col.changed", text: (o) => s(o.whenChanged), on: false };

export const COLUMNS: Record<ObjKind, Column[]> = {
  user: [
    name,
    sam,
    { id: "display", labelKey: "obj.col.displayName", text: (o) => s(o.displayName), on: true },
    { id: "upn", labelKey: "obj.col.upn", text: (o) => s(o.userPrincipalName), on: false, mono: true },
    { id: "mail", labelKey: "obj.col.mail", text: (o) => s(o.mail), on: true },
    { id: "department", labelKey: "obj.col.department", text: (o) => s(o.department), on: false },
    { id: "title", labelKey: "obj.col.title", text: (o) => s(o.title), on: false },
    { id: "lastLogon", labelKey: "obj.col.lastLogon", text: (o) => s(o.lastLogonTimestamp), on: false },
    { id: "pwdLastSet", labelKey: "obj.col.pwdLastSet", text: (o) => s(o.passwordLastSet), on: false },
    ou,
    created,
    changed,
  ],
  computer: [
    name,
    { id: "dns", labelKey: "obj.col.dnsHostName", text: (o) => s(o.dnsHostName), on: true, mono: true },
    { id: "os", labelKey: "obj.col.os", text: (o) => s(o.operatingSystem), on: true },
    { id: "osVersion", labelKey: "obj.col.osVersion", text: (o) => s(o.operatingSystemVersion), on: false },
    { id: "lastLogon", labelKey: "obj.col.lastLogon", text: (o) => s(o.lastLogonTimestamp), on: true },
    ou,
    desc,
    sam,
    created,
    changed,
  ],
  group: [
    name,
    sam,
    { id: "scope", labelKey: "obj.col.scope", text: (o) => s(o.groupScope), on: true },
    { id: "security", labelKey: "obj.col.groupType", text: (o) => (o.security ? "security" : "distribution"), on: true },
    desc,
    { id: "managedBy", labelKey: "obj.col.managedBy", text: (o) => s(o.managedBy), on: false, mono: true },
    ou,
    created,
    changed,
  ],
  ou: [
    name,
    desc,
    { id: "managedBy", labelKey: "obj.col.managedBy", text: (o) => s(o.managedBy), on: false, mono: true },
    ou,
    created,
    changed,
  ],
};

/** 列选择的本地存储键（只存列 id，不含任何目录数据）。 */
export const colsKey = (kind: ObjKind) => `touchad.objects.cols.${kind}`;

/** 把 DN 拆成「未转义的逗号」分隔的 RDN 列表。 */
export function splitDn(dn: string): string[] {
  const out: string[] = [];
  let cur = "";
  for (let i = 0; i < dn.length; i++) {
    const c = dn[i];
    if (c === "\\" && i + 1 < dn.length) {
      cur += c + dn[++i];
      continue;
    }
    if (c === ",") {
      out.push(cur);
      cur = "";
      continue;
    }
    cur += c;
  }
  if (cur) out.push(cur);
  return out;
}

/** OU 树：按层级排序（父在前，同级按名称），返回行与缩进深度（相对于 baseDn）。 */
export function ouTree(rows: DirObject[], baseDn: string): { row: DirObject; depth: number }[] {
  const baseLen = splitDn(baseDn).length;
  const keyed = rows.map((row) => {
    const parts = splitDn(row.dn).reverse().slice(baseLen).map((p) => p.toLowerCase());
    return { row, parts, depth: Math.max(0, parts.length - 1) };
  });
  keyed.sort((a, b) => {
    const n = Math.min(a.parts.length, b.parts.length);
    for (let i = 0; i < n; i++) {
      const x = a.parts[i] ?? "";
      const y = b.parts[i] ?? "";
      if (x !== y) return x < y ? -1 : 1;
    }
    return a.parts.length - b.parts.length;
  });
  return keyed.map(({ row, depth }) => ({ row, depth }));
}

/** 账号状态：禁用 / 锁定 / 正常。 */
export type AccountState = "disabled" | "locked" | "enabled";
export function accountState(o: DirObject): AccountState {
  if (!o.enabled) return "disabled";
  if (o.locked) return "locked";
  return "enabled";
}

/** 默认建在哪个容器（域内置容器）。 */
export function defaultParent(kind: ObjKind, baseDn: string): string {
  switch (kind) {
    case "computer":
      return `CN=Computers,${baseDn}`;
    case "ou":
      return baseDn;
    default:
      return `CN=Users,${baseDn}`;
  }
}
