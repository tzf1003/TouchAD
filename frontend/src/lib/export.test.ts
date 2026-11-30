import { describe, expect, it } from "vitest";
import type { DirEntryDTO } from "@/mygo";
import { hasTruncatedValues, toCsv, toLdif } from "./export";

const entry = (over: Partial<DirEntryDTO> = {}): DirEntryDTO => ({
  dn: "CN=alice,OU=Users,DC=lab,DC=test",
  attributes: [
    { name: "cn", values: [{ raw: "alice", display: "alice", kind: "text" }], count: 1 },
    { name: "mail", values: [{ raw: "=cmd|x", display: "=cmd|x", kind: "text" }, { raw: "a,b\"c", display: "a,b\"c", kind: "text" }], count: 2 },
    { name: "ms-Mcs-AdmPwd", values: [], masked: true, count: 1 },
    { name: "objectGUID", values: [{ raw: "00ff", display: "guid", kind: "guid", binary: true, base64: "AP8=" }], count: 1 },
    { name: "displayName", values: [{ raw: "李雷", display: "李雷", kind: "text" }], count: 1 },
  ],
  ...over,
});

describe("export", () => {
  it("CSV 转义并防公式注入，遮蔽属性不导出", () => {
    const csv = toCsv([entry()], ["cn", "mail", "ms-Mcs-AdmPwd"]);
    const [head, row = ""] = csv.trimEnd().split("\r\n");
    expect(head).toBe("dn,cn,mail,ms-Mcs-AdmPwd");
    expect(row).toContain("alice");
    expect(row).toContain("'=cmd|x");
    expect(row).toContain('a,b""c"');
    expect(row.endsWith(",")).toBe(true); // 遮蔽列为空
  });

  it("LDIF 省略遮蔽属性，二进制与非 ASCII 走 base64", () => {
    const ldif = toLdif([entry()]);
    expect(ldif.startsWith("version: 1\n\n")).toBe(true);
    expect(ldif).toContain("dn: CN=alice,OU=Users,DC=lab,DC=test");
    expect(ldif).not.toContain("AdmPwd");
    expect(ldif).toContain("objectGUID:: AP8=");
    expect(ldif).toMatch(/displayName:: /);
    expect(ldif).toContain("cn: alice");
  });

  it("LDIF 超长行折行", () => {
    const long = "x".repeat(200);
    const ldif = toLdif([entry({ attributes: [{ name: "description", values: [{ raw: long, display: long, kind: "text" }], count: 1 }] })]);
    for (const l of ldif.split("\n")) expect(l.length).toBeLessThanOrEqual(76);
  });

  it("属性值被截断时，CSV 与 LDIF 都带标记，不悄悄缺值", () => {
    const e = entry({ attributes: [{ name: "member", values: [{ raw: "CN=a", display: "CN=a", kind: "dn" }, { raw: "CN=b", display: "CN=b", kind: "dn" }], count: 250, truncated: true }] });
    expect(hasTruncatedValues([e])).toBe(true);
    expect(hasTruncatedValues([entry()])).toBe(false);
    expect(toCsv([e], ["member"])).toContain("CN=a; CN=b; [truncated: 2 of 250 values]");
    expect(toLdif([e])).toContain("# member: [truncated: 2 of 250 values]\nmember: CN=a");
  });

  it("AD 范围检索的 member;range=… 属性按基名进入 CSV 列，并带截断标记", () => {
    const e = entry({ attributes: [{ name: "member;range=0-1499", values: [{ raw: "CN=a", display: "CN=a", kind: "text" }], count: 1500, truncated: true }] });
    const [, row = ""] = toCsv([e], ["member"]).trimEnd().split("\r\n");
    expect(row).toContain("CN=a");
    expect(row).toContain("[truncated: 1 of 1500+ values]");
    expect(toLdif([e])).toContain("# member;range=0-1499: [truncated: 1 of 1500+ values]");
  });
});
