import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

// 设计系统 token 的对比度底线（DESIGN-SYSTEM.md §2、§8.1）：正文 ≥4.5:1，输入框/开关边界 ≥3:1，深浅色各一遍。
const dir = import.meta.dirname;
const css = readFileSync(path.join(dir, "tokens.css"), "utf8");

function block(selector: RegExp): Record<string, string> {
  const m = selector.exec(css);
  if (!m) throw new Error(`tokens.css 里没有 ${selector}`);
  const start = css.indexOf("{", m.index);
  let depth = 0;
  let end = start;
  for (let i = start; i < css.length; i++) {
    if (css[i] === "{") depth++;
    if (css[i] === "}" && --depth === 0) {
      end = i;
      break;
    }
  }
  const out: Record<string, string> = {};
  for (const d of css.slice(start + 1, end).matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})\b/g)) out[d[1]!] = d[2]!;
  return out;
}

const themes = { light: block(/:root\s*\{/), dark: block(/\.dark\s*\{/) } as const;

function lum(hex: string): number {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0]! + 0.7152 * c[1]! + 0.0722 * c[2]!;
}
function ratio(a: string, b: string): number {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
}

describe.each(Object.entries(themes))("token 对比度（%s）", (_name, t) => {
  const surfaces = ["background", "card", "popover", "sidebar", "surface-sunken"];
  const tok = (k: string) => {
    const v = t[k];
    if (!v) throw new Error(`缺少 token --${k}`);
    return v;
  };

  it.each(surfaces)("正文 foreground 在 %s 上 ≥4.5:1", (s) => expect(ratio(tok("foreground"), tok(s))).toBeGreaterThanOrEqual(4.5));
  it.each(surfaces)("次要文字 muted-foreground 在 %s 上 ≥4.5:1", (s) => expect(ratio(tok("muted-foreground"), tok(s))).toBeGreaterThanOrEqual(4.5));
  it.each(surfaces)("三级文字 subtle-foreground（占位符/时间戳）在 %s 上 ≥4.5:1", (s) => expect(ratio(tok("subtle-foreground"), tok(s))).toBeGreaterThanOrEqual(4.5));
  it.each(["muted", "accent", "selection"])("次要文字 muted-foreground 在 %s 上 ≥4.5:1", (s) => expect(ratio(tok("muted-foreground"), tok(s))).toBeGreaterThanOrEqual(4.5));
  it("侧栏文字 sidebar-foreground 在 sidebar 上 ≥4.5:1", () => expect(ratio(tok("sidebar-foreground"), tok("sidebar"))).toBeGreaterThanOrEqual(4.5));
  it.each(["background", "card", "popover", "sidebar"])("输入框边界 input 在 %s 上 ≥3:1", (s) => expect(ratio(tok("input"), tok(s))).toBeGreaterThanOrEqual(3));
  it("焦点环 ring 在背景与卡片上 ≥3:1", () => {
    expect(ratio(tok("ring"), tok("background"))).toBeGreaterThanOrEqual(3);
    expect(ratio(tok("ring"), tok("card"))).toBeGreaterThanOrEqual(3);
  });
  it("主按钮/危险按钮文字（含悬停底色）≥4.5:1", () => {
    for (const k of ["primary", "primary-hover"]) expect(ratio(tok("primary-foreground"), tok(k))).toBeGreaterThanOrEqual(4.5);
    for (const k of ["destructive", "destructive-hover"]) expect(ratio(tok("destructive-foreground"), tok(k))).toBeGreaterThanOrEqual(4.5);
  });
  it.each(["success", "warning", "danger", "info", "agent"])("状态 %s：文字在 -subtle 与卡片上 ≥4.5:1", (k) => {
    expect(ratio(tok(k), tok(`${k}-subtle`))).toBeGreaterThanOrEqual(4.5);
    expect(ratio(tok(k), tok("card"))).toBeGreaterThanOrEqual(4.5);
  });
  it("链接色与选中行文字 ≥4.5:1", () => {
    expect(ratio(tok("link"), tok("card"))).toBeGreaterThanOrEqual(4.5);
    expect(ratio(tok("foreground"), tok("selection"))).toBeGreaterThanOrEqual(4.5);
  });
});

describe("主题落地", () => {
  const theme = readFileSync(path.join(dir, "theme.css"), "utf8");
  const index = readFileSync(path.join(dir, "index.css"), "utf8");

  it("入口先引 tokens 再引 theme，且没有 shadcn 默认的 oklch 值", () => {
    expect(index.indexOf("tokens.css")).toBeGreaterThan(-1);
    expect(index.indexOf("tokens.css")).toBeLessThan(index.indexOf("theme.css"));
    expect(css).not.toMatch(/oklch\(/);
    expect(theme).not.toMatch(/oklch\(/);
  });
  it("@theme 映射引用的变量都在 tokens.css 里有定义", () => {
    const used = new Set([...theme.matchAll(/var\(--([\w-]+)\)/g)].map((m) => m[1]!));
    const missing = [...used].filter((u) => !css.includes(`--${u}:`));
    expect(missing).toEqual([]);
  });
  it("深色主题覆盖了全部语义色（终端色等主题无关的 token 除外）", () => {
    const semantic = Object.keys(themes.light).filter((k) => !k.startsWith("term-"));
    expect(semantic.filter((k) => !(k in themes.dark))).toEqual([]);
  });
  it("深色选择器是 .dark，且 dark: 变体跟随 .dark", () => {
    expect(theme).toContain("@custom-variant dark (&:where(.dark, .dark *))");
  });
});
