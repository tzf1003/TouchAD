import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { THEME_STORAGE_KEY } from "./theme";

// 首屏脚本在 React 之前执行，必须与 ThemeProvider 用同一个缓存键，否则会闪屏。
describe("首屏主题脚本 public/boot.js", () => {
  const src = readFileSync(path.resolve(import.meta.dirname, "../../public/boot.js"), "utf8");

  it("与 ThemeProvider 使用同一个存储键", () => {
    expect(src).toContain(`"${THEME_STORAGE_KEY}"`);
  });

  function run(pref: string | null, systemDark: boolean) {
    const root = document.documentElement;
    root.classList.remove("dark");
    window.localStorage.clear();
    if (pref) window.localStorage.setItem(THEME_STORAGE_KEY, pref);
    const orig = window.matchMedia;
    window.matchMedia = ((q: string) => ({ matches: systemDark && q.includes("dark") })) as typeof window.matchMedia;
    try {
      new Function(src)();
    } finally {
      window.matchMedia = orig;
    }
    return root.classList.contains("dark");
  }

  it("显式选择优先，其余跟随系统", () => {
    expect(run("dark", false)).toBe(true);
    expect(run("light", true)).toBe(false);
    expect(run("system", true)).toBe(true);
    expect(run(null, false)).toBe(false);
    expect(run("乱码", true)).toBe(true);
  });
});
