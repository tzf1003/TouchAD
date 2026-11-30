import { describe, expect, it } from "vitest";
import { en } from "./en";
import { format } from "./index";
import { zhCN } from "./zh-CN";

describe("i18n 目录", () => {
  it("英文与中文键完全一致，且没有空文案", () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(zhCN).sort());
    for (const [k, v] of [...Object.entries(zhCN), ...Object.entries(en)]) expect(v, k).not.toBe("");
  });

  it("两种语言的占位符一致", () => {
    const ph = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
    for (const k of Object.keys(zhCN) as (keyof typeof zhCN)[]) expect(ph(en[k]), k).toEqual(ph(zhCN[k]));
  });

  it("占位符替换按纯文本，不解释 HTML", () => {
    expect(format("删除「{name}」", { name: "<img src=x onerror=alert(1)>" })).toBe("删除「<img src=x onerror=alert(1)>」");
    expect(format("x {missing}", {})).toBe("x {missing}");
  });
});
