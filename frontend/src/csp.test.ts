import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { replaceCsp } from "../vite.config";

// 严格 CSP 是 MyGo 信任页面模型的一部分（ARCHITECTURE.md §2.2）：放宽它等于放宽对全部 Go 绑定的访问。
describe("index.html CSP", () => {
  const html = readFileSync(path.resolve(import.meta.dirname, "../index.html"), "utf8");
  const csp = /http-equiv="Content-Security-Policy"\s+content="([^"]+)"/.exec(html)?.[1] ?? "";
  const directives = Object.fromEntries(csp.split(";").map((d) => d.trim().split(/\s+/)).filter((p) => p[0]).map(([k, ...v]) => [k, v]));

  it("存在 CSP", () => expect(csp).not.toBe(""));
  it("脚本只允许自身", () => expect(directives["script-src"]).toEqual(["'self'"]));
  it("禁止嵌入与外联", () => {
    expect(directives["frame-src"]).toEqual(["'none'"]);
    expect(directives["object-src"]).toEqual(["'none'"]);
    expect(directives["base-uri"]).toEqual(["'none'"]);
    expect(directives["form-action"]).toEqual(["'none'"]);
    expect(directives["connect-src"]).toEqual(["'self'"]);
    expect(directives["default-src"]).toEqual(["'self'"]);
  });
  it("没有任何指令放行 unsafe-eval 或远程来源", () => {
    expect(csp).not.toMatch(/unsafe-eval|https?:|\*/);
  });
});

// 开发服务器放宽 CSP 的插件必须真的命中多行 <meta>（曾因正则不跨行而从未生效），
// 且放宽范围只限 HMR 所需：内联脚本与本机 5173 的 WebSocket。
describe("dev server CSP 替换", () => {
  const html = readFileSync(path.resolve(import.meta.dirname, "../index.html"), "utf8");
  const out = replaceCsp(html);
  const csp = /http-equiv="Content-Security-Policy"\s+content="([^"]+)"/.exec(out)?.[1] ?? "";

  it("替换了 index.html 里的多行 meta，且只有一个 CSP", () => {
    expect(out).not.toBe(html);
    expect(out.match(/Content-Security-Policy/g)).toHaveLength(1);
    expect(csp).toContain("ws://localhost:5173");
  });
  it("只放宽 HMR 需要的部分", () => {
    expect(csp).not.toMatch(/unsafe-eval|https?:\/\/(?!localhost:5173)|\*/);
    expect(csp).toContain("frame-src 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("form-action 'none'");
  });
});
