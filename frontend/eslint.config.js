import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

// 安全约束（ARCHITECTURE.md §2.2、AGENTS.md）：目标环境来的字符串一律按纯文本渲染。
const SECURITY_RULES = [
  {
    selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
    message: "禁止 dangerouslySetInnerHTML：目标环境的数据必须按纯文本渲染。",
  },
  {
    selector: "MemberExpression[property.name=/^(innerHTML|outerHTML)$/]",
    message: "禁止写入 innerHTML/outerHTML。",
  },
  {
    selector: "CallExpression[callee.property.name='insertAdjacentHTML']",
    message: "禁止 insertAdjacentHTML。",
  },
];

// 设计系统（docs/design/DESIGN-SYSTEM.md §1）：组件与页面只用语义 token，不写死颜色。
// 颜色取值只允许出现在 src/styles/tokens.css（深浅色各一份）。
const COLOR_PALETTE = "slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose";
const COLOR_RULES = [
  { re: "#[0-9a-fA-F]{3,8}\\b", what: "十六进制颜色" },
  { re: "\\b(rgba?|hsla?|oklch|oklab|lab|lch|hwb)\\(", what: "函数式颜色" },
  { re: `\\b(bg|text|border|ring|outline|fill|stroke|from|via|to|divide|decoration|shadow|accent|caret)-(${COLOR_PALETTE})-\\d{2,3}\\b`, what: "Tailwind 调色板颜色" },
  { re: "\\b(bg|text|border|ring|outline|fill|stroke|divide|decoration|shadow)-(white|black)\\b", what: "纯黑/纯白颜色" },
].flatMap(({ re, what }) =>
  ["Literal", "TemplateElement"].map((type) => ({
    selector: type === "Literal" ? `Literal[value=/${re}/]` : `TemplateElement[value.raw=/${re}/]`,
    message: `禁止在组件/页面里写死${what}：改用 DESIGN-SYSTEM.md 的语义 token（bg-card、text-muted-foreground、text-danger 等）。`,
  })),
);

export default tseslint.config(
  { ignores: ["dist", "node_modules", "src/mygo.ts"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["**/*.{ts,tsx}"],
    languageOptions: { globals: { ...globals.browser } },
    plugins: { "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      // 安全约束（ARCHITECTURE.md §2.2、AGENTS.md）：目标环境来的字符串一律按纯文本渲染。
      "no-restricted-syntax": ["error", ...SECURITY_RULES],
    },
  },
  {
    files: ["src/**/*.{ts,tsx}"],
    ignores: ["src/**/*.test.{ts,tsx}", "src/test/**", "src/mygo.ts"],
    rules: { "no-restricted-syntax": ["error", ...SECURITY_RULES, ...COLOR_RULES] },
  },
  {
    // public/boot.js 是首帧前的外部脚本（经典脚本，浏览器环境）：同样适用安全规则，避免日后有人写 innerHTML。
    files: ["public/**/*.js"],
    languageOptions: { sourceType: "script", globals: { ...globals.browser } },
    rules: { "no-restricted-syntax": ["error", ...SECURITY_RULES] },
  },
  {
    files: ["vite.config.ts", "vitest.config.ts", "eslint.config.js"],
    languageOptions: { globals: { ...globals.node } },
  },
);
