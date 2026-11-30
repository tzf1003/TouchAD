import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

// index.html 的 CSP 禁止内联脚本与远程脚本（ARCHITECTURE.md §2.2）。
// 开发服务器需要 HMR 内联脚本与 WebSocket，故仅在 serve 时放宽；构建产物保持严格。
export const DEV_CSP = `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws://localhost:5173 http://localhost:5173; object-src 'none'; base-uri 'none'; frame-src 'none'; form-action 'none'" />`;

// index.html 的 meta 是多行写法，故用 [\s\S] 跨行匹配到自闭合的 />。
export function replaceCsp(html: string): string {
  return html.replace(/<meta\s+http-equiv="Content-Security-Policy"[\s\S]*?\/>/, DEV_CSP);
}

export function devCsp(): Plugin {
  return {
    name: "touchad-dev-csp",
    apply: "serve",
    transformIndexHtml: replaceCsp,
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), devCsp()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
  server: {
    // mygo dev 加载 mygo.config.ts 里的 devUrl。
    port: 5173,
    strictPort: true,
    watch: { ignored: ["**/.mygo/**", "**/build/**"] },
  },
  // 严格 CSP 的 font-src 只有 'self'，字体不得内联成 data: URL。
  build: { outDir: "dist", emptyOutDir: true, assetsInlineLimit: 0 },
});
