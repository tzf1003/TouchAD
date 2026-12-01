import { defineConfig } from "mygo-cli";

export default defineConfig({
  name: "TouchAD",
  identifier: "io.github.tzf1003.touchad",
  version: "0.1.0",
  main: "./cmd/touchad",
  devUrl: "http://localhost:5173",
  devCommand: "bun run --cwd frontend dev",
  buildCommand: "bun run --cwd frontend build",
  frontendDist: "frontend/dist",
  bindings: "frontend/src/mygo.ts",
  out: "build",
  // 安装结束时检测 WebView2 运行时并引导安装（#71；设计取舍见 ARCHITECTURE.md §12.4）。
  windows: { installerInclude: "packaging/windows/installer.nsh" },
});
