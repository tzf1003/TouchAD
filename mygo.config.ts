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
});
