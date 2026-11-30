import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({ runtime: false }));
vi.mock("@/lib/runtime", () => ({ hasRuntime: () => state.runtime }));
vi.mock("@/mygo", () => ({
  SystemService: {
    health: vi.fn().mockRejectedValue(new Error("no backend")),
    info: vi.fn().mockRejectedValue(new Error("no backend")),
  },
}));
vi.mock("mygo-runtime", () => ({ isCallError: () => false, isMyGo: () => state.runtime }));

import { App } from "./App";
import { NAV_ITEMS } from "./lib/nav";

describe("应用外壳", () => {
  it("没有运行时：显示错误态，没有导航也没有数据", () => {
    state.runtime = false;
    render(<App />);
    expect(screen.getByRole("alert")).toHaveTextContent("需要在 TouchAD 桌面程序中运行");
    expect(screen.queryByRole("navigation")).toBeNull();
  });

  it("有运行时：渲染 14 项导航，后端失败时显示错误而不是假数据", async () => {
    state.runtime = true;
    window.location.hash = "#/";
    render(<App />);
    const nav = screen.getByRole("navigation", { name: "主导航" });
    expect(nav.querySelectorAll("a")).toHaveLength(14);
    expect(NAV_ITEMS).toHaveLength(14);
    expect(await screen.findByText("无法读取应用信息")).toBeInTheDocument();
  });

  it("未到期页面注明所属 Phase", () => {
    state.runtime = true;
    window.location.hash = "#/users";
    render(<App />);
    expect(screen.getByText(/计划在 Phase 2 交付/)).toBeInTheDocument();
  });
});
