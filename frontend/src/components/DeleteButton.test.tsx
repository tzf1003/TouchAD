import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { I18nProvider } from "@/i18n";
import { DeleteButton } from "./DeleteButton";

function setup(onConfirm = vi.fn()) {
  render(
    <I18nProvider>
      <DeleteButton name="corp.test" onConfirm={onConfirm} />
    </I18nProvider>,
  );
  return onConfirm;
}

// DESIGN-SYSTEM.md §8.1：破坏性确认用 alertdialog，初始焦点在取消，Esc 关闭，焦点回到触发按钮。
describe("删除确认 AlertDialog", () => {
  it("打开后是带标题与说明的 alertdialog，焦点在「取消」上", async () => {
    const user = userEvent.setup();
    const onConfirm = setup();
    await user.click(screen.getByRole("button", { name: /删除 corp\.test/ }));
    const dlg = await screen.findByRole("alertdialog");
    expect(dlg).toHaveAccessibleName("删除「corp.test」？");
    expect(dlg).toHaveAccessibleDescription(/不可撤销/);
    await waitFor(() => expect(screen.getByRole("button", { name: "取消" })).toHaveFocus());
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it("Tab 焦点留在对话框内循环", async () => {
    const user = userEvent.setup();
    setup();
    await user.click(screen.getByRole("button", { name: /删除 corp\.test/ }));
    const dlg = await screen.findByRole("alertdialog");
    for (let i = 0; i < 6; i++) {
      await user.tab();
      expect(dlg.contains(document.activeElement)).toBe(true);
    }
  });

  it("Esc 取消：不触发删除，焦点回到触发按钮", async () => {
    const user = userEvent.setup();
    const onConfirm = setup();
    const trigger = screen.getByRole("button", { name: /删除 corp\.test/ });
    await user.click(trigger);
    await screen.findByRole("alertdialog");
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(trigger).toHaveFocus();
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it("点「删除」才触发回调", async () => {
    const user = userEvent.setup();
    const onConfirm = setup();
    await user.click(screen.getByRole("button", { name: /删除 corp\.test/ }));
    const dlg = await screen.findByRole("alertdialog");
    await user.click(Array.from(dlg.querySelectorAll("button")).find((b) => b.textContent === "删除")!);
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });
});
