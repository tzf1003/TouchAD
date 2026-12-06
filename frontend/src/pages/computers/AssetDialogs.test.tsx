import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactElement } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/mygo", async () => (await import("@/test/mygoMock")).createMygoMock());
vi.mock("@/lib/runtime", () => ({ hasRuntime: () => true }));
vi.mock("mygo-runtime", () => ({
  isCallError: (e: unknown) => e instanceof Error && e.name === "CallError",
  isMyGo: () => true,
  Channel: class {},
}));

import { I18nProvider } from "@/i18n";
import { ThemeProvider } from "@/lib/theme";
import * as mygo from "@/mygo";
import { AssetImportDialog, ManualAssetDialog } from "./AssetDialogs";

type Mock = ReturnType<typeof vi.fn>;
const assets = mygo.AssetService as unknown as Record<string, Mock>;

function renderDialog(ui: ReactElement) {
  return render(
    <I18nProvider>
      <ThemeProvider>{ui}</ThemeProvider>
    </I18nProvider>,
  );
}

function manualAsset(over: Partial<mygo.Asset> = {}): mygo.Asset {
  return {
    id: "m1",
    source: "manual",
    hostname: "JUMP-01",
    fqdn: "",
    ip: "10.0.0.5",
    os: "Linux",
    osVersion: "",
    domainName: "",
    ou: "",
    note: "旧备注",
    authorization: "unauthorized",
    tags: ["旧标签"],
    favorite: false,
    fieldSources: {},
    createdAt: "2026-12-01T00:00:00Z",
    updatedAt: "2026-12-01T00:00:00Z",
    ...over,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("编辑手工设备的标签与备注", () => {
  it("修改标签与备注后随保存提交；重新打开时回读到已保存的值", async () => {
    const user = userEvent.setup();
    const saved = manualAsset({ tags: ["新标签", "外部"], note: "新备注" });
    assets.update!.mockResolvedValue(saved);
    const onSaved = vi.fn();

    const first = renderDialog(
      <ManualAssetDialog open editing={manualAsset()} onClose={() => {}} onSaved={onSaved} />,
    );
    expect(screen.getByLabelText("标签（逗号分隔）")).toHaveValue("旧标签");
    expect(screen.getByLabelText("备注")).toHaveValue("旧备注");

    await user.clear(screen.getByLabelText("标签（逗号分隔）"));
    await user.type(screen.getByLabelText("标签（逗号分隔）"), "新标签, 外部");
    await user.clear(screen.getByLabelText("备注"));
    await user.type(screen.getByLabelText("备注"), "新备注");
    await user.click(screen.getByRole("button", { name: "保存设备" }));

    await waitFor(() =>
      expect(assets.update).toHaveBeenCalledWith(
        "m1",
        expect.objectContaining({ tags: ["新标签", "外部"], note: "新备注" }),
      ),
    );
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith(saved, false));
    first.unmount();

    // 回读：后端返回的已保存记录重新打开对话框，标签与备注回显为保存后的值
    renderDialog(<ManualAssetDialog open editing={saved} onClose={() => {}} onSaved={() => {}} />);
    expect(screen.getByLabelText("标签（逗号分隔）")).toHaveValue("新标签, 外部");
    expect(screen.getByLabelText("备注")).toHaveValue("新备注");
  });
});

describe("重新选择 CSV 文件", () => {
  const preview = {
    digest: "d1234567890abcdef",
    total: 1,
    create: 1,
    update: 0,
    unchanged: 0,
    invalid: 0,
    columns: ["hostname"],
    ignoredColumns: [] as string[],
    rows: [{ line: 2, hostname: "OLD-01", action: "create" }],
    rowsTruncated: false,
  };

  it("新文件预览失败时清空旧文件的预览，不能用旧预览的摘要提交新文件", async () => {
    const user = userEvent.setup();
    assets.pickImportFile!
      .mockResolvedValueOnce({ handle: "h-old", name: "old.csv", size: 128 })
      .mockResolvedValueOnce({ handle: "h-new", name: "new.csv", size: 256 });
    assets.importPreview!
      .mockResolvedValueOnce(preview)
      .mockRejectedValueOnce(new Error("preview failed"));
    assets.releaseImportFile!.mockResolvedValue(undefined);

    renderDialog(<AssetImportDialog open onClose={() => {}} onImported={() => {}} />);
    await user.click(screen.getByRole("button", { name: "选择 CSV 文件…" }));
    expect(await screen.findByText("OLD-01")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "确认导入" })).toBeEnabled();

    await user.click(screen.getByRole("button", { name: "选择 CSV 文件…" }));
    await waitFor(() => expect(assets.importPreview).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByText("OLD-01")).toBeNull());
    await waitFor(() => expect(screen.getByRole("button", { name: "确认导入" })).toBeDisabled());
    expect(assets.import).not.toHaveBeenCalled();
  });
});
