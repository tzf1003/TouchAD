import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "@/i18n";
import type { SortSpec } from "@/lib/inventory";
import { InventoryTable, type InventoryColumn } from "./InventoryPanel";

type Key = "name" | "size";
type Row = { name: string; size: string; note: string };

const COLUMNS: InventoryColumn<Key>[] = [
  { key: "name", label: "名称", width: "minmax(12rem,1fr)" },
  { key: "size", label: "大小", width: "16rem" },
  { key: null, label: "备注", width: "40rem" },
];
const SORT: SortSpec<Key> = { key: "name", dir: "asc" };
const ROWS: Row[] = Array.from({ length: 30 }, (_, i) => ({ name: `row-${i}`, size: `${i} KB`, note: "备注" }));

function Table({ rows }: { rows: readonly Row[] }) {
  return (
    <I18nProvider>
      <InventoryTable<Row, Key>
        label="测试表格"
        columns={COLUMNS}
        sort={SORT}
        onSort={() => {}}
        rows={rows}
        renderRow={(r) => (
          <>
            <span>{r.name}</span>
            <span>{r.size}</span>
            <span>{r.note}</span>
          </>
        )}
        busy={false}
        emptyText="没有数据。"
        noMatchText="没有匹配的行。"
        total={rows.length}
      />
    </I18nProvider>
  );
}

/** 表头是第一个 rowgroup，表体是第二个；无行时表体不渲染，故各自单独取值。 */
function rowgroupAt(index: number): HTMLElement {
  const group = within(screen.getByRole("table", { name: "测试表格" })).getAllByRole("rowgroup")[index];
  if (!group) throw new Error(`缺少第 ${index + 1} 个 rowgroup`);
  return group;
}
function headerOf(): HTMLElement {
  return rowgroupAt(0);
}
function bodyOf(): HTMLElement {
  return rowgroupAt(1);
}

describe("有表头的虚拟表格：表头与表体共享横向滚动", () => {
  it("表体横向滚动时，表头同步到同一横向位置", () => {
    render(<Table rows={ROWS} />);
    fireEvent.scroll(bodyOf(), { target: { scrollLeft: 240 } });
    expect(headerOf().scrollLeft).toBe(240);
  });

  it("无行时表体卸载，表头回到起点；行恢复后表头仍从起点开始", () => {
    const { rerender } = render(<Table rows={ROWS} />);
    fireEvent.scroll(bodyOf(), { target: { scrollLeft: 240 } });
    expect(headerOf().scrollLeft).toBe(240);

    rerender(<Table rows={[]} />);
    expect(screen.getByText("没有数据。")).toBeInTheDocument();
    expect(headerOf().scrollLeft).toBe(0);

    rerender(<Table rows={ROWS} />);
    expect(headerOf().scrollLeft).toBe(0);
  });
});
