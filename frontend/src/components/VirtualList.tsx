import { useEffect, useRef, useState, type ReactNode, type UIEvent } from "react";

/**
 * 定长行的虚拟滚动：只渲染可视区附近的行，使数千行的树/表格保持流畅。
 * 行内容由调用方提供，一律按纯文本渲染。调用方需给出固定高度（className），否则无法测得可视区。
 * listRole / itemRole 默认为 list / listitem。表格场景传 rowgroup / none，行元素由 render 自行标 role="row"，
 * 使单元格直接归属行（none 包装层对辅助技术透明）。
 * onScroll 在更新可视区后调用，供表头等需要跟随滚动的元素使用。
 */
export function VirtualList<T>({
  items,
  rowHeight,
  render,
  className,
  overscan = 8,
  label,
  listRole = "list",
  itemRole = "listitem",
  onScroll,
}: {
  items: readonly T[];
  rowHeight: number;
  render: (item: T, index: number) => ReactNode;
  className?: string;
  overscan?: number;
  label?: string;
  listRole?: string;
  itemRole?: string;
  onScroll?: (e: UIEvent<HTMLDivElement>) => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState(0);
  const [height, setHeight] = useState(400);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => setHeight(el.clientHeight || 400);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const first = Math.max(0, Math.floor(top / rowHeight) - overscan);
  const last = Math.min(items.length, Math.ceil((top + height) / rowHeight) + overscan);
  return (
    <div ref={ref} role={listRole} aria-label={label} className={className} style={{ overflowY: "auto" }} onScroll={(e) => { setTop(e.currentTarget.scrollTop); onScroll?.(e); }}>
      <div style={{ height: items.length * rowHeight, position: "relative" }}>
        {items.slice(first, last).map((it, i) => (
          <div key={first + i} role={itemRole} style={{ position: "absolute", top: (first + i) * rowHeight, height: rowHeight, left: 0, right: 0 }}>
            {render(it, first + i)}
          </div>
        ))}
      </div>
    </div>
  );
}
