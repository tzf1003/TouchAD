import { ChevronDown, ChevronRight, Folder, Globe, Monitor, User, Users, FileText, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { VirtualList } from "@/components/VirtualList";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import { DirectoryService, type DirConnectionDTO, type DirEntryDTO } from "@/mygo";
import { classKind, entryName, rdnName, type ClassKind } from "./helpers";

const PAGE = 500;
const ROW = 28;

interface NodeState {
  entries: DirEntryDTO[];
  cursor: string;
  done: boolean;
}

type Row = { kind: "node"; dn: string; name: string; cls: ClassKind; depth: number; open: boolean } | { kind: "more"; dn: string; depth: number } | { kind: "empty"; dn: string; depth: number };

function ClassIcon({ cls }: { cls: ClassKind }) {
  const c = "size-4 shrink-0 text-muted-foreground";
  switch (cls) {
    case "domain":
      return <Globe className={c} />;
    case "user":
      return <User className={c} />;
    case "computer":
      return <Monitor className={c} />;
    case "group":
      return <Users className={c} />;
    case "ou":
    case "container":
      return <Folder className={c} />;
    default:
      return <FileText className={c} />;
  }
}

/** 命名上下文候选：域 / 配置 / 架构（+ 根域），去重保序。 */
export function contexts(c: DirConnectionDTO | undefined): { key: string; dn: string }[] {
  if (!c) return [];
  const out: { key: string; dn: string }[] = [];
  const add = (key: string, dn?: string) => {
    if (dn && !out.some((o) => o.dn === dn)) out.push({ key, dn });
  };
  add("domain", c.defaultNamingContext);
  add("configuration", c.configurationNamingContext);
  add("schema", c.schemaNamingContext);
  add("forest", c.rootDomainNamingContext);
  return out;
}

/**
 * 目录树：懒加载 + 分页（每页 500）+ 虚拟滚动。树节点只取 objectClass/name 等少量属性，
 * 展开时才请求下一级；所有字符串按纯文本渲染。
 */
export function DirTree(props: TreeProps) {
  // 域/连接代数变化时整棵树重建（比在 effect 里手动清状态更不容易漏）
  return <TreeInner key={`${props.domainId}|${props.conn?.generation ?? 0}|${props.epoch ?? 0}`} {...props} />;
}

interface TreeProps {
  domainId: string;
  conn: DirConnectionDTO | undefined;
  selected: string;
  onSelect: (dn: string) => void;
  onError: (e: AppError) => void;
  /** 外部写操作后递增，整棵树重建重新加载（改名/移动/删除/新建会改变树的形状）。 */
  epoch?: number;
}

function TreeInner({
  domainId,
  conn,
  selected,
  onSelect,
  onError,
}: TreeProps) {
  const { t } = useI18n();
  const ctxs = useMemo(() => contexts(conn), [conn]);
  const [root, setRoot] = useState("");
  const [nodes, setNodes] = useState<Record<string, NodeState>>({});
  const [open, setOpen] = useState<Set<string>>(new Set());
  const gen = useRef(0);

  const rootDn = root || ctxs[0]?.dn || "";

  const inflight = useRef(new Set<string>());
  const aborter = useRef(new AbortController());
  // 未读完的节点游标：卸载/刷新/切换上下文时通知服务器释放（服务器对单连接的并发分页数有限）。
  const nodesRef = useRef(nodes);
  useEffect(() => {
    nodesRef.current = nodes;
  }, [nodes]);
  const releaseCursors = useCallback(() => {
    for (const st of Object.values(nodesRef.current)) {
      if (st.cursor) void DirectoryService.closeCursor(st.cursor).catch(() => undefined);
    }
  }, []);
  useEffect(() => {
    const ac = aborter;
    return () => {
      ac.current.abort(); // 进行中的请求：Go 侧的 ctx 随之取消，游标不会留在服务器上
      releaseCursors();
    };
  }, [releaseCursors]);

  // 先发请求、收到结果后才写状态（同步阶段不 setState）；inflight 防止重复点击「加载更多」
  const load = useCallback(
    async (dn: string, prev?: NodeState) => {
      if (inflight.current.has(dn)) return;
      inflight.current.add(dn);
      const g = gen.current;
      try {
        const p = await DirectoryService.children.with({ signal: aborter.current.signal })(domainId, dn, prev?.cursor ?? "", PAGE);
        if (g !== gen.current) return;
        setNodes((s) => ({ ...s, [dn]: { entries: [...(prev?.entries ?? []), ...p.entries], cursor: p.cursor ?? "", done: p.done } }));
      } catch (e) {
        if (g !== gen.current || aborter.current.signal.aborted) return;
        setNodes((s) => ({ ...s, [dn]: { entries: s[dn]?.entries ?? [], cursor: "", done: true } }));
        onError(toAppError(e));
      } finally {
        inflight.current.delete(dn);
      }
    },
    [domainId, onError],
  );

  // 域或命名上下文变化：整棵树重置并加载根的下一级
  useEffect(() => {
    if (rootDn && conn?.state === "connected") queueMicrotask(() => void load(rootDn));
  }, [rootDn, conn?.state, load]);

  const toggle = (dn: string) => {
    setOpen((s) => {
      const n = new Set(s);
      if (n.has(dn)) n.delete(dn);
      else {
        n.add(dn);
        if (!nodes[dn]) void load(dn);
      }
      return n;
    });
  };

  const rows = useMemo(() => {
    const out: Row[] = [];
    const walk = (dn: string, depth: number) => {
      const st = nodes[dn];
      if (!st) return;
      for (const e of st.entries) {
        const isOpen = open.has(e.dn);
        out.push({ kind: "node", dn: e.dn, name: entryName(e), cls: classKind(e), depth, open: isOpen });
        if (isOpen) walk(e.dn, depth + 1);
      }
      if (st.done && st.entries.length === 0) out.push({ kind: "empty", dn, depth });
      if (!st.done && st.cursor) out.push({ kind: "more", dn, depth });
    };
    out.push({ kind: "node", dn: rootDn, name: rdnName(rootDn), cls: "domain", depth: 0, open: true });
    walk(rootDn, 1);
    return out;
  }, [nodes, open, rootDn]);

  const total = Object.values(nodes).reduce((n, s) => n + s.entries.length, 0);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center justify-between border-b px-3 py-2 text-xs font-medium uppercase tracking-wide text-muted-foreground">
        <span>{t("ldap.tree")}</span>
        <Button variant="ghost" size="icon" className="size-6" aria-label={t("common.refresh")} onClick={() => {
          if (!rootDn) return;
          releaseCursors();
          gen.current++;
          inflight.current.clear();
          setNodes({});
          setOpen(new Set());
          void load(rootDn);
        }}>
          <RefreshCw />
        </Button>
      </div>
      {rootDn ? (
        <VirtualList
          label={t("ldap.tree")}
          className="min-h-0 flex-1"
          items={rows}
          rowHeight={ROW}
          render={(r) => {
            const pad = { paddingLeft: 8 + r.depth * 14 };
            if (r.kind === "more")
              return (
                <button type="button" className="h-full w-full text-left text-xs text-primary hover:underline" style={pad} onClick={() => void load(r.dn, nodes[r.dn])}>
                  {t("ldap.tree.more")}
                </button>
              );
            if (r.kind === "empty")
              return (
                <div className="flex h-full items-center text-xs text-muted-foreground" style={pad}>
                  {t("ldap.tree.empty")}
                </div>
              );
            return (
              <div className={`flex h-full items-center gap-1 text-sm ${selected === r.dn ? "bg-accent" : "hover:bg-accent/50"}`} style={pad}>
                <button type="button" aria-label={r.name} aria-expanded={r.open} className="flex size-5 items-center justify-center" onClick={() => (r.depth === 0 ? undefined : toggle(r.dn))}>
                  {r.open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
                </button>
                <button type="button" className="flex min-w-0 flex-1 items-center gap-1.5 text-left" title={r.dn} onClick={() => onSelect(r.dn)}>
                  <ClassIcon cls={r.cls} />
                  <span className="truncate">{r.name}</span>
                </button>
              </div>
            );
          }}
        />
      ) : null}
      <div className="space-y-1 border-t px-3 py-2 text-xs text-muted-foreground">
        <div className="flex items-center gap-2">
          <span className="shrink-0">{t("ldap.tree.context")}</span>
          <Select aria-label={t("ldap.tree.context")} value={rootDn} onChange={(e) => {
              releaseCursors();
              gen.current++;
              inflight.current.clear();
              setRoot(e.target.value);
              setNodes({});
              setOpen(new Set());
            }} className="text-xs">
            {ctxs.map((c) => (
              <option key={c.dn} value={c.dn}>
                {c.dn}
              </option>
            ))}
          </Select>
        </div>
        <div>{t("ldap.tree.loaded", { n: total })}</div>
      </div>
    </div>
  );
}
