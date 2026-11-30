import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Button } from "@/components/ui/button";
import { Dialog, DialogBody, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Check, Field, Select, TextArea, TextInput } from "@/components/ui/field";
import { useAccessState } from "@/lib/access";
import { toAppError, type AppError } from "@/lib/errors";
import { useI18n } from "@/i18n";
import { DirectoryService, type AttrChangeDTO, type DirEntryDTO, type ExpectDTO, type WriteResultDTO } from "@/mygo";
import { attrOf, parentDn, rdnName } from "./helpers";

/** 条目变更后的回调：newDn 为变更后条目的 DN（删除时为空，调用方应选中父级）。 */
export type Changed = (kind: "modify" | "add" | "rename" | "move" | "delete", result: WriteResultDTO) => void;

type Kind = "modify" | "add" | "rename" | "move" | "delete";

/** 乐观并发基线：用读到的 whenChanged / uSNChanged 原值。服务器上已被他人改过则后端返回 directory.write_conflict。 */
function expectOf(e: DirEntryDTO): ExpectDTO {
  return { whenChanged: attrOf(e, "whenChanged")?.values[0]?.raw, usnChanged: attrOf(e, "uSNChanged")?.values[0]?.raw };
}

/** 转义 RDN 值里的特殊字符（RFC 4514），让用户输入的名称按字面解释。 */
export function escapeRdnValue(v: string): string {
  let out = v.replace(/[\\,+"<>;=]/g, (c) => `\\${c}`);
  if (out.startsWith("#") || out.startsWith(" ")) out = `\\${out}`;
  if (out.endsWith(" ")) out = `${out.slice(0, -1)}\\ `;
  return out;
}

interface Row {
  id: number;
  op: "replace" | "add" | "delete";
  attr: string;
  values: string;
}

/**
 * 条目写操作入口（编辑属性 / 新建子条目 / 重命名 / 移动 / 删除）。
 * 所有写动作都经后端 Guard：只读时按钮置灰；高风险动作由 Go 侧弹系统原生确认框，页面不参与确认。
 * 目标环境返回的任何字符串（属性值、DN、错误）都按纯文本渲染。
 */
export function EntryActions({ domainId, entry, onChanged }: { domainId: string; entry: DirEntryDTO; onChanged: Changed }) {
  const { t } = useI18n();
  const access = useAccessState();
  const readOnly = access.data?.readOnly ?? true;
  const [open, setOpen] = useState<Kind | null>(null);
  const tip = readOnly ? t("ldap.write.readOnlyTip") : undefined;
  const btn = (k: Kind, label: string, icon: React.ReactNode) => (
    <Button variant="outline" size="sm" disabled={readOnly} title={tip} onClick={() => setOpen(k)}>
      {icon}
      {label}
    </Button>
  );
  return (
    <>
      <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={t("ldap.write.group")}>
        {btn("modify", t("ldap.write.edit"), <Pencil className="size-3.5" />)}
        {btn("add", t("ldap.write.add"), <Plus className="size-3.5" />)}
        {btn("rename", t("ldap.write.rename"), null)}
        {btn("move", t("ldap.write.move"), null)}
        {btn("delete", t("ldap.write.delete"), <Trash2 className="size-3.5" />)}
      </div>
      {open ? <WriteDialog kind={open} domainId={domainId} entry={entry} onClose={() => setOpen(null)} onChanged={onChanged} /> : null}
    </>
  );
}

function WriteDialog({ kind, domainId, entry, onClose, onChanged }: { kind: Kind; domainId: string; entry: DirEntryDTO; onClose: () => void; onChanged: Changed }) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const [error, setError] = useState<AppError | null>(null);
  const [declined, setDeclined] = useState(false);
  // 各表单状态
  const [rows, setRows] = useState<Row[]>([{ id: 1, op: "replace", attr: "description", values: "" }]);
  const [childRdn, setChildRdn] = useState("");
  const [childClasses, setChildClasses] = useState("top, organizationalUnit");
  const [childAttrs, setChildAttrs] = useState("");
  const [newName, setNewName] = useState(rdnName(entry.dn));
  const [newParent, setNewParent] = useState(parentDn(entry.dn));
  const [recursive, setRecursive] = useState(false);

  const schema = useQuery({ queryKey: ["ldap-schema", domainId], queryFn: () => DirectoryService.schema(domainId), staleTime: 5 * 60_000, enabled: kind === "modify" || kind === "add" });
  const known = new Map((schema.data ?? []).map((a) => [a.name.toLowerCase(), a]));
  const expect = expectOf(entry);
  const rdnType = entry.dn.split("=")[0] || "CN";

  const toChanges = (): AttrChangeDTO[] =>
    rows
      .filter((r) => r.attr.trim() !== "")
      .map((r) => ({ op: r.op, attr: r.attr.trim(), values: r.values.split("\n").map((v) => v.replace(/\r$/, "")).filter((v) => v !== "") }));

  const parseAttrLines = (s: string): AttrChangeDTO[] =>
    s
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => {
        const i = l.indexOf("=");
        return { op: "add", attr: i < 0 ? l : l.slice(0, i).trim(), values: i < 0 ? [] : [l.slice(i + 1)] };
      });

  const run = useMutation({
    mutationFn: async (): Promise<WriteResultDTO> => {
      switch (kind) {
        case "modify":
          return DirectoryService.modifyEntry({ domainId, dn: entry.dn, changes: toChanges(), expect });
        case "add":
          return DirectoryService.addEntry({
            domainId,
            parentDn: entry.dn,
            rdn: childRdn.includes("=") ? childRdn.trim() : `CN=${escapeRdnValue(childRdn.trim())}`,
            objectClasses: childClasses.split(",").map((s) => s.trim()).filter(Boolean),
            attributes: parseAttrLines(childAttrs),
          });
        case "rename":
          return DirectoryService.renameEntry({ domainId, dn: entry.dn, newRdn: `${rdnType}=${escapeRdnValue(newName.trim())}`, expect });
        case "move":
          return DirectoryService.moveEntry({ domainId, dn: entry.dn, newParentDn: newParent.trim(), expect });
        case "delete":
          return DirectoryService.deleteEntry({ domainId, dn: entry.dn, recursive, expect });
      }
    },
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["ldap-entry"] });
      onChanged(kind, r);
      onClose();
    },
    onError: (e) => {
      const ae = toAppError(e);
      // 在系统确认框里取消不是故障：给一句中性提示，不展示错误码。
      if (ae.code === "access.confirm_declined") {
        setDeclined(true);
        setError(null);
        return;
      }
      setDeclined(false);
      setError(ae);
    },
  });

  const canSubmit =
    !run.isPending &&
    (kind === "modify"
      ? toChanges().length > 0 && toChanges().every((c) => c.op === "delete" || c.values.length > 0 || c.op === "replace")
      : kind === "add"
        ? childRdn.trim() !== "" && childClasses.trim() !== ""
        : kind === "rename"
          ? newName.trim() !== "" && newName !== rdnName(entry.dn)
          : kind === "move"
            ? newParent.trim() !== "" && newParent.trim() !== parentDn(entry.dn)
            : true);

  const update = (id: number, p: Partial<Row>) => setRows((rs) => rs.map((r) => (r.id === id ? { ...r, ...p } : r)));
  const loadCurrent = (r: Row) => {
    const a = attrOf(entry, r.attr.trim());
    if (a && !a.masked && !a.truncated) update(r.id, { values: a.values.map((v) => v.raw).join("\n") });
  };

  return (
    <Dialog open onOpenChange={(o) => (!o ? onClose() : undefined)}>
      <DialogContent aria-describedby="write-desc">
        <DialogHeader>
          <DialogTitle>{t(`ldap.write.title.${kind}`)}</DialogTitle>
          <DialogDescription id="write-desc" className="break-all font-mono text-xs">
            {entry.dn}
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          {kind === "modify" ? (
            <div className="space-y-3">
              <p className="text-xs text-muted-foreground">{t("ldap.write.modifyHint")}</p>
              {rows.map((r, i) => {
                const sc = known.get(r.attr.trim().toLowerCase());
                const warn = sc?.systemOnly ? t("ldap.write.systemOnly") : sc?.singleValued && r.op === "add" ? t("ldap.write.singleValued") : undefined;
                return (
                  <div key={r.id} className="space-y-1 rounded-md border p-2">
                    <div className="flex items-end gap-2">
                      <div className="w-28">
                        <Field id={`op-${r.id}`} label={t("ldap.write.op")}>
                          <Select id={`op-${r.id}`} value={r.op} onChange={(ev) => update(r.id, { op: ev.target.value as Row["op"] })}>
                            <option value="replace">{t("ldap.write.op.replace")}</option>
                            <option value="add">{t("ldap.write.op.add")}</option>
                            <option value="delete">{t("ldap.write.op.delete")}</option>
                          </Select>
                        </Field>
                      </div>
                      <div className="min-w-0 flex-1">
                        <Field id={`attr-${r.id}`} label={t("ldap.col.attribute")}>
                          <TextInput id={`attr-${r.id}`} list="ldap-schema-attrs" value={r.attr} aria-invalid={sc?.systemOnly || undefined} onChange={(ev) => update(r.id, { attr: ev.target.value })} />
                        </Field>
                      </div>
                      <Button variant="ghost" size="sm" disabled={rows.length === 1} onClick={() => setRows((rs) => rs.filter((x) => x.id !== r.id))}>
                        {t("ldap.write.removeRow")}
                      </Button>
                    </div>
                    {warn ? <p className="text-xs text-danger">{warn}</p> : sc ? <p className="text-xs text-muted-foreground">{sc.syntax}</p> : null}
                    <Field id={`val-${r.id}`} label={t("ldap.write.values")} hint={r.op === "delete" ? t("ldap.write.deleteValuesHint") : t("ldap.write.valuesHint")}>
                      <TextArea id={`val-${r.id}`} rows={3} className="font-mono" value={r.values} onChange={(ev) => update(r.id, { values: ev.target.value })} />
                    </Field>
                    {attrOf(entry, r.attr.trim()) && !attrOf(entry, r.attr.trim())?.masked ? (
                      <Button variant="ghost" size="sm" onClick={() => loadCurrent(r)}>
                        {t("ldap.write.loadCurrent")}
                      </Button>
                    ) : null}
                    {i === rows.length - 1 ? null : null}
                  </div>
                );
              })}
              <datalist id="ldap-schema-attrs">
                {(schema.data ?? []).filter((a) => !a.systemOnly).map((a) => (
                  <option key={a.name} value={a.name} />
                ))}
              </datalist>
              <Button variant="outline" size="sm" onClick={() => setRows((rs) => [...rs, { id: Math.max(0, ...rs.map((x) => x.id)) + 1, op: "replace", attr: "", values: "" }])}>
                {t("ldap.write.addRow")}
              </Button>
              <p className="text-xs text-muted-foreground">{t("ldap.write.passwordNote")}</p>
            </div>
          ) : null}

          {kind === "add" ? (
            <div className="space-y-3">
              <Field id="child-rdn" label={t("ldap.write.childName")} hint={t("ldap.write.childNameHint")}>
                <TextInput id="child-rdn" value={childRdn} onChange={(ev) => setChildRdn(ev.target.value)} />
              </Field>
              <Field id="child-classes" label={t("ldap.write.objectClasses")} hint={t("ldap.write.objectClassesHint")}>
                <TextInput id="child-classes" value={childClasses} onChange={(ev) => setChildClasses(ev.target.value)} />
              </Field>
              <Field id="child-attrs" label={t("ldap.write.initialAttrs")} hint={t("ldap.write.initialAttrsHint")}>
                <TextArea id="child-attrs" rows={4} className="font-mono" value={childAttrs} onChange={(ev) => setChildAttrs(ev.target.value)} />
              </Field>
            </div>
          ) : null}

          {kind === "rename" ? (
            <Field id="new-name" label={t("ldap.write.newName")} hint={t("ldap.write.renameHint")}>
              <TextInput id="new-name" value={newName} onChange={(ev) => setNewName(ev.target.value)} />
            </Field>
          ) : null}

          {kind === "move" ? (
            <Field id="new-parent" label={t("ldap.write.newParent")} hint={t("ldap.write.moveHint")}>
              <TextInput id="new-parent" className="font-mono" value={newParent} onChange={(ev) => setNewParent(ev.target.value)} />
            </Field>
          ) : null}

          {kind === "delete" ? (
            <div className="space-y-2">
              <p>{t("ldap.write.deleteWarn")}</p>
              <Check id="del-recursive" label={t("ldap.write.recursive")} checked={recursive} onChange={setRecursive} />
              {recursive ? <p className="text-xs text-danger">{t("ldap.write.recursiveWarn")}</p> : null}
            </div>
          ) : null}

          <p className="text-xs text-muted-foreground">{t("ldap.write.confirmNote")}</p>
          {declined ? <p role="status" className="text-sm text-muted-foreground">{t("ldap.write.declined")}</p> : null}
          {error ? <ErrorState error={error} title={t("ldap.write.failed")} /> : null}
          {error?.code === "directory.write_conflict" ? (
            <Button variant="outline" size="sm" onClick={() => { void qc.invalidateQueries({ queryKey: ["ldap-entry"] }); onClose(); }}>
              {t("ldap.write.reload")}
            </Button>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline" size="sm">{t("common.cancel")}</Button>
          </DialogClose>
          <Button variant={kind === "delete" ? "destructive" : "default"} size="sm" disabled={!canSubmit} onClick={() => run.mutate()}>
            {run.isPending ? t("ldap.write.working") : t(`ldap.write.submit.${kind}`)}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
