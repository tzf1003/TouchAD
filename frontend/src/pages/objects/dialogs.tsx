import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Button } from "@/components/ui/button";
import { Dialog, DialogBody, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Check, Field, Select, TextInput } from "@/components/ui/field";
import { useI18n, type MessageKey } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import { ObjectService, type DirObject, type ExpectDTO, type ListRequest, type WriteResultDTO } from "@/mygo";
import { defaultParent, type ObjKind } from "./config";

export const expectOf = (o: Pick<DirObject, "whenChanged" | "usnChanged">): ExpectDTO => ({ whenChanged: o.whenChanged, usnChanged: o.usnChanged });

export const listReq = (domainId: string, kind: ObjKind, over: Partial<ListRequest> = {}): ListRequest => ({
  domainId,
  kind,
  baseDn: "",
  oneLevel: false,
  query: "",
  status: "",
  os: "",
  scope: "",
  security: "",
  memberOf: "",
  nested: false,
  pageSize: 200,
  maxResults: 2000,
  cursor: "",
  ...over,
});

/**
 * 写动作对话框外壳：执行一次变更，成功后回调并关闭。
 * 高风险确认由 Go 侧系统原生确认框完成，页面不参与；在确认框里取消不是故障，只给一句中性提示。
 */
export function ActionDialog({
  title,
  target,
  submitLabel,
  canSubmit,
  danger,
  run,
  onDone,
  onClose,
  children,
}: {
  title: string;
  target?: string;
  submitLabel: string;
  canSubmit: boolean;
  danger?: boolean;
  run: () => Promise<WriteResultDTO>;
  onDone: (r: WriteResultDTO) => void;
  onClose: () => void;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const [error, setError] = useState<AppError | null>(null);
  const [declined, setDeclined] = useState(false);
  const m = useMutation({
    mutationFn: run,
    onSuccess: (r) => {
      onDone(r);
      onClose();
    },
    onError: (e) => {
      const ae = toAppError(e);
      if (ae.code === "access.confirm_declined") {
        setDeclined(true);
        setError(null);
        return;
      }
      setDeclined(false);
      setError(ae);
    },
  });
  return (
    <Dialog open onOpenChange={(o) => (!o ? onClose() : undefined)}>
      <DialogContent aria-describedby="obj-dlg-desc">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription id="obj-dlg-desc" className="break-all font-mono text-xs">
            {target ?? t("obj.dlg.noTarget")}
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          {children}
          {declined ? <Notice>{t("common.cancelled")}</Notice> : null}
          {error ? <ErrorState error={error} title={t("common.opFailed")} /> : null}
        </DialogBody>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline">{t("common.cancel")}</Button>
          </DialogClose>
          <Button variant={danger ? "destructive" : "default"} disabled={!canSubmit || m.isPending} onClick={() => m.mutate()}>
            {submitLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

interface Common {
  domainId: string;
  onDone: (r: WriteResultDTO) => void;
  onClose: () => void;
}

/** 目标容器选择：下拉列出本域 OU，也可以直接输入 DN。 */
export function ParentPicker({ id, domainId, baseDn, value, onChange }: { id: string; domainId: string; baseDn: string; value: string; onChange: (v: string) => void }) {
  const { t } = useI18n();
  const ous = useQuery({ queryKey: ["obj-ou-options", domainId], queryFn: () => ObjectService.list(listReq(domainId, "ou", { pageSize: 500, maxResults: 2000 })), staleTime: 60_000 });
  const opts = [baseDn, `CN=Users,${baseDn}`, `CN=Computers,${baseDn}`, ...(ous.data?.objects ?? []).map((o) => o.dn)].filter(Boolean);
  return (
    <Field id={id} label={t("obj.field.parent")} hint={t("obj.field.parentHint")}>
      <TextInput id={id} list={`${id}-opts`} value={value} onChange={(e) => onChange(e.target.value)} spellCheck={false} />
      <datalist id={`${id}-opts`}>
        {[...new Set(opts)].map((d) => (
          <option key={d} value={d} />
        ))}
      </datalist>
    </Field>
  );
}

// ---- 新建 ----

export function CreateDialog({ kind, baseDn, parentDn, ...c }: Common & { kind: ObjKind; baseDn: string; parentDn?: string }) {
  const { t } = useI18n();
  const [parent, setParent] = useState(parentDn || defaultParent(kind, baseDn));
  const [name, setName] = useState("");
  const [sam, setSam] = useState("");
  const [upn, setUpn] = useState("");
  const [given, setGiven] = useState("");
  const [sur, setSur] = useState("");
  const [display, setDisplay] = useState("");
  const [descr, setDescr] = useState("");
  const [mail, setMail] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [must, setMust] = useState(true);
  const [enable, setEnable] = useState(true);
  const [scope, setScope] = useState("global");
  const [security, setSecurity] = useState(true);
  const [dns, setDns] = useState("");
  const pwMismatch = pw !== "" && pw !== pw2;
  const userOk = name.trim() !== "" && sam.trim() !== "" && !pwMismatch && (!enable || pw !== "");
  const ok = parent.trim() !== "" && name.trim() !== "" && (kind === "user" ? userOk : kind === "group" ? true : true);
  const run = () => {
    const d = c.domainId;
    const p = parent.trim();
    switch (kind) {
      case "user":
        return ObjectService.createUser({ domainId: d, parentDn: p, name, samAccountName: sam.trim(), userPrincipalName: upn.trim(), givenName: given, surname: sur, displayName: display, description: descr, mail, password: pw, mustChange: must, enabled: enable });
      case "group":
        return ObjectService.createGroup({ domainId: d, parentDn: p, name, samAccountName: sam.trim(), scope, security, description: descr, mail });
      case "computer":
        return ObjectService.createComputer({ domainId: d, parentDn: p, name, dnsHostName: dns.trim(), description: descr });
      default:
        return ObjectService.createOU({ domainId: d, parentDn: p, name, description: descr });
    }
  };
  const f = (id: string, label: string, v: string, set: (s: string) => void, extra?: { type?: string; hint?: string }) => (
    <Field id={`new-${id}`} label={label} hint={extra?.hint}>
      <TextInput id={`new-${id}`} type={extra?.type} autoComplete="off" value={v} onChange={(e) => set(e.target.value)} />
    </Field>
  );
  return (
    <ActionDialog title={t(`obj.create.${kind}` as MessageKey)} target={parent} submitLabel={t("common.create")} canSubmit={ok} run={run} onDone={c.onDone} onClose={c.onClose}>
      <ParentPicker id="new-parent" domainId={c.domainId} baseDn={baseDn} value={parent} onChange={setParent} />
      {f("name", t("obj.field.name"), name, setName)}
      {kind === "user" || kind === "group" ? f("sam", t("obj.col.sam"), sam, setSam, { hint: kind === "group" ? t("obj.field.samGroupHint") : undefined }) : null}
      {kind === "user" ? (
        <>
          {f("upn", t("obj.col.upn"), upn, setUpn)}
          <div className="grid grid-cols-2 gap-2">
            {f("given", t("obj.col.givenName"), given, setGiven)}
            {f("sur", t("obj.col.surname"), sur, setSur)}
          </div>
          {f("display", t("obj.col.displayName"), display, setDisplay)}
          {f("mail", t("obj.col.mail"), mail, setMail)}
          {f("pw", t("obj.field.password"), pw, setPw, { type: "password", hint: t("obj.field.passwordHint") })}
          {f("pw2", t("obj.field.passwordConfirm"), pw2, setPw2, { type: "password" })}
          {pwMismatch ? <p className="text-xs text-danger">{t("obj.field.passwordMismatch")}</p> : null}
          <Check id="new-must" label={t("obj.field.mustChange")} checked={must} onChange={setMust} disabled={pw === ""} />
          <Check id="new-enable" label={t("obj.field.enableNow")} checked={enable} onChange={setEnable} disabled={pw === ""} />
        </>
      ) : null}
      {kind === "group" ? (
        <>
          <Field id="new-scope" label={t("obj.col.scope")}>
            <Select id="new-scope" value={scope} onChange={(e) => setScope(e.target.value)}>
              <option value="global">{t("obj.scope.global")}</option>
              <option value="domainLocal">{t("obj.scope.domainLocal")}</option>
              <option value="universal">{t("obj.scope.universal")}</option>
            </Select>
          </Field>
          <Check id="new-security" label={t("obj.field.securityGroup")} checked={security} onChange={setSecurity} />
          {f("mail", t("obj.col.mail"), mail, setMail)}
        </>
      ) : null}
      {kind === "computer" ? (
        <>
          {f("dns", t("obj.col.dnsHostName"), dns, setDns)}
          <Notice>{t("obj.create.computerNote")}</Notice>
        </>
      ) : null}
      {f("desc", t("obj.col.description"), descr, setDescr)}
    </ActionDialog>
  );
}

// ---- 编辑 ----

/** 各类型可编辑的字段（属性名 → 文案键与当前值）。与后端白名单一致。 */
export function editFields(o: DirObject): { attr: string; labelKey: MessageKey; value: string }[] {
  const d = { attr: "description", labelKey: "obj.col.description" as MessageKey, value: o.description ?? "" };
  switch (o.kind) {
    case "user":
      return [
        { attr: "givenName", labelKey: "obj.col.givenName", value: o.givenName ?? "" },
        { attr: "sn", labelKey: "obj.col.surname", value: o.surname ?? "" },
        { attr: "displayName", labelKey: "obj.col.displayName", value: o.displayName ?? "" },
        { attr: "userPrincipalName", labelKey: "obj.col.upn", value: o.userPrincipalName ?? "" },
        { attr: "mail", labelKey: "obj.col.mail", value: o.mail ?? "" },
        { attr: "title", labelKey: "obj.col.title", value: o.title ?? "" },
        { attr: "department", labelKey: "obj.col.department", value: o.department ?? "" },
        { attr: "company", labelKey: "obj.col.company", value: o.company ?? "" },
        { attr: "telephoneNumber", labelKey: "obj.col.phone", value: o.telephoneNumber ?? "" },
        { attr: "physicalDeliveryOfficeName", labelKey: "obj.col.office", value: o.office ?? "" },
        { attr: "manager", labelKey: "obj.col.manager", value: o.manager ?? "" },
        d,
      ];
    case "computer":
      return [d, { attr: "location", labelKey: "obj.col.location", value: o.location ?? "" }, { attr: "managedBy", labelKey: "obj.col.managedBy", value: o.managedBy ?? "" }];
    case "group":
      return [d, { attr: "info", labelKey: "obj.col.notes", value: o.info ?? "" }, { attr: "mail", labelKey: "obj.col.mail", value: o.mail ?? "" }, { attr: "managedBy", labelKey: "obj.col.managedBy", value: o.managedBy ?? "" }];
    default:
      return [d, { attr: "managedBy", labelKey: "obj.col.managedBy", value: o.managedBy ?? "" }];
  }
}

export function EditDialog({ obj, ...c }: Common & { obj: DirObject }) {
  const { t } = useI18n();
  const fields = editFields(obj);
  const [vals, setVals] = useState<Record<string, string>>(() => Object.fromEntries(fields.map((f) => [f.attr, f.value])));
  const dirty = Object.fromEntries(fields.filter((f) => (vals[f.attr] ?? "") !== f.value).map((f) => [f.attr, vals[f.attr] ?? ""]));
  return (
    <ActionDialog
      title={t("obj.edit.title")}
      target={obj.dn}
      submitLabel={t("common.save")}
      canSubmit={Object.keys(dirty).length > 0}
      run={() => ObjectService.update({ domainId: c.domainId, dn: obj.dn, kind: obj.kind, set: dirty, expect: expectOf(obj) })}
      onDone={c.onDone}
      onClose={c.onClose}
    >
      <p className="text-xs text-muted-foreground">{t("obj.edit.hint")}</p>
      {fields.map((f) => (
        <Field key={f.attr} id={`edit-${f.attr}`} label={t(f.labelKey)}>
          <TextInput id={`edit-${f.attr}`} autoComplete="off" value={vals[f.attr] ?? ""} onChange={(e) => setVals((v) => ({ ...v, [f.attr]: e.target.value }))} />
        </Field>
      ))}
    </ActionDialog>
  );
}

// ---- 重置口令 ----

export function PasswordDialog({ obj, ...c }: Common & { obj: DirObject }) {
  const { t } = useI18n();
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [must, setMust] = useState(true);
  const [unlock, setUnlock] = useState(obj.locked);
  const mismatch = pw !== "" && pw !== pw2;
  return (
    <ActionDialog
      title={t("obj.password.title")}
      target={obj.dn}
      submitLabel={t("obj.action.resetPassword")}
      canSubmit={pw !== "" && !mismatch}
      danger
      run={() => ObjectService.resetPassword({ domainId: c.domainId, dn: obj.dn, password: pw, mustChange: must, unlock, expect: expectOf(obj) })}
      onDone={c.onDone}
      onClose={c.onClose}
    >
      <Notice>{t("obj.password.note")}</Notice>
      <Field id="pw-new" label={t("obj.field.password")}>
        <TextInput id="pw-new" type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} />
      </Field>
      <Field id="pw-confirm" label={t("obj.field.passwordConfirm")}>
        <TextInput id="pw-confirm" type="password" autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} aria-invalid={mismatch || undefined} />
      </Field>
      {mismatch ? <p className="text-xs text-danger">{t("obj.field.passwordMismatch")}</p> : null}
      {obj.kind === "user" ? <Check id="pw-must" label={t("obj.field.mustChange")} checked={must} onChange={setMust} /> : null}
      <Check id="pw-unlock" label={t("obj.field.unlockToo")} checked={unlock} onChange={setUnlock} />
    </ActionDialog>
  );
}

// ---- 移动 / 改名 / 删除 ----

export function MoveDialog({ obj, baseDn, ...c }: Common & { obj: DirObject; baseDn: string }) {
  const { t } = useI18n();
  const [parent, setParent] = useState("");
  return (
    <ActionDialog
      title={t("obj.move.title")}
      target={obj.dn}
      submitLabel={t("obj.action.move")}
      canSubmit={parent.trim() !== "" && parent.trim().toLowerCase() !== obj.parentDn.toLowerCase()}
      danger
      run={() => ObjectService.move({ domainId: c.domainId, dn: obj.dn, kind: obj.kind, newParentDn: parent.trim(), expect: expectOf(obj) })}
      onDone={c.onDone}
      onClose={c.onClose}
    >
      <Notice tone="warning">{t("obj.move.warn")}</Notice>
      <ParentPicker id="move-parent" domainId={c.domainId} baseDn={baseDn} value={parent} onChange={setParent} />
    </ActionDialog>
  );
}

export function RenameDialog({ obj, ...c }: Common & { obj: DirObject }) {
  const { t } = useI18n();
  const [name, setName] = useState(obj.name);
  return (
    <ActionDialog
      title={t("obj.rename.title")}
      target={obj.dn}
      submitLabel={t("obj.action.rename")}
      canSubmit={name.trim() !== "" && name !== obj.name}
      run={() => ObjectService.rename({ domainId: c.domainId, dn: obj.dn, kind: obj.kind, newName: name.trim(), expect: expectOf(obj) })}
      onDone={c.onDone}
      onClose={c.onClose}
    >
      <Field id="rename-name" label={t("obj.field.name")} hint={t("obj.rename.hint")}>
        <TextInput id="rename-name" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
    </ActionDialog>
  );
}

export function DeleteDialog({ obj, ...c }: Common & { obj: DirObject }) {
  const { t } = useI18n();
  const [recursive, setRecursive] = useState(false);
  return (
    <ActionDialog
      title={t("common.confirmDelete", { name: obj.name })}
      target={obj.dn}
      submitLabel={t("common.delete")}
      canSubmit={!obj.protected}
      danger
      run={() => ObjectService.delete({ domainId: c.domainId, dn: obj.dn, kind: obj.kind, recursive, expect: expectOf(obj) })}
      onDone={c.onDone}
      onClose={c.onClose}
    >
      <p className="text-sm text-muted-foreground">{t("common.confirmDeleteHint")}</p>
      {obj.protected ? <Notice tone="warning">{t("obj.delete.protected")}</Notice> : null}
      {obj.kind === "ou" ? (
        <>
          <Notice tone="warning">{t("obj.delete.ouNote")}</Notice>
          <Check id="del-recursive" label={t("obj.delete.recursive")} checked={recursive} onChange={setRecursive} />
        </>
      ) : null}
    </ActionDialog>
  );
}

// ---- 组成员 ----

/** 选择一批对象（按名称搜索后勾选）；用于「加入成员」与「加入组」。 */
export function PickDialog({
  domainId,
  pickKinds,
  title,
  target,
  submitLabel,
  exclude,
  run,
  onDone,
  onClose,
}: {
  domainId: string;
  pickKinds: ObjKind[];
  title: string;
  target: string;
  submitLabel: string;
  exclude: string[];
  run: (dns: string[]) => Promise<WriteResultDTO>;
  onDone: (r: WriteResultDTO) => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const [kind, setKind] = useState<ObjKind>(pickKinds[0] ?? "user");
  const [q, setQ] = useState("");
  const [term, setTerm] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const res = useQuery({ queryKey: ["obj-pick", domainId, kind, term], queryFn: () => ObjectService.list(listReq(domainId, kind, { query: term, pageSize: 50, maxResults: 50 })), enabled: term.trim() !== "" });
  const skip = new Set(exclude.map((d) => d.toLowerCase()));
  const rows = (res.data?.objects ?? []).filter((o) => !skip.has(o.dn.toLowerCase()));
  const toggle = (dn: string) => setPicked((p) => (p.includes(dn) ? p.filter((x) => x !== dn) : [...p, dn]));
  return (
    <ActionDialog title={title} target={target} submitLabel={`${submitLabel} (${picked.length})`} canSubmit={picked.length > 0} run={() => run(picked)} onDone={onDone} onClose={onClose}>
      <form
        className="flex items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setTerm(q);
        }}
      >
        {pickKinds.length > 1 ? (
          <Field id="pick-kind" label={t("obj.pick.kind")}>
            <Select id="pick-kind" value={kind} onChange={(e) => setKind(e.target.value as ObjKind)}>
              {pickKinds.map((k) => (
                <option key={k} value={k}>
                  {t(`obj.kind.${k}` as MessageKey)}
                </option>
              ))}
            </Select>
          </Field>
        ) : null}
        <div className="min-w-0 flex-1">
          <Field id="pick-q" label={t("obj.pick.search")}>
            <TextInput id="pick-q" value={q} autoComplete="off" onChange={(e) => setQ(e.target.value)} />
          </Field>
        </div>
        <Button type="submit" variant="outline">
          {t("obj.search")}
        </Button>
      </form>
      {res.error ? <ErrorState error={toAppError(res.error)} /> : null}
      {term && res.data && rows.length === 0 ? <p className="text-sm text-muted-foreground">{t("obj.pick.none")}</p> : null}
      <ul className="max-h-56 space-y-1 overflow-y-auto" aria-label={t("obj.pick.results")}>
        {rows.map((o) => (
          <li key={o.dn}>
            <Check id={`pick-${o.dn}`} label={`${o.name}${o.samAccountName ? ` (${o.samAccountName})` : ""}`} checked={picked.includes(o.dn)} onChange={() => toggle(o.dn)} />
          </li>
        ))}
      </ul>
    </ActionDialog>
  );
}
