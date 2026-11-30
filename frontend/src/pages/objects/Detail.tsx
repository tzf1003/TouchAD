import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Pencil, Plus, Power, ShieldOff, Trash2, UserMinus, UserPlus, FolderInput, Type, Unlock } from "lucide-react";
import { useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useI18n, type MessageKey } from "@/i18n";
import { useAccessState } from "@/lib/access";
import { toAppError, type AppError } from "@/lib/errors";
import { ObjectService, type ObjectDetail, type WriteResultDTO } from "@/mygo";
import { accountState, type ObjKind } from "./config";
import { CreateDialog, DeleteDialog, EditDialog, expectOf, MoveDialog, PasswordDialog, PickDialog, RenameDialog } from "./dialogs";
import { fmtTime } from "./format";

type Dlg = "edit" | "password" | "move" | "rename" | "delete" | "addMembers" | "joinGroups" | "create";

/** 详情抽屉：摘要、成员关系与常用操作。所有写动作经后端 Guard；只读时按钮置灰而不是隐藏。 */
export function ObjectDetailPanel({ domainId, baseDn, kind, dn, onChanged, onGone }: { domainId: string; baseDn: string; kind: ObjKind; dn: string; onChanged: () => void; onGone: () => void }) {
  const { t, lang } = useI18n();
  const qc = useQueryClient();
  const access = useAccessState();
  const readOnly = access.data?.readOnly ?? true;
  const tip = readOnly ? t("ldap.write.readOnlyTip") : undefined;
  const [dlg, setDlg] = useState<Dlg | null>(null);
  const [err, setErr] = useState<AppError | null>(null);
  const [notice, setNotice] = useState("");
  const q = useQuery({ queryKey: ["obj-detail", domainId, kind, dn], queryFn: () => ObjectService.get(domainId, dn, kind) });

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["obj-detail"] });
    onChanged();
  };
  const done = (what: "modify" | "move" | "rename" | "delete") => (r: WriteResultDTO) => {
    setErr(null);
    setNotice(r.auditFailed ? t("obj.auditFailed") : "");
    refresh();
    if (what === "delete") onGone();
  };
  const quick = useMutation({
    mutationFn: (fn: () => Promise<WriteResultDTO>) => fn(),
    onSuccess: done("modify"),
    onError: (e) => {
      const ae = toAppError(e);
      setNotice(ae.code === "access.confirm_declined" ? t("common.cancelled") : "");
      setErr(ae.code === "access.confirm_declined" ? null : ae);
    },
  });

  if (q.error) return <ErrorState error={toAppError(q.error)} />;
  const o = q.data;
  if (!o) return <p className="p-3 text-sm text-muted-foreground">{t("common.loading")}</p>;
  const st = accountState(o);
  const isAccount = o.kind === "user" || o.kind === "computer";
  const common = { domainId, onDone: done("modify"), onClose: () => setDlg(null) };
  const btn = (label: string, icon: React.ReactNode, onClick: () => void, extra?: { danger?: boolean; disabled?: boolean }) => (
    <Button variant={extra?.danger ? "destructive-outline" : "outline"} size="sm" disabled={readOnly || extra?.disabled || quick.isPending} title={tip} onClick={onClick}>
      {icon}
      {label}
    </Button>
  );
  const row = (k: MessageKey, v?: string | number | boolean, mono = false) => {
    if (v === undefined || v === "" || v === false) return null;
    return (
      <div className="grid grid-cols-[8.5rem_1fr] gap-2 py-0.5">
        <dt className="text-muted-foreground">{t(k)}</dt>
        <dd className={`break-all ${mono ? "font-mono text-xs" : ""}`}>{v === true ? t("common.yes") : String(v)}</dd>
      </div>
    );
  };
  const time = (k: MessageKey, v?: string) => row(k, v ? fmtTime(v, lang) : undefined);

  return (
    <div className="space-y-3 text-sm" aria-label={t("obj.detail.aria")}>
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-base font-semibold">{o.name}</h2>
          {isAccount ? (
            <Badge variant={st === "enabled" ? "success" : st === "locked" ? "warning" : "secondary"}>{t(`obj.status.${st}` as MessageKey)}</Badge>
          ) : null}
          {o.kind === "group" ? <Badge variant="outline">{t(`obj.scope.${o.groupScope ?? "global"}` as MessageKey)}</Badge> : null}
          {o.kind === "group" ? <Badge variant="outline">{o.security ? t("obj.group.security") : t("obj.group.distribution")}</Badge> : null}
          {o.isDomainController ? <Badge variant="info">{t("obj.computer.dc")}</Badge> : null}
          {o.protected ? <Badge variant="warning">{t("obj.protected")}</Badge> : null}
          {o.adminCount ? <Badge variant="warning">{t("obj.adminCount")}</Badge> : null}
        </div>
        <p className="break-all font-mono text-xs text-muted-foreground">{o.dn}</p>
      </div>

      {o.kind === "computer" ? <Notice>{t("obj.computer.directoryOnly")}</Notice> : null}
      {notice ? <Notice tone="warning">{notice}</Notice> : null}
      {err ? <ErrorState error={err} title={t("common.opFailed")} /> : null}

      <div className="flex flex-wrap gap-1.5" role="group" aria-label={t("ldap.write.group")}>
        {btn(t("common.edit"), <Pencil />, () => setDlg("edit"))}
        {isAccount
          ? btn(o.enabled ? t("obj.action.disable") : t("obj.action.enable"), <Power />, () => quick.mutate(() => ObjectService.setEnabled({ domainId, dn: o.dn, enabled: !o.enabled, expect: expectOf(o) })))
          : null}
        {o.kind === "user" && o.locked ? btn(t("obj.action.unlock"), <Unlock />, () => quick.mutate(() => ObjectService.unlock(domainId, o.dn, expectOf(o)))) : null}
        {isAccount ? btn(t("obj.action.resetPassword"), <KeyRound />, () => setDlg("password")) : null}
        {o.kind === "group" ? btn(t("obj.action.addMembers"), <UserPlus />, () => setDlg("addMembers")) : null}
        {o.kind === "user" || o.kind === "computer" ? btn(t("obj.action.joinGroups"), <UserPlus />, () => setDlg("joinGroups")) : null}
        {o.kind === "ou" ? btn(t("obj.action.createChild"), <Plus />, () => setDlg("create")) : null}
        {btn(t("obj.action.rename"), <Type />, () => setDlg("rename"))}
        {btn(t("obj.action.move"), <FolderInput />, () => setDlg("move"))}
        {btn(t("common.delete"), <Trash2 />, () => setDlg("delete"), { danger: true })}
      </div>

      <dl>
        {row("obj.col.sam", o.samAccountName, true)}
        {row("obj.col.displayName", o.displayName)}
        {row("obj.col.upn", o.userPrincipalName, true)}
        {row("obj.col.mail", o.mail)}
        {row("obj.col.title", o.title)}
        {row("obj.col.department", o.department)}
        {row("obj.col.company", o.company)}
        {row("obj.col.phone", o.telephoneNumber)}
        {row("obj.col.office", o.office)}
        {row("obj.col.manager", o.manager, true)}
        {row("obj.col.dnsHostName", o.dnsHostName, true)}
        {row("obj.col.os", [o.operatingSystem, o.operatingSystemVersion].filter(Boolean).join(" "))}
        {row("obj.col.location", o.location)}
        {row("obj.col.managedBy", o.managedBy, true)}
        {row("obj.col.description", o.description)}
        {row("obj.col.notes", o.info)}
        {row("obj.col.sid", o.sid, true)}
        {isAccount ? row("obj.col.uac", o.userAccountControl, true) : null}
        {o.passwordNeverExpires ? row("obj.col.pwdNeverExpires", true) : null}
        {o.mustChangePassword ? row("obj.col.mustChange", true) : null}
        {time("obj.col.pwdLastSet", o.passwordLastSet)}
        {time("obj.col.lastLogon", o.lastLogonTimestamp)}
        {time("obj.col.accountExpires", o.accountExpires)}
        {time("obj.col.created", o.whenCreated)}
        {time("obj.col.changed", o.whenChanged)}
        {o.kind === "ou" ? row("obj.col.childCount", o.childCount) : null}
      </dl>

      {o.kind === "group" ? <MemberList o={o} domainId={domainId} disabled={readOnly || quick.isPending} tip={tip} onRemove={(m) => quick.mutate(() => ObjectService.removeMembers({ domainId, groupDn: o.dn, members: [m], expect: expectOf(o) }))} /> : null}
      {o.kind !== "ou" ? (
        <section className="space-y-1">
          <h3 className="text-xs font-semibold text-muted-foreground">{t("obj.memberOf", { n: o.memberOf.length })}</h3>
          {o.memberOf.length === 0 ? <p className="text-xs text-muted-foreground">{t("common.none")}</p> : null}
          <ul className="space-y-0.5">
            {o.memberOf.map((g) => (
              <li key={g} className="flex items-center gap-2">
                <span className="min-w-0 flex-1 break-all font-mono text-xs">{g}</span>
                <Button size="sm" variant="ghost" disabled={readOnly || quick.isPending} title={tip} aria-label={`${t("obj.action.leaveGroup")} ${g}`} onClick={() => quick.mutate(() => ObjectService.removeMembers({ domainId, groupDn: g, members: [o.dn], expect: {} }))}>
                  <UserMinus />
                </Button>
              </li>
            ))}
          </ul>
          {o.memberOfTruncated ? <p className="text-xs text-muted-foreground">{t("obj.truncated")}</p> : null}
        </section>
      ) : null}

      {dlg === "edit" ? <EditDialog obj={o} {...common} /> : null}
      {dlg === "password" ? <PasswordDialog obj={o} {...common} /> : null}
      {dlg === "move" ? <MoveDialog obj={o} baseDn={baseDn} {...common} onDone={done("move")} /> : null}
      {dlg === "rename" ? <RenameDialog obj={o} {...common} onDone={done("rename")} /> : null}
      {dlg === "delete" ? <DeleteDialog obj={o} {...common} onDone={done("delete")} /> : null}
      {dlg === "create" ? <CreateOuChild parent={o} baseDn={baseDn} {...common} /> : null}
      {dlg === "addMembers" ? (
        <PickDialog
          domainId={domainId}
          pickKinds={["user", "computer", "group"]}
          title={t("obj.action.addMembers")}
          target={o.dn}
          submitLabel={t("obj.action.add")}
          exclude={[...(o.members ?? []), o.dn]}
          run={(dns) => ObjectService.addMembers({ domainId, groupDn: o.dn, members: dns, expect: expectOf(o) })}
          onDone={done("modify")}
          onClose={() => setDlg(null)}
        />
      ) : null}
      {dlg === "joinGroups" ? (
        <PickDialog
          domainId={domainId}
          pickKinds={["group"]}
          title={t("obj.action.joinGroups")}
          target={o.dn}
          submitLabel={t("obj.action.join")}
          exclude={o.memberOf}
          run={async (groups) => {
            let last: WriteResultDTO = { dn: o.dn, risk: "low" };
            for (const g of groups) last = await ObjectService.addMembers({ domainId, groupDn: g, members: [o.dn], expect: {} });
            return last;
          }}
          onDone={done("modify")}
          onClose={() => setDlg(null)}
        />
      ) : null}
    </div>
  );
}

/** OU 下新建子对象：先选类型再进入对应表单。 */
function CreateOuChild({ parent, baseDn, ...c }: { parent: ObjectDetail; baseDn: string; domainId: string; onDone: (r: WriteResultDTO) => void; onClose: () => void }) {
  const { t } = useI18n();
  const [kind, setKind] = useState<ObjKind | null>(null);
  if (kind) return <CreateDialog kind={kind} baseDn={baseDn} parentDn={parent.dn} {...c} />;
  const kinds: ObjKind[] = ["user", "group", "computer", "ou"];
  return (
    <div role="dialog" aria-label={t("obj.action.createChild")} className="fixed inset-0 z-50 flex items-center justify-center bg-overlay">
      <div className="w-72 space-y-2 rounded-xl border bg-popover p-4 shadow-dialog">
        <h3 className="text-base font-semibold">{t("obj.action.createChild")}</h3>
        <div className="grid gap-1.5">
          {kinds.map((k) => (
            <Button key={k} variant="outline" onClick={() => setKind(k)}>
              {t(`obj.create.${k}` as MessageKey)}
            </Button>
          ))}
          <Button variant="ghost" onClick={c.onClose}>
            {t("common.cancel")}
          </Button>
        </div>
      </div>
    </div>
  );
}

function MemberList({ o, disabled, tip, onRemove }: { o: ObjectDetail; domainId: string; disabled: boolean; tip?: string; onRemove: (dn: string) => void }) {
  const { t } = useI18n();
  const members = o.members ?? [];
  return (
    <section className="space-y-1">
      <h3 className="flex items-center gap-1 text-xs font-semibold text-muted-foreground">
        <ShieldOff className="hidden" />
        {t("obj.members", { n: o.memberCount })}
      </h3>
      {members.length === 0 ? <p className="text-xs text-muted-foreground">{t("common.none")}</p> : null}
      <ul className="max-h-64 space-y-0.5 overflow-y-auto">
        {members.map((m) => (
          <li key={m} className="flex items-center gap-2">
            <span className="min-w-0 flex-1 break-all font-mono text-xs">{m}</span>
            <Button size="sm" variant="ghost" disabled={disabled} title={tip} aria-label={`${t("obj.action.removeMember")} ${m}`} onClick={() => onRemove(m)}>
              <UserMinus />
            </Button>
          </li>
        ))}
      </ul>
      {o.membersTruncated ? <p className="text-xs text-muted-foreground">{t("obj.truncated")}</p> : null}
    </section>
  );
}
