import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plus } from "lucide-react";
import { useState } from "react";
import { DeleteButton } from "@/components/DeleteButton";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, TextInput } from "@/components/ui/field";
import { useI18n } from "@/i18n";
import { toAppError, type AppError } from "@/lib/errors";
import { CredentialService, type CredentialDTO } from "@/mygo";

function CredentialForm({ cred, onDone, onCancel }: { cred: CredentialDTO | null; onDone: () => void; onCancel: () => void }) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const [name, setName] = useState(cred?.name ?? "");
  const [username, setUsername] = useState(cred?.username ?? "");
  const [realm, setRealm] = useState(cred?.realm ?? "");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<AppError | null>(null);

  const save = useMutation({
    mutationFn: async () => {
      if (cred) {
        return CredentialService.update(cred.id, { name, username, realm, password: password === "" ? null : password, passphrase: null });
      }
      return CredentialService.create({ name, kind: "password", username, realm, password, passphrase: "" });
    },
    onSuccess: async () => {
      setPassword(""); // 口令不在页面状态里久留
      await qc.invalidateQueries({ queryKey: ["credentials"] });
      onDone();
    },
    onError: (e) => setError(toAppError(e)),
  });

  return (
    <Card>
      <CardHeader>
        <CardTitle>{cred ? t("creds.edit") : t("creds.new")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <Notice>{t("creds.note")}</Notice>
        <div className="grid grid-cols-2 gap-4">
          <Field id="c-name" label={t("creds.field.name")}>
            <TextInput id="c-name" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field id="c-user" label={t("creds.field.username")}>
            <TextInput id="c-user" autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} />
          </Field>
          <Field id="c-realm" label={t("creds.field.realm")}>
            <TextInput id="c-realm" value={realm} onChange={(e) => setRealm(e.target.value)} />
          </Field>
          <Field id="c-pass" label={cred ? t("creds.field.passwordKeep") : t("creds.field.password")}>
            <TextInput id="c-pass" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
        </div>
        {error ? <ErrorState error={error} title={t("common.opFailed")} /> : null}
        <div className="flex gap-2">
          <Button onClick={() => save.mutate()} disabled={save.isPending}>
            {t("common.save")}
          </Button>
          <Button variant="ghost" onClick={onCancel}>
            {t("common.cancel")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

export function Credentials() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const [editing, setEditing] = useState<CredentialDTO | "new" | null>(null);
  const [opError, setOpError] = useState<AppError | null>(null);
  const list = useQuery({ queryKey: ["credentials"], queryFn: () => CredentialService.list() });
  const remove = useMutation({
    mutationFn: (c: CredentialDTO) => CredentialService.delete(c.id),
    onSuccess: async () => {
      setOpError(null);
      await qc.invalidateQueries({ queryKey: ["credentials"] });
    },
    onError: (e) => setOpError(toAppError(e)),
  });

  if (editing) {
    return (
      <div className="mx-auto max-w-3xl">
        <CredentialForm cred={editing === "new" ? null : editing} onDone={() => setEditing(null)} onCancel={() => setEditing(null)} />
      </div>
    );
  }
  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">{t("creds.title")}</h1>
        <Button onClick={() => setEditing("new")}>
          <Plus />
          {t("creds.new")}
        </Button>
      </div>
      {list.isError ? <ErrorState error={toAppError(list.error)} /> : null}
      {opError ? <ErrorState error={opError} title={t("common.opFailed")} /> : null}
      {list.data?.length === 0 ? <p className="text-sm text-muted-foreground">{t("creds.empty")}</p> : null}
      {list.data && list.data.length > 0 ? (
        <Card>
          <CardContent className="pt-6">
            <table className="w-full text-sm">
              <thead className="text-left text-muted-foreground">
                <tr>
                  <th className="pb-2 font-medium">{t("creds.col.name")}</th>
                  <th className="pb-2 font-medium">{t("creds.col.username")}</th>
                  <th className="pb-2 font-medium">{t("creds.col.realm")}</th>
                  <th className="pb-2 font-medium">{t("creds.col.updated")}</th>
                  <th />
                </tr>
              </thead>
              <tbody className="divide-y">
                {list.data.map((c) => (
                  <tr key={c.id}>
                    <td className="py-2 font-medium">{c.name}</td>
                    <td className="py-2">{c.username}</td>
                    <td className="py-2">{c.realm || t("common.none")}</td>
                    <td className="py-2 text-muted-foreground">{new Date(c.updatedAt).toLocaleString()}</td>
                    <td className="py-2">
                      <div className="flex justify-end gap-1">
                        <Button size="sm" variant="outline" onClick={() => setEditing(c)}>
                          <Pencil />
                          {t("common.edit")}
                        </Button>
                        <DeleteButton name={c.name} onConfirm={() => remove.mutate(c)} />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
