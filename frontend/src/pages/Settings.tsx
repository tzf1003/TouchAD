import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Notice } from "@/components/Notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Check, Field, Select, TextInput } from "@/components/ui/field";
import { useI18n, type Language } from "@/i18n";
import { useAccessQueryKey, useAccessState, useMinutesLeft } from "@/lib/access";
import { toAppError } from "@/lib/errors";
import { isDensity, PREF_DENSITY, useSavePrefs, type Density } from "@/lib/prefs";
import { useTheme, type ThemePreference } from "@/lib/theme";
import { AccessService, SettingsService } from "@/mygo";
import { ScopeSection } from "./settings/ScopeSection";

/** 关键安全开关（写模式、审批人约束）一律走 AccessService 专用方法，由 Guard 弹系统原生确认框；这里不碰通用 SettingsService。 */
function AccessSection() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const key = useAccessQueryKey();
  const state = useAccessState();
  const left = useMinutesLeft(state.data);
  const [minutes, setMinutes] = useState<string>("");
  const [cancelled, setCancelled] = useState(false);

  const run = useMutation({
    mutationFn: async (fn: () => Promise<unknown>) => {
      setCancelled(false);
      await fn();
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: key }),
    onError: (e) => {
      // 原生确认框里点了取消：不是错误，只提示「已取消」，开关保持原状（状态来自后端，不是本地乐观值）。
      if (toAppError(e).code === "access.confirm_declined") setCancelled(true);
    },
  });
  const s = state.data;
  const err = run.error && toAppError(run.error).code !== "access.confirm_declined" ? run.error : null;

  return (
    <Card className="space-y-4 p-4">
      <h2 className="font-medium">{t("settings.access")}</h2>
      {state.isError ? <ErrorState error={toAppError(state.error)} /> : null}
      {s ? (
        <>
          <div className="flex items-center gap-2 text-sm">
            <span className="text-muted-foreground">{t("settings.access.state")}</span>
            {s.readOnly ? <Badge variant="outline">{t("settings.access.readOnly")}</Badge> : <Badge variant="warning">{t("settings.access.write", { time: s.writeUntil ? new Date(s.writeUntil).toLocaleTimeString() : `${left}` })}</Badge>}
          </div>

          {s.readOnly ? (
            <div className="space-y-2">
              <Field id="write-minutes" label={t("settings.access.minutes")} hint={t("settings.access.enableHint")}>
                <TextInput
                  id="write-minutes"
                  inputMode="numeric"
                  className="max-w-40"
                  placeholder={String(s.defaultMinutes)}
                  value={minutes}
                  onChange={(e) => setMinutes(e.target.value.replace(/\D/g, ""))}
                />
              </Field>
              <Button disabled={run.isPending} onClick={() => run.mutate(() => AccessService.enableWriteMode(minutes ? Number(minutes) : 0))}>
                {t("settings.access.enable")}
              </Button>
            </div>
          ) : (
            <Button variant="outline" disabled={run.isPending} onClick={() => run.mutate(() => AccessService.setReadOnly())}>
              {t("settings.access.backToReadOnly")}
            </Button>
          )}

          <div className="space-y-1">
            <Check id="distinct-approver" label={t("settings.access.distinct")} checked={s.distinctApprover} disabled={run.isPending} onChange={(on) => run.mutate(() => AccessService.setDistinctApprover(on))} />
            <p className="text-xs text-muted-foreground">{t("settings.access.distinctHint")}</p>
          </div>
          <div className="space-y-1">
            <Check id="start-read-only" label={t("settings.access.startReadOnly")} checked={s.startReadOnly} disabled={run.isPending} onChange={(on) => run.mutate(() => AccessService.setStartReadOnly(on))} />
            <p className="text-xs text-muted-foreground">{t("settings.access.startReadOnlyHint")}</p>
          </div>
        </>
      ) : null}
      {cancelled ? <Notice>{t("common.cancelled")}</Notice> : null}
      {err ? <ErrorState error={toAppError(err)} title={t("common.opFailed")} /> : null}
    </Card>
  );
}

function AppearanceSection() {
  const { t, lang } = useI18n();
  const { preference } = useTheme();
  const prefs = useSavePrefs();
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const settings = useQuery({ queryKey: ["settings"], queryFn: () => SettingsService.list() });

  let density: Density = "comfortable";
  try {
    const v: unknown = JSON.parse(settings.data?.[PREF_DENSITY] ?? "null");
    if (isDensity(v)) density = v;
  } catch {
    // 非法值按默认处理
  }

  async function apply(fn: () => Promise<unknown>) {
    setError(null);
    setSaved(false);
    try {
      await fn();
      setSaved(true);
    } catch (e) {
      setError(e);
    }
  }

  return (
    <Card className="space-y-4 p-4">
      <h2 className="font-medium">{t("settings.appearance")}</h2>
      <div className="grid max-w-xl grid-cols-1 gap-3 sm:grid-cols-3">
        <Field id="pref-theme" label={t("settings.theme")}>
          <Select id="pref-theme" value={preference} onChange={(e) => void apply(() => prefs.setTheme(e.target.value as ThemePreference))}>
            <option value="system">{t("theme.system")}</option>
            <option value="light">{t("theme.light")}</option>
            <option value="dark">{t("theme.dark")}</option>
          </Select>
        </Field>
        <Field id="pref-language" label={t("settings.language")}>
          <Select id="pref-language" value={lang} onChange={(e) => void apply(() => prefs.setLanguage(e.target.value as Language))}>
            <option value="zh-CN">{t("settings.language.zh")}</option>
            <option value="en">{t("settings.language.en")}</option>
          </Select>
        </Field>
        <Field id="pref-density" label={t("settings.density")}>
          <Select id="pref-density" value={density} onChange={(e) => void apply(() => prefs.setDensity(e.target.value as Density))}>
            <option value="comfortable">{t("settings.density.comfortable")}</option>
            <option value="compact">{t("settings.density.compact")}</option>
          </Select>
        </Field>
      </div>
      {saved ? <p className="text-sm text-muted-foreground">{t("settings.saved")}</p> : null}
      {error ? <ErrorState error={toAppError(error)} title={t("common.opFailed")} /> : null}
    </Card>
  );
}

export function Settings() {
  const { t } = useI18n();
  return (
    <div className="max-w-4xl space-y-4">
      <h1 className="text-xl font-semibold">{t("settings.title")}</h1>
      <AppearanceSection />
      <AccessSection />
      <ScopeSection />
    </div>
  );
}
