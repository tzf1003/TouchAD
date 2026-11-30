import { useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { isLanguage, useI18n, type Language } from "@/i18n";
import { hasRuntime } from "@/lib/runtime";
import { useTheme, type ThemePreference } from "@/lib/theme";
import { SettingsService } from "@/mygo";

export const PREF_THEME = "ui.theme";
export const PREF_LANGUAGE = "ui.language";
export const PREF_DENSITY = "ui.table_density";

export type Density = "comfortable" | "compact";

function parse(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}

function isTheme(v: unknown): v is ThemePreference {
  return v === "system" || v === "light" || v === "dark";
}

export function isDensity(v: unknown): v is Density {
  return v === "comfortable" || v === "compact";
}

/**
 * 界面偏好的权威来源是后端 SettingsService（键白名单）；本地状态与 localStorage 只是首屏缓存。
 * 启动时用后端值覆盖本地缓存。读取失败不影响界面（沿用缓存）。
 */
export function PreferencesSync() {
  const { setPreference } = useTheme();
  const { setLang } = useI18n();
  const qc = useQueryClient();
  useEffect(() => {
    if (!hasRuntime()) return;
    let cancelled = false;
    SettingsService.list()
      .then((all) => {
        if (cancelled) return;
        const th = parse(all[PREF_THEME] ?? "");
        if (isTheme(th)) setPreference(th);
        const lg = parse(all[PREF_LANGUAGE] ?? "");
        if (isLanguage(lg)) setLang(lg);
        qc.setQueryData(["settings"], all);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [setPreference, setLang, qc]);
  return null;
}

/** 修改偏好：先更新本地让界面立即生效，再写后端；写失败时抛出，由调用方显示。 */
export function useSavePrefs() {
  const { setPreference } = useTheme();
  const { setLang } = useI18n();
  const qc = useQueryClient();
  const save = async (key: string, value: unknown) => {
    await SettingsService.set(key, JSON.stringify(value));
    await qc.invalidateQueries({ queryKey: ["settings"] });
  };
  return {
    setTheme: async (p: ThemePreference) => {
      setPreference(p);
      await save(PREF_THEME, p);
    },
    setLanguage: async (l: Language) => {
      setLang(l);
      await save(PREF_LANGUAGE, l);
    },
    setDensity: (d: Density) => save(PREF_DENSITY, d),
  };
}
