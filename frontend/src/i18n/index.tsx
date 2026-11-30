import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { en } from "./en";
import { zhCN, type MessageKey } from "./zh-CN";

export type Language = "zh-CN" | "en";
export type { MessageKey };

const CATALOGS: Record<Language, Record<MessageKey, string>> = { "zh-CN": zhCN, en };
const STORAGE_KEY = "touchad.language";

export function isLanguage(v: unknown): v is Language {
  return v === "zh-CN" || v === "en";
}

function readStored(): Language {
  try {
    const v = window.localStorage.getItem(STORAGE_KEY);
    if (isLanguage(v)) return v;
  } catch {
    // 存储不可用
  }
  return "zh-CN"; // 默认简体中文
}

/** 把 {name} 占位符替换成参数；参数一律当纯文本，不做任何 HTML 处理。 */
export function format(template: string, params?: Record<string, string | number>): string {
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (m, k: string) => (k in params ? String(params[k]) : m));
}

export type Translate = (key: MessageKey, params?: Record<string, string | number>) => string;

interface I18nValue {
  lang: Language;
  setLang: (l: Language) => void;
  t: Translate;
  /** 后端错误码 → 本地化文案；没有对应条目时返回 undefined，由调用方回退到后端给的 message。 */
  errorText: (code: string) => string | undefined;
}

const I18nContext = createContext<I18nValue | null>(null);

/**
 * 语言偏好的权威来源是 SettingsService 的 ui.language（由 Settings 页写入并通过 setLang 同步到这里）；
 * localStorage 只是首屏避免闪烁的缓存。
 */
export function I18nProvider({ children, initial }: { children: ReactNode; initial?: Language }) {
  const [lang, setLangState] = useState<Language>(initial ?? readStored);
  const setLang = useCallback((l: Language) => {
    setLangState(l);
    try {
      window.localStorage.setItem(STORAGE_KEY, l);
    } catch {
      // 忽略
    }
  }, []);
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const value = useMemo<I18nValue>(() => {
    const cat = CATALOGS[lang];
    const t: Translate = (key, params) => format(cat[key], params);
    const errorText = (code: string) => {
      const k = `err.${code}` as MessageKey;
      return k in cat ? cat[k] : undefined;
    };
    return { lang, setLang, t, errorText };
  }, [lang, setLang]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n 必须在 I18nProvider 内使用");
  return ctx;
}
