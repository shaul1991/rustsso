"use client";

import { createContext, createElement, Fragment, useContext, useEffect, useMemo, useState, useSyncExternalStore, type ReactNode } from "react";
import {
  createTranslator,
  DEFAULT_LOCALE,
  isSupportedLocale,
  LOCALE_METADATA,
  persistLocale,
  readStoredLocale,
  SUPPORTED_LOCALES,
  type Locale,
  type MessageKey,
  type Translator,
} from "@/lib/i18n";

/** Like the translator, for messages with elements in them: `{name}` becomes the node of that name. */
export type RichTranslator = (key: MessageKey, nodes: Record<string, ReactNode>) => ReactNode;

export interface I18n {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: Translator;
  rich: RichTranslator;
}

function createI18n(locale: Locale, setLocale: I18n["setLocale"]): I18n {
  const t = createTranslator(locale);
  const rich: RichTranslator = (key, nodes) => {
    // Split at the placeholders: every other part is the name of one.
    const parts = t(key).split(/\{(\w+)\}/);
    return createElement(Fragment, null, ...parts.map((part, i) => (i % 2 === 0 ? part : Object.hasOwn(nodes, part) ? nodes[part] : `{${part}}`)));
  };
  return { locale, setLocale, t, rich };
}

/** What components get outside the provider: English, and no way to change it. */
const I18nContext = createContext<I18n>(createI18n(DEFAULT_LOCALE, () => {}));
export const useI18n = () => useContext(I18nContext);

const noSubscription = () => () => {};

/** `initialLocale` is what the server rendered. Hydration uses the same one, so the two always match. */
export function I18nProvider({ initialLocale, children }: { initialLocale: Locale; children: ReactNode }) {
  const [picked, setPicked] = useState<Locale | null>(null);
  // Differs from `initialLocale` only where the cookie is gone and web storage still has the choice.
  const stored = useSyncExternalStore(noSubscription, readStoredLocale, () => null);
  const chosen = picked ?? stored;
  const locale = chosen ?? initialLocale;

  useEffect(() => {
    const { htmlLang, dir } = LOCALE_METADATA[locale];
    document.documentElement.lang = htmlLang;
    document.documentElement.dir = dir;
    // A language guessed from `Accept-Language` is not a choice, so it is not remembered.
    if (chosen) persistLocale(chosen);
  }, [locale, chosen]);

  const i18n = useMemo(() => createI18n(locale, (next) => isSupportedLocale(next) && setPicked(next)), [locale]);
  return <I18nContext.Provider value={i18n}>{children}</I18nContext.Provider>;
}

export function LocaleSwitcher() {
  const { locale, setLocale, t } = useI18n();
  return (
    <select className="input shrink-0 text-xs" aria-label={t("common.language")} value={locale} onChange={(event) => setLocale(event.target.value as Locale)}>
      {SUPPORTED_LOCALES.map((code) => (
        <option key={code} value={code} lang={LOCALE_METADATA[code].htmlLang}>
          {LOCALE_METADATA[code].nativeLabel}
        </option>
      ))}
    </select>
  );
}
