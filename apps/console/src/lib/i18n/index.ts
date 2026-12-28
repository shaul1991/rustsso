import { en } from "./messages/en";
import { ko } from "./messages/ko";
import type { Locale, LocaleMeta, MessageKey, Messages, TranslationParams, Translator } from "./types";

export * from "./types";

export const DEFAULT_LOCALE: Locale = "en";
export const LOCALE_COOKIE = "rustsso_console_locale";
export const LOCALE_STORAGE_KEY = "rustsso.console.locale.v1";

/** One entry per language: what it is called, and its catalog. A language is supported by being in here. */
export const REGISTRY = {
  en: { nativeLabel: "English", htmlLang: "en", dir: "ltr", messages: en },
  ko: { nativeLabel: "한국어", htmlLang: "ko", dir: "ltr", messages: ko },
} as const satisfies Record<string, Omit<LocaleMeta, "code"> & { messages: Messages }>;

export const SUPPORTED_LOCALES = Object.keys(REGISTRY) as readonly Locale[];
export const LOCALE_METADATA = Object.fromEntries(
  SUPPORTED_LOCALES.map((code) => {
    const { nativeLabel, htmlLang, dir } = REGISTRY[code];
    return [code, { code, nativeLabel, htmlLang, dir }];
  }),
) as Record<Locale, LocaleMeta>;

export function isSupportedLocale(value: unknown): value is Locale {
  return (SUPPORTED_LOCALES as readonly unknown[]).includes(value);
}

/** Browsers send far less. Only the ranges that end within it are read: half of one could say something else. */
const MAX_ACCEPT_LANGUAGE = 256;
/** RFC 9110: 0 to 1 with at most three decimals. */
const QUALITY = /^q=(0(?:\.\d{0,3})?|1(?:\.0{0,3})?)$/i;

/** The supported language an `Accept-Language` header likes best, by its exact tag or its base (`ko-KR` is `ko`). */
export function parseAcceptLanguage(header: string | null | undefined): Locale {
  let ranges = header ?? "";
  if (ranges.length > MAX_ACCEPT_LANGUAGE) ranges = ranges.slice(0, Math.max(0, ranges.lastIndexOf(",", MAX_ACCEPT_LANGUAGE)));
  let best: { locale: Locale; quality: number } | null = null;
  for (const range of ranges.split(",")) {
    const [tag = "", ...parameters] = range.split(";").map((part) => part.trim());
    const weight = parameters.length === 0 ? "1" : parameters.length === 1 ? QUALITY.exec(parameters[0]!)?.[1] : undefined;
    const quality = Number(weight ?? 0);
    const name = tag.toLowerCase();
    const locale = SUPPORTED_LOCALES.find((code) => code.toLowerCase() === name) ?? SUPPORTED_LOCALES.find((code) => code.toLowerCase() === name.split("-", 1)[0]);
    // Of equal ones the first wins.
    if (locale && quality > (best?.quality ?? 0)) best = { locale, quality };
  }
  return best?.locale ?? DEFAULT_LOCALE;
}

/** Fills in `{name}` placeholders, once and as plain text. An unknown one stays as it is. */
export function formatMessage(template: string, params: TranslationParams = {}): string {
  return template.replace(/\{(\w+)\}/g, (placeholder, name: string) => (Object.hasOwn(params, name) ? String(params[name]) : placeholder));
}

export function createTranslator(locale: Locale): Translator {
  const messages: Messages = REGISTRY[locale].messages;
  return (key, params) => formatMessage(messages[key], params);
}

/** A status the server names, or as it was sent where it is a new one. */
export function statusText(t: Translator, status: string): string {
  const key = `status.${status}`;
  return Object.hasOwn(en, key) ? t(key as MessageKey) : status;
}

/** The language this browser was told to use, or null. The cookie comes first, as it does on the server. */
export function readStoredLocale(): Locale | null {
  try {
    const prefix = `${LOCALE_COOKIE}=`;
    const pair = document.cookie.split("; ").find((cookie) => cookie.startsWith(prefix));
    const value = pair?.slice(prefix.length);
    if (isSupportedLocale(value)) return value;
  } catch {
    // Cookies are blocked, but web storage may not be.
  }
  try {
    const value = window.localStorage.getItem(LOCALE_STORAGE_KEY);
    return isSupportedLocale(value) ? value : null;
  } catch {
    return null;
  }
}

/** Remembers the language, where the browser lets it: the cookie is for the server, web storage for when the cookie is gone. */
export function persistLocale(locale: Locale): void {
  if (!isSupportedLocale(locale)) return;
  try {
    const secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${LOCALE_COOKIE}=${locale}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
  } catch {
    // Blocked. The language then lasts until the page is reloaded.
  }
  try {
    window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  } catch {
    // Blocked, likewise.
  }
}
