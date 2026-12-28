import type { REGISTRY } from "./index";
import type { en } from "./messages/en";

export type Locale = keyof typeof REGISTRY;

export interface LocaleMeta {
  code: Locale;
  /** The language's name in the language itself. */
  nativeLabel: string;
  htmlLang: string;
  dir: "ltr" | "rtl";
}

export type MessageKey = keyof typeof en;
export type Messages = Record<MessageKey, string>;
export type TranslationParams = Record<string, string | number>;
export type Translator = (key: MessageKey, params?: TranslationParams) => string;
