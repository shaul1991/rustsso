"use client";

import { createContext, useContext } from "react";
import { APP_TYPES, type AppType, type KitSource } from "./onboarding";

/** Everything the guide remembers. No credential, configuration or server answer belongs in it. */
export interface GuideRecord {
  v: 1;
  status: "open" | "dismissed" | "completed";
  step: 1 | 2 | 3 | 4 | 5;
  path: "ai" | "console" | null;
  app_type: AppType | null;
  realm_id: string | null;
  client_id: string | null;
}

export const NEW_GUIDE: GuideRecord = { v: 1, status: "open", step: 1, path: null, app_type: null, realm_id: null, client_id: null };

const oneOf =
  (...values: unknown[]) =>
  (value: unknown) =>
    values.includes(value);
const idOrNull = (pattern: RegExp) => (value: unknown) => value === null || (typeof value === "string" && pattern.test(value));
const FIELDS: Record<keyof GuideRecord, (value: unknown) => boolean> = {
  v: oneOf(1),
  status: oneOf("open", "dismissed", "completed"),
  step: oneOf(1, 2, 3, 4, 5),
  path: oneOf("ai", "console", null),
  app_type: oneOf(...APP_TYPES, null),
  realm_id: idOrNull(/^[a-z][a-z0-9_-]{0,62}$/),
  client_id: idOrNull(/^[a-z0-9_-]{1,64}$/),
};
const KEYS = Object.keys(FIELDS) as (keyof GuideRecord)[];

/** The record in `raw`, or null unless it has exactly the known keys with valid values. */
export function parseGuide(raw: string | null): GuideRecord | null {
  if (raw === null) return null;
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null || Object.keys(value).length !== KEYS.length) return null;
  const record = value as Record<string, unknown>;
  return KEYS.every((key) => Object.hasOwn(record, key) && FIELDS[key](record[key])) ? (value as GuideRecord) : null;
}

export const guideKey = (sub: string) => `rustsso.console.guide.v1:${sub}`;

/** Records web storage did not take (blocked or full). They last until the page is reloaded. */
const memory = new Map<string, string>();

export function readGuide(sub: string): GuideRecord | null {
  const key = guideKey(sub);
  let raw = memory.get(key) ?? null;
  try {
    raw ??= window.localStorage.getItem(key);
  } catch {
    // Blocked: whatever is in memory is all there is.
  }
  return parseGuide(raw);
}

export function writeGuide(sub: string, record: GuideRecord): void {
  const key = guideKey(sub);
  const raw = JSON.stringify(record, KEYS);
  try {
    window.localStorage.setItem(key, raw);
    memory.delete(key);
  } catch {
    memory.set(key, raw);
  }
}

/** Forgets the guide's progress of one operator. Nothing on the server changes. */
export function clearGuide(sub: string): void {
  memory.delete(guideKey(sub));
  try {
    window.localStorage.removeItem(guideKey(sub));
  } catch {
    // Blocked, so nothing was stored either.
  }
}

export interface Guide {
  record: GuideRecord | null;
  visible: boolean;
  /** A valid client preview while direct setup is off. In memory only. */
  previewed: KitSource | null;
  /** Goes up when a realm or client was saved or picked, so the guide can load it again. */
  revision: number;
  /** Goes up when the operator, not the page, brought the step on screen: it then gets the focus. */
  focus: number;
  /** `opener`: the element id that gets the focus back when the guide closes. */
  open: (opener: string, step?: GuideRecord["step"]) => void;
  close: () => void;
  reset: () => void;
  goTo: (step: GuideRecord["step"]) => void;
  /** Records a choice or a result. Ignored until the guide was opened once. */
  note: (patch: Partial<Pick<GuideRecord, "status" | "path" | "app_type" | "realm_id" | "client_id">>) => void;
  preview: (source: KitSource | null) => void;
}

const nothing = () => {};
/** What components get outside the console shell: a guide that is closed and stays so. */
const NO_GUIDE: Guide = { record: null, visible: false, previewed: null, revision: 0, focus: 0, open: nothing, close: nothing, reset: nothing, goTo: nothing, note: nothing, preview: nothing };

export const GuideContext = createContext<Guide>(NO_GUIDE);
export const useGuide = () => useContext(GuideContext);
