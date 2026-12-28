"use client";

import { useCallback, useEffect, useState } from "react";
import { useI18n } from "@/components/i18n";
import { api, ApiError, describeError } from "./api";
import type { Page } from "./types";

export type Resource<T> =
  | { state: "loading" }
  | { state: "ok"; data: T }
  | { state: "error"; error: ApiError };

function toApiError(err: unknown): ApiError {
  return err instanceof ApiError ? err : new ApiError(0, "network_error");
}

/** Sends the operator to sign-in. Returns true when `err` was a 401. */
export function redirectIfUnauthenticated(err: unknown): boolean {
  if (!(err instanceof ApiError) || err.status !== 401) return false;
  window.location.assign("/login");
  return true;
}

/** Loads data on mount and on `reload()`. A 401 redirects to /login and stays in "loading". */
export function useLoader<T>(load: () => Promise<T>): Resource<T> & { reload: () => void } {
  const [resource, setResource] = useState<Resource<T>>({ state: "loading" });
  const [generation, setGeneration] = useState(0);

  useEffect(() => {
    let current = true;
    load().then(
      (data) => current && setResource({ state: "ok", data }),
      (err: unknown) => {
        if (current && !redirectIfUnauthenticated(err)) setResource({ state: "error", error: toApiError(err) });
      },
    );
    return () => {
      current = false;
    };
  }, [load, generation]);

  const reload = useCallback(() => setGeneration((g) => g + 1), []);
  return { ...resource, reload };
}

export function useApi<T>(path: string) {
  return useLoader(useCallback(() => api<T>(path), [path]));
}

/** A paged list: `next()` follows `next_cursor`, `first()` returns to the newest page. */
export function usePage<T>(path: string) {
  const [cursor, setCursor] = useState<string | null>(null);
  const page = useApi<Page<T>>(cursor ? `${path}?cursor=${encodeURIComponent(cursor)}` : path);
  const next = page.state === "ok" ? page.data.next_cursor : null;
  return { ...page, pager: { paged: cursor !== null, first: () => setCursor(null), next: next ? () => setCursor(next) : null } };
}

/** Runs one mutation at a time, exposing busy and operator-facing error state. */
export function useAction(onDone: () => void) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  // The error itself, not its text: that follows the language.
  const [failed, setFailed] = useState<{ err: unknown } | null>(null);
  const run = (call: () => Promise<unknown>) => {
    setBusy(true);
    setFailed(null);
    call()
      .then(onDone, (err: unknown) => {
        if (!redirectIfUnauthenticated(err)) setFailed({ err });
      })
      .finally(() => setBusy(false));
  };
  return { busy, error: failed && describeError(failed.err, t), run, clearError: () => setFailed(null) };
}
