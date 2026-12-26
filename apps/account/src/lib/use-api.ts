"use client";

import { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { api, ApiError, describeError, MESSAGES } from "./api";

export type Resource<T> = { state: "loading" } | { state: "ok"; data: T } | { state: "error"; error: unknown };

const noSubscription = () => () => {};

/** The page's query string; null while rendering on the server, so markup never depends on it. */
export function useQuery(): URLSearchParams | null {
  const search = useSyncExternalStore(noSubscription, () => window.location.search, () => null);
  return useMemo(() => (search === null ? null : new URLSearchParams(search)), [search]);
}

/**
 * Sends a user without a usable session to where they get one, and back to this page: /login for
 * `401 unauthenticated`, /mfa for a session that still owes its second factor. Returns true if it did.
 */
export function redirectIfUnauthenticated(err: unknown): boolean {
  if (!(err instanceof ApiError)) return false;
  const signedOut = err.status === 401 && !(err.code in MESSAGES);
  const pending = err.status === 403 && err.code === "mfa_required";
  if (!signedOut && !pending) return false;
  window.location.assign(`${pending ? "/mfa" : "/login"}?next=${encodeURIComponent(window.location.pathname + window.location.search)}`);
  return true;
}

/** Loads data on mount and on `reload()`. With `guarded`, a 401 redirects to /login and stays in "loading". */
export function useLoader<T>(load: () => Promise<T>, guarded = false): Resource<T> & { reload: () => void } {
  const [resource, setResource] = useState<Resource<T>>({ state: "loading" });
  const [generation, setGeneration] = useState(0);

  useEffect(() => {
    let current = true;
    load().then(
      (data) => current && setResource({ state: "ok", data }),
      (error: unknown) => {
        if (current && !(guarded && redirectIfUnauthenticated(error))) setResource({ state: "error", error });
      },
    );
    return () => void (current = false);
  }, [load, guarded, generation]);

  const reload = useCallback(() => setGeneration((g) => g + 1), []);
  return { ...resource, reload };
}

export function useApi<T>(path: string, guarded = false) {
  return useLoader(useCallback(() => api<T>(path), [path]), guarded);
}

/** Runs one call at a time, exposing busy and user-facing error state. `explain` overrides the message. */
export function useAction(guarded = false) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = <T,>(call: () => Promise<T>, onDone: (value: T) => void) => {
    setBusy(true);
    setError(null);
    call().then(onDone, (err: unknown) => {
      setBusy(false);
      if (!(guarded && redirectIfUnauthenticated(err))) setError(describeError(err));
    });
  };
  return { busy, error, run, reset: () => (setBusy(false), setError(null)) };
}
