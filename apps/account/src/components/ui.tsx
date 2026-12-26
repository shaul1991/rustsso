"use client";

import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, ApiError, describeError, REALM_SLUG } from "@/lib/api";
import { qrSvg } from "@/lib/qr-svg";
import type { RealmConfig } from "@/lib/types";
import { useAction, useLoader, useQuery } from "@/lib/use-api";

const TONES = {
  ok: "border-emerald-600/30 bg-emerald-50 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300",
  warn: "border-amber-600/30 bg-amber-50 text-amber-900 dark:bg-amber-950 dark:text-amber-300",
  bad: "border-red-600/30 bg-red-50 text-red-800 dark:bg-red-950 dark:text-red-300",
  neutral: "border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300",
} as const;
export type Tone = keyof typeof TONES;

export function Badge({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium ${TONES[tone]}`}>{children}</span>;
}

export function Notice({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <div role={tone === "bad" ? "alert" : "status"} className={`rounded-md border px-3 py-2.5 ${TONES[tone]}`}>{children}</div>;
}

export const Loading = () => <p role="status" className="muted py-4">Loading…</p>;

/** The centered card of every signed-out screen. */
export function AuthShell({ title, subtitle, children }: { title: string; subtitle?: ReactNode; children: ReactNode }) {
  return (
    <main className="grid min-h-screen place-items-center px-4 py-10">
      <div className="w-full max-w-sm space-y-5 rounded-xl border border-slate-200 bg-white p-6 shadow-sm sm:p-8 dark:border-slate-800 dark:bg-slate-900">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
          {subtitle && <p className="muted mt-1">{subtitle}</p>}
        </div>
        {children}
      </div>
    </main>
  );
}

/** Resolves `?realm=` and its public config before rendering a sign-in or sign-up form. */
export function RealmGate({ title, children }: { title: string; children: (config: RealmConfig, query: URLSearchParams) => ReactNode }) {
  const query = useQuery();
  const realm = query?.get("realm") ?? "";
  const valid = REALM_SLUG.test(realm);
  // An invalid slug never reaches the network; it is answered like an unknown realm.
  const load = useCallback(() => (valid ? api<RealmConfig>(`/auth/v1/realms/${realm}/config`) : Promise.reject(new ApiError(404, "not_found"))), [valid, realm]);
  const config = useLoader(load);
  if (!query) return <AuthShell title={title}>{<Loading />}</AuthShell>;
  if (!valid || (config.state === "error" && config.error instanceof ApiError && config.error.status === 404)) {
    return (
      <AuthShell title={title} subtitle="Enter your organization to continue.">
        {realm && <Notice tone="bad">We could not find an organization named “{realm}”.</Notice>}
        <form method="get" className="space-y-4">
          {query.get("next") && <input type="hidden" name="next" value={query.get("next")!} />}
          <label className="block">
            <span className="label">Organization</span>
            <input className="input" name="realm" required pattern="[a-z][a-z0-9_\-]{0,62}" autoCapitalize="none" autoComplete="organization" spellCheck={false} placeholder="acme" />
          </label>
          <button type="submit" className="btn btn-primary w-full">Continue</button>
        </form>
      </AuthShell>
    );
  }
  if (config.state === "loading") return <AuthShell title={title}>{<Loading />}</AuthShell>;
  if (config.state === "error") {
    return (
      <AuthShell title={title}>
        <Notice tone="bad">{describeError(config.error)}</Notice>
        <button type="button" className="btn w-full" onClick={config.reload}>Retry</button>
      </AuthShell>
    );
  }
  // The slug that was validated and asked for, whatever the answer says: no path is built from a missing field.
  return <>{children({ ...config.data, realm_slug: realm }, query)}</>;
}

/** An inline SVG QR code. Always dark-on-white with a quiet zone, so it scans in dark mode too. */
export function QrCode({ uri, label }: { uri: string; label: string }) {
  const { viewBox, path } = useMemo(() => qrSvg(uri), [uri]);
  return (
    <svg role="img" aria-label={label} viewBox={viewBox} shapeRendering="crispEdges" className="mx-auto size-48 rounded-md">
      <rect width="100%" height="100%" fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}

/** A modal. Escape closes it only when `onClose` is given. */
export function Dialog({ title, onClose, children }: { title: string; onClose?: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.focus();
    const onKey = (event: KeyboardEvent) => event.key === "Escape" && onClose?.();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-10 grid place-items-center overflow-y-auto bg-slate-950/60 p-4">
      <div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-label={title} className="w-full max-w-md space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xl outline-none dark:border-slate-700 dark:bg-slate-900">
        <h2 className="text-base font-semibold">{title}</h2>
        {children}
      </div>
    </div>
  );
}

/** A button that asks for confirmation, then runs one POST or DELETE and reports back through `onDone`. */
export function ConfirmButton(props: {
  label: string;
  title: string;
  path: string;
  method?: "DELETE";
  danger?: boolean;
  disabled?: boolean;
  onDone: (result: unknown) => void;
  children: ReactNode;
}) {
  const { label, title, path, method, danger, disabled, onDone, children } = props;
  const [open, setOpen] = useState(false);
  const action = useAction(true);
  const close = () => (action.reset(), setOpen(false));
  return (
    <>
      <button type="button" className="btn" disabled={disabled} aria-label={title} onClick={() => setOpen(true)}>
        {label}
      </button>
      {open && (
        <Dialog title={title} onClose={close}>
          <div className="space-y-2 text-slate-700 dark:text-slate-300">{children}</div>
          {action.error && <Notice tone="bad">{action.error}</Notice>}
          <div className="flex justify-end gap-2">
            <button type="button" className="btn" onClick={close} disabled={action.busy}>Cancel</button>
            <button type="button" className={`btn ${danger ? "btn-danger" : "btn-primary"}`} disabled={action.busy} onClick={() => action.run(() => api(path, { method }), (result) => (close(), onDone(result)))}>
              {action.busy ? "Working…" : label}
            </button>
          </div>
        </Dialog>
      )}
    </>
  );
}
