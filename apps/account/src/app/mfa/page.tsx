"use client";

import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError, describeError, safeNext, setCsrfToken } from "@/lib/api";
import type { MfaMethod, MfaRequired, MfaVerified, Session } from "@/lib/types";
import { useLoader, useQuery } from "@/lib/use-api";
import { AuthShell, Loading, Notice } from "@/components/ui";

const METHODS = [
  { id: "totp", tab: "Authenticator app", label: "6-digit code", hint: "Open your authenticator app and enter the current code." },
  { id: "recovery_code", tab: "Recovery code", label: "Recovery code", hint: "Each recovery code works once." },
] as const;
type Method = (typeof METHODS)[number];

/**
 * What this session still owes. The page is reached by a full navigation, so the CSRF token that
 * `login/passkey/finish` answered is gone: `GET /account/v1/session` answers a pending session with
 * `403 mfa_required`, whose body carries the token and the factors on offer. `null` means the
 * session is already signed in and there is nothing to verify.
 */
async function loadPending(): Promise<MfaMethod[] | null> {
  try {
    setCsrfToken((await api<Session>("/account/v1/session")).csrf_token);
    return null;
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 403 || err.code !== "mfa_required") throw err;
    const { csrf_token, available_mfa } = err.body as MfaRequired;
    setCsrfToken(csrf_token);
    return Array.isArray(available_mfa) && available_mfa.length ? available_mfa : METHODS.map((m) => m.id);
  }
}

export default function MfaPage() {
  const query = useQuery();
  const pending = useLoader(loadPending, true);
  const [selected, setSelected] = useState<MfaMethod>("totp");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lockedOut, setLockedOut] = useState(false);
  const next = safeNext(query?.get("next"));
  const done = pending.state === "ok" && pending.data === null;
  useEffect(() => {
    if (done) window.location.assign(next);
  }, [done, next]);

  const offered = pending.state === "ok" && pending.data ? pending.data : [];
  const methods = METHODS.filter((m) => offered.includes(m.id));
  const method: Method = methods.find((m) => m.id === selected) ?? methods[0] ?? METHODS[0];
  const totp = method.id === "totp";

  const select = (to: Method) => (setSelected(to.id), setCode(""), setError(null));
  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    api<MfaVerified>("/auth/v1/mfa/verify", { body: { method: method.id, code: code.trim() } }).then(
      () => window.location.assign(next),
      (err: unknown) => {
        // A wrong code leaves the challenge open; a lockout closes the authenticator tab only.
        if (err instanceof ApiError && err.code === "totp_locked_out") setLockedOut(true);
        setError(describeError(err));
        setCode("");
        setBusy(false);
      },
    );
  };

  if (pending.state !== "ok" || done) {
    return (
      <AuthShell title="Two-factor authentication">
        {pending.state === "error" ? <Notice tone="bad">{describeError(pending.error)}</Notice> : <Loading />}
        {pending.state === "error" && <button type="button" className="btn w-full" onClick={pending.reload}>Retry</button>}
      </AuthShell>
    );
  }
  return (
    <AuthShell title="Two-factor authentication" subtitle="Confirm it is you to finish signing in.">
      <div role="tablist" aria-label="Verification method" className="grid grid-cols-2 gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-800">
        {methods.map((m) => (
          <button key={m.id} type="button" role="tab" id={`tab-${m.id}`} aria-selected={m === method} className={`h-8 rounded-md font-medium ${m === method ? "bg-white shadow-sm dark:bg-slate-950" : "muted"}`} onClick={() => select(m)}>
            {m.tab}
          </button>
        ))}
      </div>
      {error && <Notice tone="bad">{error}</Notice>}
      <form role="tabpanel" aria-labelledby={`tab-${method.id}`} onSubmit={onSubmit} className="space-y-4">
        <label className="block">
          <span className="label">{method.label}</span>
          {totp ? (
            <input className="input text-center font-mono text-lg tracking-[0.4em]" inputMode="numeric" autoComplete="one-time-code" aria-describedby="mfa-hint" pattern="[0-9]{6}" maxLength={6} required autoFocus value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
          ) : (
            <input className="input font-mono" aria-describedby="mfa-hint" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={64} required value={code} onChange={(e) => setCode(e.target.value)} />
          )}
        </label>
        <p id="mfa-hint" className="muted -mt-2">{method.hint}</p>
        <button type="submit" className="btn btn-primary w-full" disabled={busy || (totp && (lockedOut || code.length !== 6))}>{busy ? "Verifying…" : "Verify"}</button>
      </form>
      <p className="muted text-center">
        <Link className="link" href="/login">Back to sign in</Link>
      </p>
    </AuthShell>
  );
}
