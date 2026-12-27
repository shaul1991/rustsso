"use client";

import Link from "next/link";
import { useEffect, useRef, useState, useSyncExternalStore, type FormEvent } from "react";
import { api, ApiError, describeError } from "@/lib/api";
import { textError, trim } from "@/lib/text";
import type { BootstrapFinishRequest, BootstrapFinishResponse, BootstrapStartRequest, BootstrapStartResponse } from "@/lib/types";
import { serializeCreationCredential, toCreationOptions } from "@/lib/webauthn";
import { Mono, Notice } from "./ui";

const MAX_LABEL_CHARS = 64;
const NEW_TOKEN = "Run rustsso bootstrap-admin on the server to get a new token.";
const noSubscription = () => () => {};
const focus = (element: HTMLElement | null) => element?.focus();

type Enrolled = BootstrapFinishResponse & { operator: string };

/** `finishing`: the token went out with `finish`, which spends it before it judges the passkey. */
function explain(err: unknown, finishing: boolean): string {
  if (err instanceof DOMException) {
    if (err.name === "NotAllowedError") {
      return "The passkey prompt was dismissed or timed out. The token is not used up: paste it again to retry before it expires.";
    }
    if (err.name === "InvalidStateError") return "This authenticator already holds a passkey for this operator. Use another one.";
    return "The passkey could not be created on this device. The token is not used up: paste it again to retry before it expires.";
  }
  if (!(err instanceof ApiError)) return "The passkey could not be created on this device.";
  if (err.code === "invalid_bootstrap_token") {
    return `This token is invalid, expired or already used. ${NEW_TOKEN} If the first operator is already enrolled, sign in instead.`;
  }
  if (err.code === "invalid_request") return "The admin API rejected the request as malformed. Check the token and the label, then try again.";
  if (err.status === 403) return "The console refused this request. Open it at its configured address, reload the page and try again.";
  if (finishing && (err.status === 0 || err.status >= 500)) {
    return `The server did not confirm the enrollment. Try to sign in with the new passkey first. If that fails, the token may be used up: ${NEW_TOKEN}`;
  }
  if (finishing && [400, 401, 404, 409, 410].includes(err.status)) {
    return `The server did not accept this passkey, and the token is now used up. ${NEW_TOKEN}`;
  }
  if (err.status === 404) return "First-operator setup is not available on this server. Check that its admin API is up to date and configured.";
  if ([401, 409, 410].includes(err.status)) return `This token can no longer be used. ${NEW_TOKEN}`;
  return describeError(err);
}

/** The first operator's passkey, for whoever holds the one-time token. It signs nobody in. */
export function Bootstrap() {
  const supported = useSyncExternalStore(
    noSubscription,
    () => typeof window.PublicKeyCredential === "function",
    () => true,
  );
  // Uncontrolled: React copies a controlled value into the `value` attribute, where the serialized
  // page would show the token. It is in the field until submit, then only in the running attempt.
  const tokenInput = useRef<HTMLInputElement>(null);
  const [hasToken, setHasToken] = useState(false);
  const [shown, setShown] = useState(false);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [enrolled, setEnrolled] = useState<Enrolled | null>(null);
  const attempt = useRef<AbortController | null>(null);

  const clearToken = () => {
    if (tokenInput.current) tokenInput.current.value = "";
    setHasToken(false);
    setShown(false);
  };

  // Leaving the page empties the field and closes the prompt, and the token is not sent again.
  useEffect(() => {
    const input = tokenInput.current; // the ref is already null when the cleanup runs
    return () => {
      if (input) input.value = "";
      attempt.current?.abort();
    };
  }, []);

  const enroll = async (event: FormEvent) => {
    event.preventDefault();
    const secret = trim(tokenInput.current?.value ?? "");
    clearToken();
    if (!secret) return;
    const { signal } = (attempt.current = new AbortController());
    const name = trim(label);
    let finishing = false;
    setBusy(true);
    setError(null);
    try {
      const start = await api<BootstrapStartResponse>("/bootstrap/start", { body: { token: secret } satisfies BootstrapStartRequest });
      signal.throwIfAborted();
      const { publicKey } = start.options;
      const credential = await navigator.credentials.create({ publicKey: toCreationOptions(publicKey), signal });
      signal.throwIfAborted();
      if (!(credential instanceof PublicKeyCredential)) throw new DOMException("No passkey", "NotAllowedError");
      const body: BootstrapFinishRequest = {
        token: secret,
        challenge_id: start.challenge_id,
        credential: serializeCreationCredential(credential),
        ...(name && { label: name }),
      };
      finishing = true;
      const done = await api<BootstrapFinishResponse>("/bootstrap/finish", { body });
      setEnrolled({ ...done, operator: publicKey.user.name });
    } catch (err) {
      if (!signal.aborted) setError(explain(err, finishing));
    } finally {
      clearToken();
      setBusy(false);
    }
  };

  return (
    <main className="grid min-h-screen place-items-center p-6">
      <div className="w-full max-w-md space-y-5 rounded-md border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">rustsso console</h1>
          <p className="muted mt-1">One-time setup of the first operator.</p>
        </div>
        {enrolled ? (
          <>
            <h2 ref={focus} tabIndex={-1} className="text-base font-semibold">
              First operator enrolled
            </h2>
            <Notice tone="ok">The passkey is registered and the token is used up. You are not signed in yet.</Notice>
            <dl className="space-y-2">
              <div>
                <dt className="muted text-xs">Operator</dt>
                <dd>
                  <Mono>{enrolled.operator}</Mono>
                </dd>
              </div>
              <div>
                <dt className="muted text-xs">Passkey</dt>
                <dd>
                  {enrolled.label ?? "Unnamed passkey"}
                  <br />
                  <Mono>{enrolled.credential_id}</Mono>
                </dd>
              </div>
            </dl>
            <Link className="btn btn-primary h-9 w-full justify-center" href="/login">
              Sign in with the new passkey
            </Link>
          </>
        ) : (
          <>
            <p id="token-help">
              On the server, run <Mono>rustsso bootstrap-admin</Mono>. It prints a one-time token that expires in 10 minutes. Paste it here to enroll
              the first operator’s passkey.
            </p>
            {!supported && (
              <Notice tone="bad">
                This browser does not support passkeys (WebAuthn). Use a current browser on a device with a platform authenticator or security key.
              </Notice>
            )}
            {error && <Notice tone="bad">{error}</Notice>}
            {/* The inputs have no `name`: a submit before hydration must not put the token in the URL. */}
            <form className="space-y-4" onSubmit={(event) => void enroll(event)}>
              <div className="space-y-1">
                <label className="muted block text-xs" htmlFor="bootstrap-token">
                  Bootstrap token
                </label>
                <div className="flex gap-2">
                  <input
                    ref={tokenInput}
                    id="bootstrap-token"
                    className="input min-w-0 flex-1 font-mono"
                    type={shown ? "text" : "password"}
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    aria-describedby="token-help"
                    required
                    disabled={busy}
                    onChange={(event) => setHasToken(trim(event.currentTarget.value) !== "")}
                  />
                  <button type="button" className="btn" aria-controls="bootstrap-token" disabled={busy} onClick={() => setShown(!shown)}>
                    {shown ? "Hide token" : "Show token"}
                  </button>
                </div>
              </div>
              <div className="space-y-1">
                <label className="muted block text-xs" htmlFor="bootstrap-label">
                  Passkey label (optional)
                </label>
                <input
                  id="bootstrap-label"
                  className="input w-full"
                  type="text"
                  autoComplete="off"
                  placeholder="e.g. Work laptop"
                  disabled={busy}
                  value={label}
                  onChange={(event) => {
                    event.target.setCustomValidity(textError(event.target.value, MAX_LABEL_CHARS, true));
                    setLabel(event.target.value);
                  }}
                />
              </div>
              <button type="submit" className="btn btn-primary h-9 w-full justify-center" disabled={busy || !supported || !hasToken}>
                {busy ? "Waiting for passkey…" : "Enroll passkey"}
              </button>
            </form>
            <p className="muted text-xs">
              Already enrolled?{" "}
              <Link className="link" href="/login">
                Sign in
              </Link>
            </p>
          </>
        )}
      </div>
    </main>
  );
}
