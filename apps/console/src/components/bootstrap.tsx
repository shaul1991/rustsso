"use client";

import Link from "next/link";
import { useEffect, useRef, useState, useSyncExternalStore, type FormEvent } from "react";
import { api, ApiError, describeError } from "@/lib/api";
import type { Translator } from "@/lib/i18n";
import { textError, trim } from "@/lib/text";
import type { BootstrapFinishRequest, BootstrapFinishResponse, BootstrapStartRequest, BootstrapStartResponse } from "@/lib/types";
import { serializeCreationCredential, toCreationOptions } from "@/lib/webauthn";
import { LocaleSwitcher, useI18n } from "./i18n";
import { Mono, Notice } from "./ui";

const MAX_LABEL_CHARS = 64;
const COMMAND = "rustsso bootstrap-admin";
const noSubscription = () => () => {};
const focus = (element: HTMLElement | null) => element?.focus();

type Enrolled = BootstrapFinishResponse & { operator: string };

interface Failed {
  err: unknown;
  /** The token went out with `finish`, which spends it before it judges the passkey. */
  finishing: boolean;
}

function explain({ err, finishing }: Failed, t: Translator): string {
  if (err instanceof DOMException) {
    if (err.name === "NotAllowedError") return t("bootstrap.error.dismissed");
    if (err.name === "InvalidStateError") return t("bootstrap.error.duplicate");
    return t("bootstrap.error.not_created_retry");
  }
  if (!(err instanceof ApiError)) return t("bootstrap.error.not_created");
  if (err.code === "invalid_bootstrap_token") return t("bootstrap.error.invalid_token", { command: COMMAND });
  if (err.code === "invalid_request") return t("bootstrap.error.malformed");
  if (err.status === 403) return t("bootstrap.error.refused");
  if (finishing && (err.status === 0 || err.status >= 500)) return t("bootstrap.error.unconfirmed", { command: COMMAND });
  if (finishing && [400, 401, 404, 409, 410].includes(err.status)) return t("bootstrap.error.passkey_refused", { command: COMMAND });
  if (err.status === 404) return t("bootstrap.error.not_available");
  if ([401, 409, 410].includes(err.status)) return t("bootstrap.error.token_spent", { command: COMMAND });
  return describeError(err, t);
}

/** The first operator's passkey, for whoever holds the one-time token. It signs nobody in. */
export function Bootstrap() {
  const { t, rich } = useI18n();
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
  const [error, setError] = useState<Failed | null>(null);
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
      if (!signal.aborted) setError({ err, finishing });
    } finally {
      clearToken();
      setBusy(false);
    }
  };

  return (
    <main className="grid min-h-screen place-items-center p-6">
      <div className="w-full max-w-md space-y-5 rounded-md border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div>
          <div className="flex items-center justify-between gap-3">
            <h1 className="text-lg font-semibold tracking-tight">rustsso console</h1>
            <LocaleSwitcher />
          </div>
          <p className="muted mt-1">{t("bootstrap.intro")}</p>
        </div>
        {enrolled ? (
          <>
            <h2 ref={focus} tabIndex={-1} className="text-base font-semibold">
              {t("bootstrap.enrolled_title")}
            </h2>
            <Notice tone="ok">{t("bootstrap.enrolled_notice")}</Notice>
            <dl className="space-y-2">
              <div>
                <dt className="muted text-xs">{t("bootstrap.operator")}</dt>
                <dd>
                  <Mono>{enrolled.operator}</Mono>
                </dd>
              </div>
              <div>
                <dt className="muted text-xs">{t("bootstrap.passkey")}</dt>
                <dd>
                  {enrolled.label ?? t("common.unnamed_passkey")}
                  <br />
                  <Mono>{enrolled.credential_id}</Mono>
                </dd>
              </div>
            </dl>
            <Link className="btn btn-primary h-9 w-full justify-center" href="/login">
              {t("bootstrap.sign_in_new")}
            </Link>
          </>
        ) : (
          <>
            <p id="token-help">{rich("bootstrap.help", { command: <Mono>{COMMAND}</Mono> })}</p>
            {!supported && <Notice tone="bad">{t("common.passkeys_unsupported")}</Notice>}
            {error && <Notice tone="bad">{explain(error, t)}</Notice>}
            {/* The inputs have no `name`: a submit before hydration must not put the token in the URL. */}
            <form className="space-y-4" onSubmit={(event) => void enroll(event)}>
              <div className="space-y-1">
                <label className="muted block text-xs" htmlFor="bootstrap-token">
                  {t("bootstrap.token")}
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
                    {shown ? t("bootstrap.hide_token") : t("bootstrap.show_token")}
                  </button>
                </div>
              </div>
              <div className="space-y-1">
                <label className="muted block text-xs" htmlFor="bootstrap-label">
                  {t("bootstrap.label")}
                </label>
                <input
                  id="bootstrap-label"
                  className="input w-full"
                  type="text"
                  autoComplete="off"
                  placeholder={t("common.passkey_label_example")}
                  disabled={busy}
                  value={label}
                  onChange={(event) => {
                    event.target.setCustomValidity(textError(t, event.target.value, MAX_LABEL_CHARS, true));
                    setLabel(event.target.value);
                  }}
                />
              </div>
              <button type="submit" className="btn btn-primary h-9 w-full justify-center" disabled={busy || !supported || !hasToken}>
                {busy ? t("common.waiting_for_passkey") : t("bootstrap.submit")}
              </button>
            </form>
            <p className="muted text-xs">
              {t("bootstrap.already_enrolled")}{" "}
              <Link className="link" href="/login">
                {t("bootstrap.sign_in")}
              </Link>
            </p>
          </>
        )}
      </div>
    </main>
  );
}
