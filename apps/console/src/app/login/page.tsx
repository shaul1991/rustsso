"use client";

import Link from "next/link";
import { useState, useSyncExternalStore } from "react";
import { api, ApiError, describeError } from "@/lib/api";
import type { Translator } from "@/lib/i18n";
import type { SessionStart } from "@/lib/types";
import { serializeAssertion, toRequestOptions } from "@/lib/webauthn";
import { LocaleSwitcher, useI18n } from "@/components/i18n";
import { Notice } from "@/components/ui";

const noSubscription = () => () => {};

async function signIn(): Promise<void> {
  const start = await api<SessionStart>("/session/start", {});
  const credential = await navigator.credentials.get({ publicKey: toRequestOptions(start.options.publicKey) });
  if (!(credential instanceof PublicKeyCredential)) throw new DOMException("No passkey", "NotAllowedError");
  await api("/session/finish", {
    body: { challenge_id: start.challenge_id, credential: serializeAssertion(credential) },
  });
}

function explain(err: unknown, t: Translator): string {
  if (err instanceof ApiError) {
    if (err.code === "user_verification_required") return t("login.user_verification_required");
    return err.status === 401 || err.status === 403
      ? t("login.rejected")
      : describeError(err, t);
  }
  if (err instanceof DOMException && err.name === "NotAllowedError") {
    return t("login.dismissed");
  }
  return t("login.failed");
}

export default function LoginPage() {
  const { t } = useI18n();
  const supported = useSyncExternalStore(
    noSubscription,
    () => typeof window.PublicKeyCredential === "function",
    () => true,
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ err: unknown } | null>(null);

  const onSignIn = () => {
    setBusy(true);
    setError(null);
    signIn().then(
      () => window.location.assign("/"),
      (err: unknown) => {
        setError({ err });
        setBusy(false);
      },
    );
  };

  return (
    <main className="grid min-h-screen place-items-center p-6">
      <div className="w-full max-w-sm space-y-5 rounded-md border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div>
          <div className="flex items-center justify-between gap-3">
            <h1 className="text-lg font-semibold tracking-tight">rustsso console</h1>
            <LocaleSwitcher />
          </div>
          <p className="muted mt-1">{t("login.intro")}</p>
        </div>
        {!supported && <Notice tone="bad">{t("common.passkeys_unsupported")}</Notice>}
        {error && <Notice tone="bad">{explain(error.err, t)}</Notice>}
        <button type="button" className="btn btn-primary h-9 w-full justify-center" disabled={busy || !supported} onClick={onSignIn}>
          {busy ? t("common.waiting_for_passkey") : t("login.submit")}
        </button>
        <p className="muted text-xs">
          {t("login.initial_setup")}{" "}
          <Link className="link" href="/bootstrap">
            {t("login.enroll_first")}
          </Link>
        </p>
      </div>
    </main>
  );
}
