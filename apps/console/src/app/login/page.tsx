"use client";

import Link from "next/link";
import { useState, useSyncExternalStore } from "react";
import { api, ApiError, describeError } from "@/lib/api";
import type { SessionStart } from "@/lib/types";
import { serializeAssertion, toRequestOptions } from "@/lib/webauthn";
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

function explain(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.code === "user_verification_required") return "Sign-in needs user verification (PIN or biometrics) on the passkey.";
    return err.status === 401 || err.status === 403
      ? "Sign-in was rejected. This passkey is not authorized for the console."
      : describeError(err);
  }
  if (err instanceof DOMException && err.name === "NotAllowedError") {
    return "The passkey prompt was dismissed or timed out. Try again.";
  }
  return "Passkey sign-in failed on this device.";
}

export default function LoginPage() {
  const supported = useSyncExternalStore(
    noSubscription,
    () => typeof window.PublicKeyCredential === "function",
    () => true,
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const onSignIn = () => {
    setBusy(true);
    setError(null);
    signIn().then(
      () => window.location.assign("/"),
      (err: unknown) => {
        setError(explain(err));
        setBusy(false);
      },
    );
  };

  return (
    <main className="grid min-h-screen place-items-center p-6">
      <div className="w-full max-w-sm space-y-5 rounded-md border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">rustsso console</h1>
          <p className="muted mt-1">Workforce sign-in with a user-verified passkey.</p>
        </div>
        {!supported && (
          <Notice tone="bad">
            This browser does not support passkeys (WebAuthn). Use a current browser on a device with a platform
            authenticator or security key.
          </Notice>
        )}
        {error && <Notice tone="bad">{error}</Notice>}
        <button type="button" className="btn btn-primary h-9 w-full justify-center" disabled={busy || !supported} onClick={onSignIn}>
          {busy ? "Waiting for passkey…" : "Sign in with passkey"}
        </button>
        <p className="muted text-xs">
          Initial setup?{" "}
          <Link className="link" href="/bootstrap">
            Enroll first operator Passkey
          </Link>
        </p>
      </div>
    </main>
  );
}
