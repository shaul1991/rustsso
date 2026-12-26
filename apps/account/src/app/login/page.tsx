"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { api, safeLink, safeNext } from "@/lib/api";
import type { LoginResult, RealmConfig, RequestChallenge } from "@/lib/types";
import { useAction } from "@/lib/use-api";
import { getPasskey } from "@/lib/webauthn";
import { AuthShell, Notice, RealmGate } from "@/components/ui";

function Login({ config, query }: { config: RealmConfig; query: URLSearchParams }) {
  const [email, setEmail] = useState("");
  const action = useAction();
  const base = `/auth/v1/realms/${config.realm_slug}`;
  const next = safeNext(query.get("next"));

  const signIn = async () => {
    const start = await api<RequestChallenge>(`${base}/login/passkey/start`, { body: email.trim() ? { email: email.trim() } : {} });
    const credential = await getPasskey(start.options.publicKey);
    return api<LoginResult>(`${base}/login/passkey/finish`, { body: { challenge_id: start.challenge_id, credential } });
  };
  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    // A second factor is still owed: the session is not usable until /mfa completes it.
    action.run(signIn, (result) => window.location.assign(result?.mfa_required ? `/mfa?next=${encodeURIComponent(next)}` : next));
  };

  // An IdP without a usable `start_url` has nowhere to go and is not offered.
  const idps = (config.external_idps ?? []).flatMap((idp) => {
    const href = safeLink(idp.start_url);
    return href ? [{ key: idp.slug, name: idp.display_name, href }] : [];
  });
  return (
    <AuthShell title="Sign in" subtitle={<>to {config.display_name || config.realm_slug}</>}>
      {action.error && <Notice tone="bad">{action.error}</Notice>}
      <form onSubmit={onSubmit} className="space-y-4">
        <label className="block">
          <span className="label">
            Email <span className="muted font-normal">(optional)</span>
          </span>
          <input className="input" type="email" autoComplete="username webauthn" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" />
        </label>
        <button type="submit" className="btn btn-primary w-full" disabled={action.busy}>{action.busy ? "Waiting for passkey…" : "Sign in with a passkey"}</button>
      </form>
      {idps.length > 0 && (
        <div className="space-y-2 border-t border-slate-200 pt-4 dark:border-slate-800">
          {idps.map((idp) => (
            <a key={idp.key} className="btn w-full" href={idp.href} rel="noreferrer">
              Continue with {idp.name}
            </a>
          ))}
        </div>
      )}
      {config.signup_mode !== "closed" && (
        <p className="muted text-center">
          New here?{" "}
          <Link className="link" href={`/signup?realm=${config.realm_slug}`}>Create an account</Link>
        </p>
      )}
    </AuthShell>
  );
}

export default function LoginPage() {
  return <RealmGate title="Sign in">{(config, query) => <Login config={config} query={query} />}</RealmGate>;
}
