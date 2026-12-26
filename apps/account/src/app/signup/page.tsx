"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { api, HOME } from "@/lib/api";
import type { CreationChallenge, RealmConfig } from "@/lib/types";
import { useAction } from "@/lib/use-api";
import { createPasskey } from "@/lib/webauthn";
import { AuthShell, Notice, RealmGate } from "@/components/ui";

const FIELDS = [
  { name: "email", label: "Email", type: "email", autoComplete: "email", placeholder: "you@example.com", required: true },
  { name: "display_name", label: "Name", type: "text", autoComplete: "name", placeholder: "", required: false },
  { name: "passkey_label", label: "Passkey name", type: "text", autoComplete: "off", placeholder: "e.g. Work laptop", required: false },
] as const;

function Signup({ config }: { config: RealmConfig }) {
  const [form, setForm] = useState({ email: "", display_name: "", passkey_label: "", invite_code: "" });
  const action = useAction();
  const base = `/auth/v1/realms/${config.realm_slug}`;
  const inviteOnly = config.signup_mode === "invite_only";
  const signIn = (
    <p className="muted text-center">
      Already have an account?{" "}
      <Link className="link" href={`/login?realm=${config.realm_slug}`}>Sign in</Link>
    </p>
  );

  if (config.signup_mode === "closed") {
    return (
      <AuthShell title="Sign-up is closed">
        <Notice tone="warn">
          {config.display_name || config.realm_slug} is not accepting new accounts. Ask your administrator for access.
        </Notice>
        {signIn}
      </AuthShell>
    );
  }

  const signUp = async () => {
    // Blank optional fields are omitted rather than sent as empty strings. The passkey name is
    // not part of `signup/start`, which refuses a field it does not know: it goes to `finish` as `label`.
    const { passkey_label, ...account } = Object.fromEntries(Object.entries(form).flatMap(([key, value]) => (value.trim() ? [[key, value.trim()]] : []))) as Partial<typeof form>;
    const start = await api<CreationChallenge>(`${base}/signup/start`, { body: account });
    const credential = await createPasskey(start.options.publicKey);
    await api(`${base}/signup/finish`, { body: { challenge_id: start.challenge_id, credential, ...(passkey_label && { label: passkey_label }) } });
  };
  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    action.run(signUp, () => window.location.assign(`${HOME}?welcome=1`));
  };
  const field = (name: keyof typeof form) => ({ name, value: form[name], onChange: (e: { target: { value: string } }) => setForm({ ...form, [name]: e.target.value }) });

  return (
    <AuthShell title="Create your account" subtitle={<>for {config.display_name || config.realm_slug}. You will sign in with a passkey, not a password.</>}>
      {action.error && <Notice tone="bad">{action.error}</Notice>}
      <form onSubmit={onSubmit} className="space-y-4">
        {inviteOnly && (
          <label className="block">
            <span className="label">Invite code</span>
            <input className="input font-mono" required autoComplete="off" spellCheck={false} {...field("invite_code")} />
          </label>
        )}
        {FIELDS.map(({ name, label, required, ...input }) => (
          <label key={name} className="block">
            <span className="label">
              {label} {!required && <span className="muted font-normal">(optional)</span>}
            </span>
            <input className="input" required={required} maxLength={name === "email" ? 254 : name === "display_name" ? 128 : 64} {...input} {...field(name)} />
          </label>
        ))}
        <button type="submit" className="btn btn-primary w-full" disabled={action.busy}>{action.busy ? "Waiting for passkey…" : "Create account with a passkey"}</button>
      </form>
      {signIn}
    </AuthShell>
  );
}

export default function SignupPage() {
  return <RealmGate title="Create your account">{(config) => <Signup config={config} />}</RealmGate>;
}
