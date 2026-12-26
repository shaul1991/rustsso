"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import { api, describeError, formatTime, setCsrfToken, summarizeUserAgent } from "@/lib/api";
import type { CreationChallenge, RecoveryCodes, Security, Session, TotpEnrollment } from "@/lib/types";
import { useAction, useApi, useLoader, useQuery } from "@/lib/use-api";
import { createPasskey } from "@/lib/webauthn";
import { Badge, ConfirmButton, Dialog, Loading, Notice, QrCode } from "./ui";

type CardProps = { security: Security; reload: () => void };

function Card({ title, description, action, children }: { title: string; description: string; action?: ReactNode; children?: ReactNode }) {
  return (
    <section aria-label={title} className="rounded-xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <header className="flex flex-wrap items-start justify-between gap-3 px-5 py-4">
        <div className="min-w-0 flex-1 basis-60">
          <h2 className="text-base font-semibold">{title}</h2>
          <p className="muted mt-0.5">{description}</p>
        </div>
        {action}
      </header>
      {children}
    </section>
  );
}

const Rows = ({ empty, children }: { empty: string; children: ReactNode[] }) =>
  children.length ? <ul className="divide-y divide-slate-200 border-t border-slate-200 dark:divide-slate-800 dark:border-slate-800">{children}</ul> : <p className="muted border-t border-slate-200 px-5 py-4 dark:border-slate-800">{empty}</p>;

function Row({ title, detail, action }: { title: ReactNode; detail: string; action: ReactNode }) {
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
      <div className="min-w-0">
        <p className="flex flex-wrap items-center gap-2 font-medium">{title}</p>
        <p className="muted text-xs">{detail}</p>
      </div>
      {action}
    </li>
  );
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button type="button" className="btn" onClick={() => void navigator.clipboard?.writeText(text).then(() => setCopied(true), () => {})}>
      {copied ? "Copied" : label}
    </button>
  );
}

function Passkeys({ security: { passkeys }, reload }: CardProps) {
  const [label, setLabel] = useState<string | null>(null);
  const action = useAction(true);
  const close = () => (action.reset(), setLabel(null));
  const add = async () => {
    // `start` takes no body; the name goes to `finish` as `label`, and is left out when blank.
    const start = await api<CreationChallenge>("/account/v1/passkeys/register/start", {});
    const credential = await createPasskey(start.options.publicKey);
    const name = label?.trim();
    await api("/account/v1/passkeys/register/finish", { body: { challenge_id: start.challenge_id, credential, ...(name && { label: name }) } });
  };
  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    action.run(add, () => (close(), reload()));
  };
  const only = passkeys.length <= 1;
  return (
    <Card
      title="Passkeys"
      description="Sign in with your fingerprint, face, screen lock, or a security key."
      action={
        <button type="button" className="btn btn-primary" onClick={() => setLabel("")}>
          Add passkey
        </button>
      }
    >
      <Rows empty="No passkeys are enrolled.">
        {passkeys.map((key) => (
          <Row
            key={key.credential_id}
            title={
              <>
                {key.label || "Passkey"} {key.backup_state && <Badge tone="ok">Synced</Badge>}
              </>
            }
            detail={`Added ${formatTime(key.created_at)} · Last used ${formatTime(key.last_used_at)}`}
            action={
              <ConfirmButton label="Remove" title={`Remove passkey ${key.label || "Passkey"}`} path={`/account/v1/passkeys/${key.credential_id}`} method="DELETE" danger disabled={only} onDone={reload}>
                <p>You will no longer be able to sign in with “{key.label || "this passkey"}”. This cannot be undone.</p>
              </ConfirmButton>
            }
          />
        ))}
      </Rows>
      {only && passkeys.length === 1 && <p className="muted px-5 pb-4 text-xs">Your only passkey cannot be removed. Add another one first.</p>}
      {label !== null && (
        <Dialog title="Add a passkey" onClose={close}>
          <form onSubmit={onSubmit} className="space-y-4">
            <label className="block">
              <span className="label">
                Passkey name <span className="muted font-normal">(optional)</span>
              </span>
              <input className="input" maxLength={64} autoFocus autoComplete="off" placeholder="e.g. Work laptop" value={label} onChange={(e) => setLabel(e.target.value)} />
            </label>
            {action.error && <Notice tone="bad">{action.error}</Notice>}
            <div className="flex justify-end gap-2">
              <button type="button" className="btn" onClick={close}>Cancel</button>
              <button type="submit" className="btn btn-primary" disabled={action.busy}>{action.busy ? "Waiting for passkey…" : "Continue"}</button>
            </div>
          </form>
        </Dialog>
      )}
    </Card>
  );
}

function Totp({ security: { totp }, reload }: CardProps) {
  // The shared secret lives in this state only while the enrollment dialog is open.
  const [enrollment, setEnrollment] = useState<TotpEnrollment | null>(null);
  const [showSecret, setShowSecret] = useState(false);
  const [code, setCode] = useState("");
  const start = useAction(true);
  const confirm = useAction(true);
  const close = () => (setEnrollment(null), setShowSecret(false), setCode(""), start.reset(), confirm.reset());
  const onConfirm = (event: FormEvent) => {
    event.preventDefault();
    confirm.run(() => api("/account/v1/totp/enroll/confirm", { body: { code } }), () => (close(), reload()));
  };
  return (
    <Card
      title="Two-factor authentication"
      description="Require a 6-digit code from an authenticator app when you sign in."
      action={
        <div className="flex items-center gap-2">
          <Badge tone={totp.enrolled ? "ok" : "warn"}>{totp.enrolled ? "Enabled" : totp.pending_enrollment ? "Setup not finished" : "Not set up"}</Badge>
          {totp.enrolled ? (
            <ConfirmButton label="Disable" title="Disable two-factor authentication" path="/account/v1/totp/disable" danger onDone={reload}>
              <p>Signing in will no longer ask for a code. Your account will be protected by your passkey alone.</p>
            </ConfirmButton>
          ) : (
            <button type="button" className="btn btn-primary" disabled={start.busy || !totp.configured} onClick={() => start.run(() => api<TotpEnrollment>("/account/v1/totp/enroll/start", {}), setEnrollment)}>
              Set up
            </button>
          )}
        </div>
      }
    >
      {totp.enrolled && <p className="muted px-5 pb-4 text-xs">{`Enabled ${formatTime(totp.enabled_at)} · Last used ${formatTime(totp.last_used_at)}`}</p>}
      {!totp.configured && !totp.enrolled && (
        <div className="px-5 pb-4">
          <Notice tone="neutral">Two-factor authentication is not available for this organization yet. Ask your administrator to turn it on.</Notice>
        </div>
      )}
      {start.error && <div className="px-5 pb-4">{<Notice tone="bad">{start.error}</Notice>}</div>}
      {enrollment && (
        <Dialog title="Set up authenticator app" onClose={close}>
          <p className="muted">Scan this code with your authenticator app, then enter the 6-digit code it shows.</p>
          <QrCode uri={enrollment.otpauth_uri} label="QR code for your authenticator app" />
          <div className="flex flex-wrap items-center justify-center gap-2">
            <button type="button" className="btn" aria-expanded={showSecret} onClick={() => setShowSecret(!showSecret)}>
              {showSecret ? "Hide setup key" : "Can’t scan? Show setup key"}
            </button>
            {showSecret && <CopyButton text={enrollment.secret_base32} label="Copy key" />}
          </div>
          {showSecret && <code className="block rounded-md bg-slate-100 px-3 py-2 text-center font-mono break-all dark:bg-slate-800">{enrollment.secret_base32}</code>}
          <form onSubmit={onConfirm} className="space-y-4">
            <label className="block">
              <span className="label">Verification code</span>
              <input className="input text-center font-mono text-lg tracking-[0.4em]" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} required value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
            </label>
            {confirm.error && <Notice tone="bad">{confirm.error}</Notice>}
            <div className="flex justify-end gap-2">
              <button type="button" className="btn" onClick={close}>Cancel</button>
              <button type="submit" className="btn btn-primary" disabled={confirm.busy || code.length !== 6}>{confirm.busy ? "Verifying…" : "Verify and enable"}</button>
            </div>
          </form>
        </Dialog>
      )}
    </Card>
  );
}

function Recovery({ security: { recovery_codes }, reload }: CardProps) {
  // Shown once, held in this state only, and dropped when the dialog closes. Never written to browser storage.
  const [codes, setCodes] = useState<string[] | null>(null);
  const [saved, setSaved] = useState(false);
  const close = () => (setCodes(null), setSaved(false), reload());
  const low = recovery_codes.remaining_count <= 2;
  return (
    <Card
      title="Recovery codes"
      description="One-time codes that let you sign in if you lose your authenticator app."
      action={
        <div className="flex items-center gap-2">
          <Badge tone={low ? "warn" : "neutral"}>{recovery_codes.remaining_count} remaining</Badge>
          <ConfirmButton label="Regenerate" title="Regenerate recovery codes" path="/account/v1/recovery-codes/regenerate" onDone={(result) => setCodes((result as RecoveryCodes | null)?.codes ?? [])}>
            <p>New codes replace your current ones. Codes you saved earlier will stop working immediately.</p>
          </ConfirmButton>
        </div>
      }
    >
      {codes && (
        <Dialog title="Save your recovery codes">
          <Notice tone="warn">These codes are shown only once. Store them in a password manager or print them.</Notice>
          <ul aria-label="Recovery codes" className="grid grid-cols-2 gap-2 rounded-md bg-slate-100 p-3 font-mono dark:bg-slate-800">
            {codes.map((code) => <li key={code}>{code}</li>)}
          </ul>
          <label className="flex items-start gap-2">
            <input type="checkbox" className="mt-0.5 size-4" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
            <span>I have saved these codes</span>
          </label>
          <div className="flex justify-end gap-2">
            <CopyButton text={codes.join("\n")} label="Copy all" />
            <button type="button" className="btn btn-primary" disabled={!saved} onClick={close}>Done</button>
          </div>
        </Dialog>
      )}
    </Card>
  );
}

function ExternalAccounts({ security: { external_accounts }, reload }: CardProps) {
  return (
    <Card title="Connected accounts" description="External identity providers you can use to sign in.">
      <Rows empty="No external accounts are connected.">
        {external_accounts.map((account) => (
          <Row
            key={account.id}
            title={account.provider}
            detail={`${account.email ?? account.display_name ? `${account.email ?? account.display_name} · ` : ""}Linked ${formatTime(account.linked_at)}`}
            action={
              <ConfirmButton label="Unlink" title={`Unlink ${account.provider}`} path={`/account/v1/external-accounts/${account.id}`} method="DELETE" danger onDone={reload}>
                <p>You will no longer be able to sign in with {account.provider}.</p>
              </ConfirmButton>
            }
          />
        ))}
      </Rows>
    </Card>
  );
}

function Sessions({ security: { sessions }, reload }: CardProps) {
  return (
    <Card
      title="Active sessions"
      description="Devices that are currently signed in to your account."
      action={
        <ConfirmButton label="Sign out all other devices" title="Sign out all other devices" path="/account/v1/sessions/revoke-others" disabled={sessions.every((s) => s.current)} onDone={reload}>
          <p>Every session except this one will be signed out.</p>
        </ConfirmButton>
      }
    >
      <Rows empty="No active sessions.">
        {sessions.map((session) => (
          <Row
            key={session.session_id}
            title={
              <>
                {summarizeUserAgent(session.user_agent_summary)} {session.current && <Badge tone="ok">Current</Badge>}
              </>
            }
            detail={`Signed in ${formatTime(session.created_at)} · Last active ${formatTime(session.last_seen_at)}`}
            action={
              !session.current && (
                <ConfirmButton label="Revoke" title={`Revoke session ${summarizeUserAgent(session.user_agent_summary)}`} path={`/account/v1/sessions/${session.session_id}`} method="DELETE" danger onDone={reload}>
                  <p>That device will be signed out immediately.</p>
                </ConfirmButton>
              )
            }
          />
        ))}
      </Rows>
    </Card>
  );
}

const loadSession = async () => {
  const session = await api<Session>("/account/v1/session");
  setCsrfToken(session.csrf_token);
  return session;
};

function SecurityCards() {
  const security = useApi<Security>("/account/v1/security", true);
  if (security.state === "loading") return <Loading />;
  if (security.state === "error") {
    return (
      <Notice tone="bad">
        {describeError(security.error)}{" "}
        <button type="button" className="link" onClick={security.reload}>Retry</button>
      </Notice>
    );
  }
  const props = { security: security.data, reload: security.reload };
  return (
    <>
      <Passkeys {...props} />
      <Totp {...props} />
      <Recovery {...props} />
      <ExternalAccounts {...props} />
      <Sessions {...props} />
    </>
  );
}

/** The signed-in portal: loads the session once and gates every card behind it. */
export function AccountPortal() {
  const session = useLoader(loadSession, true);
  const welcome = useQuery()?.get("welcome") === "1";
  const signOut = useAction();
  const user = session.state === "ok" ? session.data : null;
  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="mx-auto flex min-h-14 max-w-3xl flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-2">
          <span className="font-semibold tracking-tight">Account</span>
          {user && (
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <span className="truncate">{user.email ?? user.display_name ?? "Signed in"}</span>
              <Badge>{user.realm_slug ?? user.realm_id}</Badge>
              <button type="button" className="btn" disabled={signOut.busy} onClick={() => signOut.run(() => api("/account/v1/logout", {}), () => window.location.assign(`/login?realm=${encodeURIComponent(user.realm_slug ?? user.realm_id)}`))}>
                Sign out
              </button>
            </div>
          )}
        </div>
      </header>
      <main className="mx-auto max-w-3xl space-y-5 px-4 py-6">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Sign-in and security</h1>
          <p className="muted mt-1">Manage how you sign in and where you are signed in.</p>
        </div>
        {signOut.error && <Notice tone="bad">{signOut.error}</Notice>}
        {session.state === "loading" && <Loading />}
        {session.state === "error" && <Notice tone="bad">{describeError(session.error)}</Notice>}
        {user && welcome && (
          <Notice tone="ok">
            <strong>Your account is ready.</strong> Finish securing it: set up two-factor authentication, then regenerate and save your recovery codes.
          </Notice>
        )}
        {user && <SecurityCards />}
      </main>
    </div>
  );
}
