"use client";

import Link from "next/link";
import { useEffect, useMemo, useRef, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";
import { api, ApiError, describeError, formatTime } from "@/lib/api";
import { qrSvgPath } from "@/lib/qr-svg";
import type {
  MyPasskeyItem,
  MySecurityResponse,
  PasskeyDeleteResponse,
  PasskeyRegisterFinishResponse,
  PasskeyRegisterStartResponse,
  RecoveryCodesRegenerateResponse,
  TotpDisableResponse,
  TotpEnrollConfirmResponse,
  TotpEnrollStartResponse,
  TotpVerifyResponse,
} from "@/lib/types";
import { redirectIfUnauthenticated, useApi } from "@/lib/use-api";
import { serializeCreationCredential, toCreationOptions } from "@/lib/webauthn";
import { useSession } from "./session";
import { Badge, ConfirmDialog, Mono, Notice, Panel, ResourceView, Table, type Tone } from "./ui";

type Failure = { message: string; reauth: boolean };

const CODES: Record<string, string> = {
  last_passkey_forbidden: "You cannot remove your only passkey. Add another passkey first.",
  invalid_totp_code: "That code is not valid. Check the app and this device's clock, then enter the current 6-digit code.",
  totp_locked_out: "Too many incorrect codes. Authenticator codes are locked for now; wait a few minutes before trying again.",
  totp_not_configured: "Authenticator app sign-in is not configured on this server. Ask an operator to enable TOTP.",
  // SEC-12: a workforce admin realm never issues self-service recovery codes. Signing in again changes nothing.
  admin_self_recovery_forbidden:
    "Recovery codes are not available here. Workforce admin realms prohibit self-service recovery codes by policy (SEC-12); account recovery goes through the offline break-glass procedure.",
};

function explain(err: unknown): Failure {
  if (err instanceof DOMException) {
    const message =
      err.name === "InvalidStateError"
        ? "This authenticator already holds a passkey for your account."
        : err.name === "NotAllowedError"
          ? "The passkey prompt was dismissed or timed out. Try again."
          : "The passkey could not be created on this device.";
    return { message, reauth: false };
  }
  if (!(err instanceof ApiError)) return { message: "Unexpected error.", reauth: false };
  const known = CODES[err.code];
  if (known) return { message: known, reauth: false };
  // Only a stale user verification is cured by signing in again; any other 403 is a plain refusal.
  if (err.status === 403 && err.code === "step_up_required") {
    return { message: "This change needs a recent passkey verification. Sign in again with your passkey, then retry.", reauth: true };
  }
  return { message: describeError(err), reauth: false };
}

/** Runs one self-service call at a time; resolves to undefined when it failed. */
function useMutation() {
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const run = async <T,>(call: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setFailure(null);
    try {
      return await call();
    } catch (err) {
      // A wrong TOTP code can answer 401 while the session is still good: stay on the page.
      const wrongCode = err instanceof ApiError && err.code === "invalid_totp_code";
      if (wrongCode || !redirectIfUnauthenticated(err)) setFailure(explain(err));
      return undefined;
    } finally {
      setBusy(false);
    }
  };
  return { busy, failure, run, clear: () => setFailure(null) };
}

function FailureNotice({ failure }: { failure: Failure | null }) {
  if (!failure) return null;
  return (
    <Notice tone="bad">
      {failure.message}
      {failure.reauth && (
        <>
          {" "}
          <Link className="link" href="/login">
            Sign in again
          </Link>
        </>
      )}
    </Notice>
  );
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const copy = () =>
    Promise.resolve()
      .then(() => navigator.clipboard.writeText(text))
      .then(
        () => setState("copied"),
        () => setState("failed"),
      );
  return (
    <button type="button" className="btn" aria-live="polite" onClick={copy}>
      {state === "copied" ? "Copied" : state === "failed" ? "Copy failed. Select the text instead" : label}
    </button>
  );
}

function CodeField(props: { id: string; value: string; disabled: boolean; onChange: (code: string) => void }) {
  return (
    <input
      id={props.id}
      className="input w-28 font-mono tracking-widest"
      type="text"
      inputMode="numeric"
      autoComplete="one-time-code"
      pattern="[0-9]{6}"
      maxLength={6}
      required
      placeholder="000000"
      disabled={props.disabled}
      value={props.value}
      onChange={(event) => props.onChange(event.target.value.replace(/\D/g, "").slice(0, 6))}
    />
  );
}

const isCode = (code: string) => /^[0-9]{6}$/.test(code);
const noSubscription = () => () => {};

function passkeyKind(passkey: MyPasskeyItem): { label: string; tone: Tone; hint: string } {
  if (passkey.backup_state) return { label: "Synced", tone: "ok", hint: "Backed up by its provider and available on your other devices." };
  if (passkey.backup_eligible) return { label: "Not yet synced", tone: "warn", hint: "Can be backed up, but exists on one device right now." };
  return { label: "Device-bound", tone: "neutral", hint: "Lives on one authenticator and cannot be copied." };
}

function PasskeysPanel({ passkeys, csrf, reload }: { passkeys: MyPasskeyItem[]; csrf: string; reload: () => void }) {
  const supported = useSyncExternalStore(
    noSubscription,
    () => typeof window.PublicKeyCredential === "function",
    () => true,
  );
  const [label, setLabel] = useState("");
  const [added, setAdded] = useState(false);
  const [target, setTarget] = useState<MyPasskeyItem | null>(null);
  const add = useMutation();
  const remove = useMutation();
  const only = passkeys.length <= 1;

  const onAdd = async (event: FormEvent) => {
    event.preventDefault();
    setAdded(false);
    const name = label.trim();
    const done = await add.run(async () => {
      const start = await api<PasskeyRegisterStartResponse>("/me/passkeys/register/start", { csrf, body: name ? { label: name } : {} });
      const credential = await navigator.credentials.create({ publicKey: toCreationOptions(start.options.publicKey) });
      if (!(credential instanceof PublicKeyCredential)) throw new DOMException("No passkey", "NotAllowedError");
      return api<PasskeyRegisterFinishResponse>("/me/passkeys/register/finish", {
        csrf,
        // The label is stored at finish; M2 reads it as an optional member, so a blank one is left out.
        body: { challenge_id: start.challenge_id, ...(name && { label: name }), credential: serializeCreationCredential(credential) },
      });
    });
    if (!done) return;
    setLabel("");
    setAdded(true);
    reload();
  };
  const closeRemove = () => {
    setTarget(null);
    remove.clear();
  };
  const onRemove = async (passkey: MyPasskeyItem) => {
    const path = `/me/passkeys/${encodeURIComponent(passkey.credential_id)}`;
    if (!(await remove.run(() => api<PasskeyDeleteResponse>(path, { method: "DELETE", csrf })))) return;
    setTarget(null);
    setAdded(false);
    reload();
  };

  return (
    <Panel title="Passkeys (WebAuthn)">
      {passkeys.length === 0 ? (
        <p className="muted px-4 py-6">No passkeys are enrolled.</p>
      ) : (
        <Table head={["Passkey", "Type", "Created", "Last used", ""]}>
          {passkeys.map((passkey) => {
            const kind = passkeyKind(passkey);
            return (
              <tr key={passkey.credential_id}>
                <td>
                  {passkey.label ?? <span className="muted">Unnamed passkey</span>}
                  <div className="max-w-64 truncate" title={passkey.credential_id}>
                    <Mono>{passkey.credential_id}</Mono>
                  </div>
                </td>
                <td>
                  <span title={kind.hint}>
                    <Badge tone={kind.tone}>{kind.label}</Badge>
                  </span>
                </td>
                <td className="whitespace-nowrap">{formatTime(passkey.created_at)}</td>
                <td className="whitespace-nowrap">{passkey.last_used_at ? formatTime(passkey.last_used_at) : "Never"}</td>
                <td className="text-right">
                  <button
                    type="button"
                    className="btn"
                    disabled={only}
                    aria-describedby={only ? "last-passkey-note" : undefined}
                    onClick={() => setTarget(passkey)}
                  >
                    Remove
                  </button>
                </td>
              </tr>
            );
          })}
        </Table>
      )}
      <div className="space-y-3 border-t border-slate-200 px-4 py-3 dark:border-slate-800">
        {only && (
          <p id="last-passkey-note" className="muted text-xs">
            Your only passkey cannot be removed, because it is how you sign in. Add another passkey first.
          </p>
        )}
        {!supported && <Notice tone="bad">This browser does not support passkeys (WebAuthn), so none can be added here.</Notice>}
        <form className="flex flex-wrap items-end gap-2" onSubmit={onAdd}>
          <label className="space-y-1" htmlFor="passkey-label">
            <span className="muted block text-xs">Label (optional)</span>
            <input
              id="passkey-label"
              className="input w-64"
              type="text"
              maxLength={64}
              autoComplete="off"
              placeholder="e.g. Work laptop"
              disabled={add.busy}
              value={label}
              onChange={(event) => setLabel(event.target.value)}
            />
          </label>
          <button type="submit" className="btn btn-primary" disabled={add.busy || !supported}>
            {add.busy ? "Waiting for passkey…" : "Add passkey"}
          </button>
        </form>
        <FailureNotice failure={add.failure} />
        {added && <Notice tone="ok">Passkey added.</Notice>}
      </div>
      {target && (
        <ConfirmDialog
          title="Remove this passkey?"
          confirmLabel="Remove passkey"
          danger
          busy={remove.busy}
          error={null}
          onCancel={closeRemove}
          onConfirm={() => void onRemove(target)}
        >
          <p>
            <strong>{target.label ?? "Unnamed passkey"}</strong> will stop working for sign-in immediately. This cannot be undone.
          </p>
          <Mono>{target.credential_id}</Mono>
          <FailureNotice failure={remove.failure} />
        </ConfirmDialog>
      )}
    </Panel>
  );
}

/** The otpauth URI as an inline SVG, drawn in memory: no request ever carries the secret. */
function QrCode({ value }: { value: string }) {
  const qr = useMemo(() => {
    try {
      return qrSvgPath(value);
    } catch {
      return null;
    }
  }, [value]);
  if (!qr) return <Notice tone="warn">The QR code could not be drawn. Enter the setup key manually instead.</Notice>;
  return (
    <svg
      role="img"
      aria-label="QR code to scan with your authenticator app"
      viewBox={`0 0 ${qr.size} ${qr.size}`}
      width={208}
      height={208}
      shapeRendering="crispEdges"
      className="shrink-0 rounded border border-slate-200"
    >
      <rect width={qr.size} height={qr.size} fill="#fff" />
      <path d={qr.path} fill="#000" />
    </svg>
  );
}

function TotpEnrollment(props: {
  enrollment: TotpEnrollStartResponse;
  busy: boolean;
  failure: Failure | null;
  onConfirm: (code: string) => void;
  onCancel: () => void;
}) {
  const { enrollment, busy, failure, onConfirm, onCancel } = props;
  const [manual, setManual] = useState(false);
  const [code, setCode] = useState("");
  const submit = (event: FormEvent) => {
    event.preventDefault();
    onConfirm(code);
    setCode("");
  };
  return (
    <div role="group" aria-label="Set up authenticator app" className="space-y-4 border-t border-slate-200 px-4 py-4 dark:border-slate-800">
      <div className="flex flex-wrap gap-5">
        <QrCode value={enrollment.otpauth_uri} />
        <div className="min-w-64 flex-1 space-y-3">
          <p>
            <strong>1.</strong> Scan this code with your authenticator app. It will appear as{" "}
            <strong>{enrollment.issuer}</strong> ({enrollment.account_name}).
          </p>
          <button type="button" className="link" aria-expanded={manual} aria-controls="totp-manual" onClick={() => setManual(!manual)}>
            {manual ? "Hide setup key" : "Can't scan? Enter a setup key instead"}
          </button>
          {manual && (
            <div id="totp-manual" className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <code className="font-mono text-sm break-all" aria-label="Setup key">
                  {enrollment.secret_base32.match(/.{1,4}/g)?.join(" ")}
                </code>
                <CopyButton text={enrollment.secret_base32} label="Copy" />
              </div>
              <p className="muted text-xs">
                Time-based, {enrollment.algorithm}, {enrollment.digits} digits, {enrollment.period_seconds} second period.
              </p>
            </div>
          )}
          <form className="space-y-2" onSubmit={submit}>
            <label htmlFor="totp-enroll-code" className="block">
              <strong>2.</strong> Enter the 6-digit code the app shows.
            </label>
            <div className="flex flex-wrap gap-2">
              <CodeField id="totp-enroll-code" value={code} disabled={busy} onChange={setCode} />
              <button type="submit" className="btn btn-primary" disabled={busy || !isCode(code)}>
                {busy ? "Checking…" : "Confirm and enable"}
              </button>
              <button type="button" className="btn" disabled={busy} onClick={onCancel}>
                Cancel
              </button>
            </div>
          </form>
          <FailureNotice failure={failure} />
          <p className="muted text-xs">The setup key is shown only now and is discarded when you confirm, cancel, or leave this page.</p>
        </div>
      </div>
    </div>
  );
}

function TotpPanel({ totp, csrf, reload }: { totp: MySecurityResponse["totp"]; csrf: string; reload: () => void }) {
  // Held in memory for the length of the ceremony only; never written to web storage.
  const [enrollment, setEnrollment] = useState<TotpEnrollStartResponse | null>(null);
  const [code, setCode] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [disabling, setDisabling] = useState(false);
  const action = useMutation();
  const disable = useMutation();
  const status: { label: string; tone: Tone } = !totp.configured
    ? { label: "Not Configured", tone: "neutral" }
    : totp.enrolled
      ? { label: "Enabled", tone: "ok" }
      : totp.pending_enrollment
        ? { label: "Pending", tone: "warn" }
        : { label: "Disabled", tone: "neutral" };

  const start = async () => {
    setNotice(null);
    const started = await action.run(() => api<TotpEnrollStartResponse>("/me/totp/enroll/start", { csrf }));
    if (started) setEnrollment(started);
  };
  const cancel = () => {
    setEnrollment(null);
    action.clear();
  };
  const confirm = async (entered: string) => {
    const done = await action.run(() => api<TotpEnrollConfirmResponse>("/me/totp/enroll/confirm", { csrf, body: { code: entered } }));
    if (!done) return;
    setEnrollment(null);
    setNotice("Authenticator app enabled.");
    reload();
  };
  const verify = async (event: FormEvent) => {
    event.preventDefault();
    setNotice(null);
    const done = await action.run(() => api<TotpVerifyResponse>("/me/totp/verify", { csrf, body: { code } }));
    setCode("");
    if (done) setNotice(`Code accepted at ${formatTime(done.verified_at)}. Your authenticator app is working.`);
  };
  const closeDisable = () => {
    setDisabling(false);
    disable.clear();
  };
  const onDisable = async () => {
    if (!(await disable.run(() => api<TotpDisableResponse>("/me/totp/disable", { csrf })))) return;
    setDisabling(false);
    setNotice("Authenticator app disabled.");
    reload();
  };

  return (
    <Panel title="Authenticator app (TOTP 2FA)" action={<Badge tone={status.tone}>{status.label}</Badge>}>
      <div className="space-y-3 px-4 py-3">
        {!totp.configured && (
          <p className="muted">Authenticator app sign-in is not configured on this server, so it cannot be set up here.</p>
        )}
        {totp.configured && !totp.enrolled && (
          <p className="muted">
            {totp.pending_enrollment
              ? "A setup was started but never confirmed. Start again to get a new QR code."
              : `Add a ${totp.digits}-digit code from an authenticator app as a second factor.`}
          </p>
        )}
        {totp.enrolled && (
          <dl className="grid gap-x-6 gap-y-1 sm:grid-cols-2">
            <div className="flex justify-between gap-3">
              <dt className="muted">Enabled</dt>
              <dd>{formatTime(totp.enabled_at)}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="muted">Last used</dt>
              <dd>{totp.last_used_at ? formatTime(totp.last_used_at) : "Never"}</dd>
            </div>
          </dl>
        )}
        {notice && <Notice tone="ok">{notice}</Notice>}
        {!enrollment && <FailureNotice failure={action.failure} />}
        {totp.configured && !totp.enrolled && !enrollment && (
          <button type="button" className="btn btn-primary" disabled={action.busy} onClick={() => void start()}>
            {action.busy ? "Starting…" : totp.pending_enrollment ? "Restart setup" : "Set up authenticator app"}
          </button>
        )}
        {totp.enrolled && (
          <form className="flex flex-wrap items-end gap-2" onSubmit={verify}>
            <label className="space-y-1" htmlFor="totp-verify-code">
              <span className="muted block text-xs">Verify test code</span>
              <CodeField id="totp-verify-code" value={code} disabled={action.busy} onChange={setCode} />
            </label>
            <button type="submit" className="btn" disabled={action.busy || !isCode(code)}>
              {action.busy ? "Checking…" : "Verify code"}
            </button>
            <button type="button" className="btn btn-danger ml-auto" onClick={() => setDisabling(true)}>
              Disable TOTP
            </button>
          </form>
        )}
      </div>
      {enrollment && (
        <TotpEnrollment
          enrollment={enrollment}
          busy={action.busy}
          failure={action.failure}
          onConfirm={(entered) => void confirm(entered)}
          onCancel={cancel}
        />
      )}
      {disabling && (
        <ConfirmDialog
          title="Disable the authenticator app?"
          confirmLabel="Disable TOTP"
          danger
          busy={disable.busy}
          error={null}
          onCancel={closeDisable}
          onConfirm={() => void onDisable()}
        >
          <p>Codes from your authenticator app will stop being accepted immediately. Setting it up again needs a new QR code.</p>
          <FailureNotice failure={disable.failure} />
        </ConfirmDialog>
      )}
    </Panel>
  );
}

/** Shows freshly generated codes once. It closes only after the operator confirms they are saved. */
function RecoveryCodesDialog({ codes, onClose }: { codes: string[]; onClose: () => void }) {
  const [saved, setSaved] = useState(false);
  const dialog = useRef<HTMLDivElement>(null);
  useEffect(() => dialog.current?.focus(), []);
  return (
    <div className="fixed inset-0 z-10 grid place-items-center bg-slate-950/60 p-4">
      <div
        ref={dialog}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby="recovery-title"
        className="w-full max-w-md space-y-4 rounded-md border border-slate-200 bg-white p-5 shadow-xl dark:border-slate-700 dark:bg-slate-900"
      >
        <h2 id="recovery-title" className="text-base font-semibold">
          Save your new recovery codes
        </h2>
        <Notice tone="warn">These codes are shown only once. Each works a single time. Store them somewhere safe and offline.</Notice>
        <ul aria-label="Recovery codes" className="grid grid-cols-2 gap-2 font-mono text-sm">
          {codes.map((code) => (
            <li key={code} className="rounded border border-slate-200 px-2 py-1 text-center dark:border-slate-700">
              {code}
            </li>
          ))}
        </ul>
        <CopyButton text={codes.join("\n")} label="Copy all" />
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={saved} onChange={(event) => setSaved(event.target.checked)} />I have saved these codes
        </label>
        <div className="flex justify-end">
          <button type="button" className="btn btn-primary" disabled={!saved} onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}

function RecoveryPanel(props: { recovery: MySecurityResponse["recovery_codes"]; csrf: string; reload: () => void }) {
  const { recovery, csrf, reload } = props;
  const [confirming, setConfirming] = useState(false);
  // Held in memory until the dialog closes; never written to web storage.
  const [codes, setCodes] = useState<string[] | null>(null);
  const regenerate = useMutation();
  const tone: Tone = recovery.remaining_count === 0 ? "bad" : recovery.remaining_count <= 3 ? "warn" : "ok";

  const closeConfirm = () => {
    setConfirming(false);
    regenerate.clear();
  };
  const onRegenerate = async () => {
    const done = await regenerate.run(() => api<RecoveryCodesRegenerateResponse>("/me/recovery-codes/regenerate", { csrf }));
    if (!done) return;
    setConfirming(false);
    setCodes(done.codes);
  };
  const closeCodes = () => {
    setCodes(null);
    reload();
  };

  return (
    <Panel title="Recovery codes" action={<Badge tone={tone}>{recovery.remaining_count} remaining</Badge>}>
      <div className="space-y-3 px-4 py-3">
        <p className="muted">
          Single-use codes for signing in when no passkey is at hand.{" "}
          {recovery.last_generated_at ? `Last generated ${formatTime(recovery.last_generated_at)}.` : "None have been generated yet."}
        </p>
        <button type="button" className="btn" onClick={() => setConfirming(true)}>
          Regenerate recovery codes
        </button>
      </div>
      {confirming && (
        <ConfirmDialog
          title="Regenerate recovery codes?"
          confirmLabel="Regenerate"
          danger
          busy={regenerate.busy}
          error={null}
          onCancel={closeConfirm}
          onConfirm={() => void onRegenerate()}
        >
          <p>
            <strong>All previous unused codes will be invalidated immediately.</strong> The new codes are shown once, so be ready to
            save them.
          </p>
          <FailureNotice failure={regenerate.failure} />
        </ConfirmDialog>
      )}
      {codes && <RecoveryCodesDialog codes={codes} onClose={closeCodes} />}
    </Panel>
  );
}

function Sections({ data, csrf, reload }: { data: MySecurityResponse; csrf: string; reload: () => void }): ReactNode {
  return (
    <>
      <PasskeysPanel passkeys={data.passkeys} csrf={csrf} reload={reload} />
      <TotpPanel totp={data.totp} csrf={csrf} reload={reload} />
      <RecoveryPanel recovery={data.recovery_codes} csrf={csrf} reload={reload} />
    </>
  );
}

/** Self-service sign-in methods of the signed-in operator: passkeys, TOTP, recovery codes. */
export function Security() {
  const session = useSession();
  const security = useApi<MySecurityResponse>("/me/security");
  return (
    <>
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Security</h1>
        <p className="muted mt-1">
          Sign-in methods of your own account. Changes need a recently verified passkey; if one is refused, sign in again and retry.
        </p>
      </div>
      <ResourceView resource={security}>{(data) => <Sections data={data} csrf={session.csrf_token} reload={security.reload} />}</ResourceView>
    </>
  );
}
