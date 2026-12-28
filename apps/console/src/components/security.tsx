"use client";

import Link from "next/link";
import { useEffect, useMemo, useRef, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";
import { api, ApiError, describeError, formatTime } from "@/lib/api";
import type { MessageKey, TranslationParams, Translator } from "@/lib/i18n";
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
import { useI18n } from "./i18n";
import { useSession } from "./session";
import { Badge, ConfirmDialog, Mono, Notice, Panel, ResourceView, Table, type Tone } from "./ui";

/** The error itself, not its text: that follows the language. */
type Failure = { err: unknown };

const CODES: Record<string, MessageKey> = {
  last_passkey_forbidden: "security.error.last_passkey",
  invalid_totp_code: "security.error.invalid_totp_code",
  totp_locked_out: "security.error.totp_locked_out",
  totp_not_configured: "security.error.totp_not_configured",
  // SEC-12: a workforce admin realm never issues self-service recovery codes. Signing in again changes nothing.
  admin_self_recovery_forbidden: "security.error.self_recovery",
};

function explain(err: unknown, t: Translator): { message: string; reauth: boolean } {
  if (err instanceof DOMException) {
    const message =
      err.name === "InvalidStateError"
        ? t("security.error.duplicate")
        : err.name === "NotAllowedError"
          ? t("security.error.dismissed")
          : t("security.error.not_created");
    return { message, reauth: false };
  }
  if (!(err instanceof ApiError)) return { message: t("error.unexpected"), reauth: false };
  const known = CODES[err.code];
  if (known) return { message: t(known), reauth: false };
  // Only a stale user verification is cured by signing in again; any other 403 is a plain refusal.
  if (err.status === 403 && err.code === "step_up_required") return { message: t("security.error.step_up"), reauth: true };
  return { message: describeError(err, t), reauth: false };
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
      if (wrongCode || !redirectIfUnauthenticated(err)) setFailure({ err });
      return undefined;
    } finally {
      setBusy(false);
    }
  };
  return { busy, failure, run, clear: () => setFailure(null) };
}

function FailureNotice({ failure }: { failure: Failure | null }) {
  const { t } = useI18n();
  if (!failure) return null;
  const { message, reauth } = explain(failure.err, t);
  return (
    <Notice tone="bad">
      {message}
      {reauth && (
        <>
          {" "}
          <Link className="link" href="/login">
            {t("common.sign_in_again")}
          </Link>
        </>
      )}
    </Notice>
  );
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const { t } = useI18n();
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
      {state === "copied" ? t("common.copied") : state === "failed" ? t("common.copy_failed") : label}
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

function passkeyKind(passkey: MyPasskeyItem): { label: MessageKey; tone: Tone; hint: MessageKey } {
  if (passkey.backup_state) return { label: "security.synced", tone: "ok", hint: "security.synced_hint" };
  if (passkey.backup_eligible) return { label: "security.not_synced", tone: "warn", hint: "security.not_synced_hint" };
  return { label: "security.device_bound", tone: "neutral", hint: "security.device_bound_hint" };
}

function PasskeysPanel({ passkeys, csrf, reload }: { passkeys: MyPasskeyItem[]; csrf: string; reload: () => void }) {
  const { t, rich } = useI18n();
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
    <Panel title={t("security.passkeys")}>
      {passkeys.length === 0 ? (
        <p className="muted px-4 py-6">{t("security.no_passkeys")}</p>
      ) : (
        <Table head={[t("security.passkey"), t("security.type"), t("security.created"), t("security.last_used"), ""]}>
          {passkeys.map((passkey) => {
            const kind = passkeyKind(passkey);
            return (
              <tr key={passkey.credential_id}>
                <td>
                  {passkey.label ?? <span className="muted">{t("common.unnamed_passkey")}</span>}
                  <div className="max-w-64 truncate" title={passkey.credential_id}>
                    <Mono>{passkey.credential_id}</Mono>
                  </div>
                </td>
                <td>
                  <span title={t(kind.hint)}>
                    <Badge tone={kind.tone}>{t(kind.label)}</Badge>
                  </span>
                </td>
                <td className="whitespace-nowrap">{formatTime(passkey.created_at)}</td>
                <td className="whitespace-nowrap">{passkey.last_used_at ? formatTime(passkey.last_used_at) : t("common.never")}</td>
                <td className="text-right">
                  <button
                    type="button"
                    className="btn"
                    disabled={only}
                    aria-describedby={only ? "last-passkey-note" : undefined}
                    onClick={() => setTarget(passkey)}
                  >
                    {t("security.remove")}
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
            {t("security.only_passkey")}
          </p>
        )}
        {!supported && <Notice tone="bad">{t("security.unsupported")}</Notice>}
        <form className="flex flex-wrap items-end gap-2" onSubmit={onAdd}>
          <label className="space-y-1" htmlFor="passkey-label">
            <span className="muted block text-xs">{t("security.label")}</span>
            <input
              id="passkey-label"
              className="input w-64"
              type="text"
              maxLength={64}
              autoComplete="off"
              placeholder={t("common.passkey_label_example")}
              disabled={add.busy}
              value={label}
              onChange={(event) => setLabel(event.target.value)}
            />
          </label>
          <button type="submit" className="btn btn-primary" disabled={add.busy || !supported}>
            {add.busy ? t("common.waiting_for_passkey") : t("security.add_passkey")}
          </button>
        </form>
        <FailureNotice failure={add.failure} />
        {added && <Notice tone="ok">{t("security.passkey_added")}</Notice>}
      </div>
      {target && (
        <ConfirmDialog
          title={t("security.remove_title")}
          confirmLabel={t("security.remove_confirm")}
          danger
          busy={remove.busy}
          error={null}
          onCancel={closeRemove}
          onConfirm={() => void onRemove(target)}
        >
          <p>{rich("security.remove_body", { name: <strong>{target.label ?? t("common.unnamed_passkey")}</strong> })}</p>
          <Mono>{target.credential_id}</Mono>
          <FailureNotice failure={remove.failure} />
        </ConfirmDialog>
      )}
    </Panel>
  );
}

/** The otpauth URI as an inline SVG, drawn in memory: no request ever carries the secret. */
function QrCode({ value }: { value: string }) {
  const { t } = useI18n();
  const qr = useMemo(() => {
    try {
      return qrSvgPath(value);
    } catch {
      return null;
    }
  }, [value]);
  if (!qr) return <Notice tone="warn">{t("security.qr_failed")}</Notice>;
  return (
    <svg
      role="img"
      aria-label={t("security.qr_label")}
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
  const { t, rich } = useI18n();
  const { enrollment, busy, failure, onConfirm, onCancel } = props;
  const [manual, setManual] = useState(false);
  const [code, setCode] = useState("");
  const submit = (event: FormEvent) => {
    event.preventDefault();
    onConfirm(code);
    setCode("");
  };
  return (
    <div role="group" aria-label={t("security.totp_setup")} className="space-y-4 border-t border-slate-200 px-4 py-4 dark:border-slate-800">
      <div className="flex flex-wrap gap-5">
        <QrCode value={enrollment.otpauth_uri} />
        <div className="min-w-64 flex-1 space-y-3">
          <p>
            <strong>1.</strong> {rich("security.totp_scan", { issuer: <strong>{enrollment.issuer}</strong>, account: enrollment.account_name })}
          </p>
          <button type="button" className="link" aria-expanded={manual} aria-controls="totp-manual" onClick={() => setManual(!manual)}>
            {manual ? t("security.hide_key") : t("security.show_key")}
          </button>
          {manual && (
            <div id="totp-manual" className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <code className="font-mono text-sm break-all" aria-label={t("security.setup_key")}>
                  {enrollment.secret_base32.match(/.{1,4}/g)?.join(" ")}
                </code>
                <CopyButton text={enrollment.secret_base32} label={t("common.copy")} />
              </div>
              <p className="muted text-xs">
                {t("security.totp_parameters", { algorithm: enrollment.algorithm, digits: enrollment.digits, seconds: enrollment.period_seconds })}
              </p>
            </div>
          )}
          <form className="space-y-2" onSubmit={submit}>
            <label htmlFor="totp-enroll-code" className="block">
              <strong>2.</strong> {t("security.totp_enter")}
            </label>
            <div className="flex flex-wrap gap-2">
              <CodeField id="totp-enroll-code" value={code} disabled={busy} onChange={setCode} />
              <button type="submit" className="btn btn-primary" disabled={busy || !isCode(code)}>
                {busy ? t("security.checking") : t("security.totp_confirm")}
              </button>
              <button type="button" className="btn" disabled={busy} onClick={onCancel}>
                {t("common.cancel")}
              </button>
            </div>
          </form>
          <FailureNotice failure={failure} />
          <p className="muted text-xs">{t("security.key_shown_once")}</p>
        </div>
      </div>
    </div>
  );
}

function TotpPanel({ totp, csrf, reload }: { totp: MySecurityResponse["totp"]; csrf: string; reload: () => void }) {
  const { t } = useI18n();
  // Held in memory for the length of the ceremony only; never written to web storage.
  const [enrollment, setEnrollment] = useState<TotpEnrollStartResponse | null>(null);
  const [code, setCode] = useState("");
  const [notice, setNotice] = useState<{ key: MessageKey; params?: TranslationParams } | null>(null);
  const [disabling, setDisabling] = useState(false);
  const action = useMutation();
  const disable = useMutation();
  const status: { label: MessageKey; tone: Tone } = !totp.configured
    ? { label: "security.totp_not_configured", tone: "neutral" }
    : totp.enrolled
      ? { label: "common.enabled", tone: "ok" }
      : totp.pending_enrollment
        ? { label: "security.totp_pending", tone: "warn" }
        : { label: "common.disabled", tone: "neutral" };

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
    setNotice({ key: "security.totp_enabled_notice" });
    reload();
  };
  const verify = async (event: FormEvent) => {
    event.preventDefault();
    setNotice(null);
    const done = await action.run(() => api<TotpVerifyResponse>("/me/totp/verify", { csrf, body: { code } }));
    setCode("");
    if (done) setNotice({ key: "security.totp_accepted", params: { time: formatTime(done.verified_at) } });
  };
  const closeDisable = () => {
    setDisabling(false);
    disable.clear();
  };
  const onDisable = async () => {
    if (!(await disable.run(() => api<TotpDisableResponse>("/me/totp/disable", { csrf })))) return;
    setDisabling(false);
    setNotice({ key: "security.totp_disabled_notice" });
    reload();
  };

  return (
    <Panel title={t("security.totp")} action={<Badge tone={status.tone}>{t(status.label)}</Badge>}>
      <div className="space-y-3 px-4 py-3">
        {!totp.configured && <p className="muted">{t("security.totp_unavailable")}</p>}
        {totp.configured && !totp.enrolled && (
          <p className="muted">
            {totp.pending_enrollment
              ? t("security.totp_unfinished")
              : t("security.totp_add", { digits: totp.digits })}
          </p>
        )}
        {totp.enrolled && (
          <dl className="grid gap-x-6 gap-y-1 sm:grid-cols-2">
            <div className="flex justify-between gap-3">
              <dt className="muted">{t("security.totp_enabled_at")}</dt>
              <dd>{formatTime(totp.enabled_at)}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="muted">{t("security.last_used")}</dt>
              <dd>{totp.last_used_at ? formatTime(totp.last_used_at) : t("common.never")}</dd>
            </div>
          </dl>
        )}
        {notice && <Notice tone="ok">{t(notice.key, notice.params)}</Notice>}
        {!enrollment && <FailureNotice failure={action.failure} />}
        {totp.configured && !totp.enrolled && !enrollment && (
          <button type="button" className="btn btn-primary" disabled={action.busy} onClick={() => void start()}>
            {action.busy ? t("security.starting") : totp.pending_enrollment ? t("security.totp_restart") : t("security.totp_setup")}
          </button>
        )}
        {totp.enrolled && (
          <form className="flex flex-wrap items-end gap-2" onSubmit={verify}>
            <label className="space-y-1" htmlFor="totp-verify-code">
              <span className="muted block text-xs">{t("security.verify_test")}</span>
              <CodeField id="totp-verify-code" value={code} disabled={action.busy} onChange={setCode} />
            </label>
            <button type="submit" className="btn" disabled={action.busy || !isCode(code)}>
              {action.busy ? t("security.checking") : t("security.verify_code")}
            </button>
            <button type="button" className="btn btn-danger ml-auto" onClick={() => setDisabling(true)}>
              {t("security.disable_totp")}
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
          title={t("security.disable_title")}
          confirmLabel={t("security.disable_totp")}
          danger
          busy={disable.busy}
          error={null}
          onCancel={closeDisable}
          onConfirm={() => void onDisable()}
        >
          <p>{t("security.disable_body")}</p>
          <FailureNotice failure={disable.failure} />
        </ConfirmDialog>
      )}
    </Panel>
  );
}

/** Shows freshly generated codes once. It closes only after the operator confirms they are saved. */
function RecoveryCodesDialog({ codes, onClose }: { codes: string[]; onClose: () => void }) {
  const { t } = useI18n();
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
          {t("security.save_codes")}
        </h2>
        <Notice tone="warn">{t("security.save_codes_notice")}</Notice>
        <ul aria-label={t("security.recovery")} className="grid grid-cols-2 gap-2 font-mono text-sm">
          {codes.map((code) => (
            <li key={code} className="rounded border border-slate-200 px-2 py-1 text-center dark:border-slate-700">
              {code}
            </li>
          ))}
        </ul>
        <CopyButton text={codes.join("\n")} label={t("security.copy_all")} />
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={saved} onChange={(event) => setSaved(event.target.checked)} />
          {t("security.codes_saved")}
        </label>
        <div className="flex justify-end">
          <button type="button" className="btn btn-primary" disabled={!saved} onClick={onClose}>
            {t("common.close")}
          </button>
        </div>
      </div>
    </div>
  );
}

function RecoveryPanel(props: { recovery: MySecurityResponse["recovery_codes"]; csrf: string; reload: () => void }) {
  const { t } = useI18n();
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
    <Panel title={t("security.recovery")} action={<Badge tone={tone}>{t("security.remaining", { count: recovery.remaining_count })}</Badge>}>
      <div className="space-y-3 px-4 py-3">
        <p className="muted">
          {t("security.recovery_intro")}{" "}
          {recovery.last_generated_at ? t("security.recovery_last", { time: formatTime(recovery.last_generated_at) }) : t("security.recovery_none")}
        </p>
        <button type="button" className="btn" onClick={() => setConfirming(true)}>
          {t("security.regenerate")}
        </button>
      </div>
      {confirming && (
        <ConfirmDialog
          title={t("security.regenerate_title")}
          confirmLabel={t("security.regenerate_confirm")}
          danger
          busy={regenerate.busy}
          error={null}
          onCancel={closeConfirm}
          onConfirm={() => void onRegenerate()}
        >
          <p>
            <strong>{t("security.regenerate_warning")}</strong> {t("security.regenerate_body")}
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
  const { t } = useI18n();
  const session = useSession();
  const security = useApi<MySecurityResponse>("/me/security");
  return (
    <>
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{t("security.title")}</h1>
        <p className="muted mt-1">{t("security.intro")}</p>
      </div>
      <ResourceView resource={security}>{(data) => <Sections data={data} csrf={session.csrf_token} reload={security.reload} />}</ResourceView>
    </>
  );
}
