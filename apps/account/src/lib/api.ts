export class ApiError extends Error {
  /** `body` is the parsed JSON of the refusal, when it was JSON: `403 mfa_required` carries the CSRF token. */
  constructor(readonly status: number, readonly code: string, readonly body: unknown = null) {
    super(`${status} ${code}`);
  }
}

// Held in memory only. A full navigation loses it, so every page fetches it again before its first POST.
let csrfToken = "";
export const setCsrfToken = (token: string | null | undefined) => void (csrfToken = token ?? "");

/** Calls the same-origin BFF. `init` makes it a POST (or DELETE); `status` 0 means no response arrived. */
export async function api<T>(path: string, init?: { method?: "DELETE"; body?: unknown }): Promise<T> {
  const method = init ? (init.method ?? "POST") : "GET";
  let res: Response;
  try {
    res = await fetch(`/api/bff${path}`, {
      method,
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        ...(method === "POST" && { "Content-Type": "application/json" }),
        ...(init && csrfToken && { "X-CSRF-Token": csrfToken }),
      },
      body: method === "POST" ? JSON.stringify(init?.body ?? {}) : undefined,
    });
  } catch {
    throw new ApiError(0, "network_error");
  }
  // A proxy's HTML error page, an empty 204 and a truncated body all read as "no JSON".
  const data: unknown = await res.json().catch(() => null);
  if (!res.ok) {
    const code = (data as { error?: unknown } | null)?.error;
    throw new ApiError(res.status, typeof code === "string" ? code : "error", data);
  }
  return data as T;
}

/** The API's error codes the UI explains in place. A 401 with one of them is a failed attempt, not a lost
 *  session: only `401 unauthenticated` (and a 401 this table does not know) sends the user to sign in. */
export const MESSAGES: Record<string, string> = {
  authentication_failed: "Sign-in failed. This passkey is not registered for this organization.",
  user_verification_required: "Your passkey must verify you with a PIN, fingerprint or face. Try again.",
  email_already_registered: "An account with this email already exists. Sign in instead.",
  credential_already_registered: "This passkey is already registered to an account.",
  invalid_invite_code: "That invite code is not valid, has expired, or is for a different email address.",
  signup_disabled: "Sign-up is not open for this organization.",
  invalid_challenge: "This attempt has expired. Start again.",
  registration_rejected: "This passkey could not be registered. Try a different one.",
  step_up_required: "For your security, sign out and sign in again with your passkey before changing this.",
  totp_not_configured: "Two-factor authentication is not available for this organization.",
  totp_already_active: "Two-factor authentication is already enabled.",
  totp_no_pending_enrollment: "This setup has expired. Start it again.",
  recovery_cooldown: "Your account was recently recovered. This change is locked for a while.",
  consent_not_pending: "This request was already answered. Return to the application and start again.",
  csrf_mismatch: "This page is out of date. Reload it and try again.",
  origin_mismatch: "This request was blocked because it did not come from this site.",
  invalid_totp_code: "That code is not correct. Check your authenticator app and try again.",
  invalid_recovery_code: "That recovery code is not valid or has already been used.",
  totp_locked_out: "Too many incorrect codes. Wait a few minutes before trying again.",
  last_passkey_forbidden: "You cannot remove your only passkey. Add another passkey first.",
  last_auth_method_forbidden: "This is your only way to sign in. Add a passkey before unlinking it.",
};

/** User-facing explanation for a failed call. Never echoes upstream bodies. */
export function describeError(err: unknown): string {
  if (err instanceof DOMException) {
    return err.name === "NotAllowedError" ? "The passkey prompt was dismissed or timed out. Try again." : "This passkey could not be used on this device.";
  }
  if (!(err instanceof ApiError)) return "Something went wrong. Try again.";
  const known = MESSAGES[err.code];
  if (known) return known;
  if (err.status === 0) return "Network error. Check your connection and try again.";
  if (err.status === 401) return "Your session has expired. Sign in again.";
  if (err.status === 429) return "Too many attempts. Wait a moment and try again.";
  if (err.status === 403) return "You are not allowed to do this.";
  if (err.status === 404) return "We could not find what you were looking for.";
  if (err.status >= 500) return `The service is unavailable (${err.status}). Try again shortly.`;
  return `The request could not be completed (${err.status}).`;
}

/** A realm slug, as the API has it: at most 63 characters. */
export const REALM_SLUG = /^[a-z][a-z0-9_-]{0,62}$/;
export const HOME = "/account/security";

/**
 * A post-sign-in destination from the `next` query parameter, or `fallback`. Only a same-origin
 * path survives: absolute and scheme-relative URLs, backslashes, control characters, and paths
 * that normalise to `//host` are all discarded.
 */
export function safeNext(value: string | null | undefined, fallback = HOME): string {
  if (!value || !value.startsWith("/") || /[\\\u0000-\u001f\u007f]/.test(value)) return fallback;
  const base = "https://portal.invalid";
  if (!URL.canParse(value, base)) return fallback;
  const url = new URL(value, base);
  if (url.origin !== base || url.pathname.startsWith("//")) return fallback;
  return url.pathname + url.search + url.hash;
}

/** Where a button fed by upstream data may navigate: a same-origin path or an https URL. Anything else, absent included, is null. */
export function safeLink(value: unknown): string | null {
  if (typeof value !== "string" || !value) return null;
  if (value.startsWith("/")) return safeNext(value, "") || null;
  return URL.canParse(value) && new URL(value).protocol === "https:" ? value : null;
}

export function formatTime(time: string | null | undefined): string {
  const date = new Date(time ?? "");
  return Number.isNaN(date.getTime()) ? "Never" : `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/** "Chrome on macOS" from a User-Agent header; the raw string is never rendered. */
export function summarizeUserAgent(ua: string | null | undefined): string {
  if (!ua) return "Unknown device";
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Mac OS X/.test(ua) ? "macOS" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "unknown OS";
  return `${browser} on ${os}`;
}
