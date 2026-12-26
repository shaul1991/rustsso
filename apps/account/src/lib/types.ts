// DTOs of the V1-E portal API, field for field as `crates/sso-cli/src/portal` answers them.
import type { CreationOptionsJson, RequestOptionsJson } from "./webauthn";

export type Challenge<T> = { challenge_id: string; options: { publicKey: T } };
export type CreationChallenge = Challenge<CreationOptionsJson>;
export type RequestChallenge = Challenge<RequestOptionsJson>;
export type MfaMethod = "totp" | "recovery_code";

/** `ExternalIdp` of `portal/mod.rs`. `start_url` is `null` until the broker has a route to start at. */
export type ExternalIdp = { slug: string; display_name: string; protocol: "oidc" | "saml"; start_url: string | null };

/** `GET /auth/v1/realms/{realm}/config`. An IdP is offered only when it comes with a usable `start_url`. */
export type RealmConfig = {
  realm_slug: string;
  display_name: string;
  signup_mode: "open" | "invite_only" | "closed";
  passkey_enabled: boolean;
  totp_configured: boolean;
  external_idps: ExternalIdp[];
};

/** `login/passkey/finish`; `signup/finish` answers the same without `available_mfa`. */
export type LoginResult = { subject_id: string; realm_id: string; email: string | null; csrf_token: string; mfa_required: boolean; available_mfa?: MfaMethod[] };
/** The `403` of `GET /account/v1/session` for a session that owes its second factor. Every other
 *  signed-in route answers such a session with `{"error": "mfa_required"}` alone. */
export type MfaRequired = { error: "mfa_required"; csrf_token: string; available_mfa: MfaMethod[] };
export type MfaVerified = { authenticated: boolean; csrf_token: string; remaining_recovery_codes: number };
export type Consent = { consent_id: string; client_id: string; client_name: string; requested_scopes: string[]; csrf_token: string };
export type ConsentResult = { decision: "approve" | "deny"; granted_scopes: string[]; redirect_uri: string };
export type Session = {
  subject_id: string;
  realm_id: string;
  realm_slug: string;
  email: string | null;
  display_name: string | null;
  mfa_verified: boolean;
  created_at: string;
  expires_at: string;
  csrf_token: string;
};

export type Passkey = { credential_id: string; label: string; created_at: string; last_used_at: string | null; backup_eligible?: boolean; backup_state?: boolean };
export type ExternalAccount = { id: string; provider: string; linked_at: string; email?: string | null; display_name?: string | null };
export type ActiveSession = { session_id: string; current: boolean; user_agent_summary: string | null; created_at: string; last_seen_at: string | null; expires_at: string };
export type Totp = { enrolled: boolean; pending_enrollment: boolean; configured: boolean; enabled_at: string | null; last_used_at: string | null; digits: number; period_seconds: number };
export type Security = {
  subject_id: string;
  realm_id: string;
  email: string | null;
  display_name: string | null;
  passkeys: Passkey[];
  totp: Totp;
  recovery_codes: { remaining_count: number; last_generated_at: string | null };
  external_accounts: ExternalAccount[];
  sessions: ActiveSession[];
};
export type TotpEnrollment = { secret_base32: string; otpauth_uri: string; digits: number; period_seconds: number };
export type RecoveryCodes = { count: number; codes: string[]; generated_at: string };
