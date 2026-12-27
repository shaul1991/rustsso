// DTOs of the admin API behind the BFF, field for field as `crates/sso-cli/src/serve/admin`
// answers them (C0 session, C1ab reads, C2 mutations). Times are RFC 3339 unless noted.

/** `GET /session` and `POST /session/finish`. The three times are Unix seconds. */
export interface Session {
  sub: string;
  realm: string;
  permissions: string[];
  auth_time: number;
  uv_verified_at: number;
  expires_at: number;
  csrf_token: string;
}

type Registry = { enabled: boolean; count: number };

export interface ServiceStatus {
  status: "ok" | "degraded";
  database_ready: boolean;
  uptime_sec: number;
  version: string;
  revision: string | null;
  realm: string;
  active_realm_count: number;
  nhi_registry: Registry;
  resource_servers: Registry;
}

/** A page: pass `next_cursor` back as `?cursor=` for the one after. */
export interface Page<T> {
  items: T[];
  limit: number;
  next_cursor: string | null;
  /** Only on `/nhi`: the rows are the database's, not the key registry's. */
  source?: "database";
}

export interface Realm {
  realm_id: string;
  kind: RealmKind;
  mfa_policy: string;
  session_idle_sec: number;
  allow_self_recovery: boolean;
  impersonation_max_sec: number;
  created_at: string;
}

/** `RealmKind` of `sso-policy`, and the check constraint of `realms.kind`. */
export type RealmKind = "workforce_admin" | "ecosystem";
/** The check constraint of `nhi_principals.kind`. */
export type NhiKind = "m2m_client" | "workload_oidc" | "ai_agent";

/** Subjects that are not deleted, and NHIs and invites that can still be used. */
export interface RealmCounts {
  subjects: number;
  clients: number;
  active_nhis: number;
  open_invites: number;
  organizations: number;
}

/** `GET /overview`: every configured realm, unlike `GET /realms`, which has the operator's own only. */
export interface Overview {
  operator_realm: string;
  admin_rp_id: string;
  checklist: {
    operator_passkey_enrolled: boolean;
    /** In practice an active TOTP: a `workforce_admin` realm issues no recovery codes. */
    recovery_or_totp_ready: boolean;
    application_realm_configured: boolean;
    oidc_client_registered: boolean;
    active_invite_exists: boolean;
    nhi_principal_active: boolean;
  };
  realms: ({ realm_id: string; kind: RealmKind } & RealmCounts)[];
}

/** `GET /realms/{realm}/summary`. The lists end at 100 rows, and `nhis` has revoked and expired ones too. */
export interface RealmSummary {
  realm_id: string;
  kind: RealmKind;
  counts: RealmCounts;
  clients: { client_id: string; tier: string; allowed_scopes: string[]; redirect_uri_count: number }[];
  nhis: {
    nhi_id: string;
    kind: NhiKind;
    owner_subject: string;
    audiences: string[];
    scopes: string[];
    expires_at: string;
    revoked: boolean;
  }[];
}

export interface Client {
  client_id: string;
  tier: string;
  audience: string;
  redirect_uris: string[];
  backchannel_logout_uri: string | null;
  allowed_scopes: string[];
  auth_methods: string[];
  access_ttl_sec: number;
  pairwise: boolean;
  updated_at: string;
}

export interface Nhi {
  nhi_id: string;
  name: string;
  kind: NhiKind;
  status: "active" | "revoked" | "expired";
  owner_subject_id: string;
  allowed_scopes: string[];
  allowed_audiences: string[];
  expires_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

/** Registry summary only; the upstream never returns secret digests here. */
export interface ResourceServers extends Registry {
  items: { resource_id: string; allowed_audiences: string[] }[];
}

export interface AuditTriage {
  realm_id: string;
  since: string;
  until: string;
  budget: { max_window_days: number; max_scan_rows: number; max_response_bytes: number; statement_timeout_ms: number };
  scanned_rows: number;
  truncated: boolean;
  anomalies_truncated: boolean;
  counts: { action: string; outcome: string; count: number }[];
  anomalies: { signal: string; on: string; count: number }[];
  events: {
    event_id: number;
    created_at: string;
    action: string;
    outcome: string;
    auth_method: string;
    subject_pseudonym: string | null;
    actor_pseudonym: string | null;
  }[];
}

export interface PolicyRequest {
  id: string;
  status: "pending" | "approved" | "rejected" | "expired" | "executed";
  requester_subject_id: string | null;
  diff_sha256: string;
  required_approvals: number | null;
  approval_count: number;
  created_at: string;
  expires_at: string;
}

/** `POST /realms/{realm}/nhi/{nhi_id}/revoke`. */
export interface NhiRevoked {
  nhi_id: string;
  realm_id: string;
  status: "revoked";
  revoked_at: string;
  already_revoked: boolean;
}

/** `POST /realms/{realm}/policy-requests/{id}/approve`, sent `{ expected_diff_sha256 }`. */
export interface PolicyApproval {
  id: string;
  realm_id: string;
  status: PolicyRequest["status"];
  diff_sha256: string;
  required_approvals: number | null;
  approval_count: number;
  approved_at: string;
}

/** `GET /realms/{realm}/invites` (a page), and `DELETE .../invites/{id}`. Never has the code. */
export interface Invite {
  id: string;
  allowed_email: string | null;
  max_uses: number;
  use_count: number;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
}

/** `POST /realms/{realm}/invites`, sent `{ allowed_email, max_uses, ttl_secs }`: the only time the code is readable. */
export interface InviteCreated extends Invite {
  code: string;
}

/** `GET` (a page) and `POST /realms/{realm}/organizations`, sent `{ slug, display_name }`. */
export interface Organization {
  id: string;
  slug: string;
  display_name: string;
  status: string;
  created_at: string;
}

/** `POST /session/start`: `options` is what webauthn-rs serializes, `{ publicKey }`. */
export interface SessionStart {
  challenge_id: string;
  options: {
    publicKey: {
      challenge: string;
      rpId?: string;
      timeout?: number;
      userVerification?: UserVerificationRequirement;
      allowCredentials?: { id: string; type: "public-key"; transports?: AuthenticatorTransport[] }[];
      /** webauthn-rs asks for `uvm`; passed to the browser as it came. */
      extensions?: { uvm?: boolean; [key: string]: unknown };
    };
  };
}

// Self-service security (`/me/*`, M2): the caller's own passkeys, recovery codes and TOTP.

export interface MyPasskeyItem {
  credential_id: string;
  label: string | null;
  created_at: string;
  last_used_at: string | null;
  backup_eligible: boolean;
  backup_state: boolean;
}

/** `GET /me/security`. `totp.configured` is false where the server has no TOTP key at all. */
export interface MySecurityResponse {
  subject_id: string;
  realm_id: string;
  passkeys: MyPasskeyItem[];
  recovery_codes: { remaining_count: number; last_generated_at: string | null };
  totp: {
    enrolled: boolean;
    pending_enrollment: boolean;
    enabled_at: string | null;
    digits: number;
    period_seconds: number;
    last_used_at: string | null;
    configured: boolean;
  };
}

type CredentialDescriptorJson = { id: string; type: "public-key"; transports?: AuthenticatorTransport[] };

/** `POST /me/passkeys/register/start`: `options` is webauthn-rs's `CreationChallengeResponse`. */
export interface PasskeyRegisterStartResponse {
  challenge_id: string;
  options: {
    publicKey: {
      rp: { name: string; id: string };
      user: { id: string; name: string; displayName: string };
      challenge: string;
      pubKeyCredParams: { type: "public-key"; alg: number }[];
      timeout?: number;
      excludeCredentials?: CredentialDescriptorJson[];
      authenticatorSelection?: AuthenticatorSelectionCriteria;
      hints?: string[];
      attestation?: AttestationConveyancePreference;
      attestationFormats?: string[];
      /** As webauthn-rs asks (`credProps`, `uvm`, `credentialProtectionPolicy`, …); passed on as it came. */
      extensions?: { credProps?: boolean; uvm?: boolean; [key: string]: unknown };
    };
  };
}

/** The `RegisterPublicKeyCredential` of webauthn-rs, with only the members the admin API lets through. */
export interface RegistrationCredentialJson {
  id: string;
  rawId: string;
  type: string;
  response: { attestationObject: string; clientDataJSON: string; transports?: string[] };
  clientExtensionResults: { credProps?: { rk?: boolean } };
}

export interface PasskeyRegisterFinishResponse {
  credential_id: string;
  label: string | null;
  created_at: string;
}

export interface PasskeyDeleteResponse {
  credential_id: string;
  deleted: true;
}

/** `POST /me/recovery-codes/regenerate`: the only time the codes are ever readable. */
export interface RecoveryCodesRegenerateResponse {
  codes: string[];
  count: number;
  generated_at: string;
}

/** `POST /me/totp/enroll/start`: the secret is shown once and kept in memory only. */
export interface TotpEnrollStartResponse {
  otpauth_uri: string;
  secret_base32: string;
  issuer: string;
  account_name: string;
  digits: number;
  period_seconds: number;
  algorithm: string;
}

export interface TotpEnrollConfirmResponse {
  enabled: true;
  enabled_at: string;
}

export interface TotpVerifyResponse {
  verified: true;
  verified_at: string;
}

export interface TotpDisableResponse {
  enabled: false;
  disabled_at: string;
}

// The first operator's passkey (`/bootstrap/*`), without a session. A refused token is 401
// `invalid_bootstrap_token`, whatever is wrong with it.

/** `POST /bootstrap/start`. It does not spend the token. */
export interface BootstrapStartRequest {
  token: string;
}

export type BootstrapStartResponse = PasskeyRegisterStartResponse;

/** `POST /bootstrap/finish`. It spends the token, even if the passkey is then refused. */
export interface BootstrapFinishRequest {
  token: string;
  challenge_id: string;
  credential: RegistrationCredentialJson;
  label?: string;
}

export interface BootstrapFinishResponse {
  credential_id: string;
  label: string | null;
}
