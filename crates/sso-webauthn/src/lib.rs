//! Passkey sign-in, step-up MFA and account recovery.
//!
//! - [`WebAuthnService`]: passkey registration and sign-in. User verification is always
//!   required, ceremony state is single-use with a five-minute TTL, signature counters must
//!   advance, and sign-in uses discoverable credentials, so starting one reads no account.
//! - [`RecoveryService`] and [`CooldownGuard`] (`SEC-12`): single-use recovery codes, the
//!   24-72 hour lock on high-risk actions after a recovery, no self-service recovery in the
//!   admin realm, and dual-control admin recovery. A recovery ends every session and removes
//!   every passkey of the subject, and issues the one-time token ([`ReEnrollmentKey`]) that
//!   enrols the next one. Admin recovery requires [`ReEnrollmentDelivery`] to reach the
//!   subject independently of the operator.
//! - [`ErasureService`] (`SEC-13`): account deletion by crypto-shredding, which leaves
//!   `legal_hold_vault` alone.
//! - [`TotpService`]: RFC 6238 TOTP as a second factor, with the secret encrypted at rest and
//!   every code accepted at most once.
//! - [`router`]: the HTTP surface.
//!
//! Every database access runs inside a realm transaction of `sso-storage`, so row-level
//! security applies, and every write first locks the subject's row, so writes about one
//! subject never interleave.

mod audit;
mod challenge;
mod cooldown;
mod erasure;
mod error;
mod http;
mod passkey;
mod recovery;
mod reenrollment;
mod subject;
mod totp;

pub use challenge::CHALLENGE_TTL;
pub use cooldown::CooldownGuard;
pub use erasure::{ErasureReceipt, ErasureService};
pub use error::Error;
pub use http::{AppState, Caller, router};
pub use passkey::{
    ACR_PASSKEY_UV, AMR_PASSKEY_UV, AuthenticationChallenge, AuthenticationOutcome,
    EnrollmentAuthority, RegisteredPasskey, RegistrationChallenge, WebAuthnConfig, WebAuthnService,
};
pub use recovery::{
    MAX_COOLDOWN_HOURS, MIN_COOLDOWN_HOURS, PERMISSION_ADMIN_RECOVERY_APPROVE,
    PERMISSION_ADMIN_RECOVERY_EXECUTE, RECOVERY_CODE_COUNT, ReEnrollmentDelivery,
    ReEnrollmentMessage, RecoveryKind, RecoveryReceipt, RecoveryService, admin_recovery_diff,
};
pub use reenrollment::{RE_ENROLLMENT_TOKEN_TTL, ReEnrollmentKey};
pub use totp::{
    TOTP_DEFAULT_SKEW_STEPS, TOTP_DIGITS, TOTP_LOCKOUT, TOTP_MAX_FAILED_ATTEMPTS,
    TOTP_MAX_SKEW_STEPS, TOTP_PERIOD_SECS, TotpError, TotpKeyring, TotpProvisioning, TotpService,
    TotpState, TotpStatus, hotp_sha1, totp_sha1,
};
