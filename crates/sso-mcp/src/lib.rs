//! Read-only MCP control plane with human-in-the-loop approval gate (`REQ-12`, `SEC-24`).
//!
//! - [`SsoMcpServer`] is the `rmcp` tool surface an AI agent gets: audit triage, drift
//!   detection, policy-gated planning, schema export, and filing a change for approval. For
//!   connecting a new service it also generates and checks documents, checks a discovery
//!   document, and offers a prompt and fixed resources; those touch no database, file or network.
//! - [`ConfigPlanner`] is what those tools run on. It needs the `rustsso_app` role only.
//! - [`HitlGateService`] is the human side: [`HitlGateService::approve_request`] and
//!   [`HitlGateService::execute_approved_change`]. It is not reachable from the tool surface
//!   and refuses every caller that is not a person acting for themselves.
//! - [`PgChangeApplier`] is the production [`ChangeApplier`]: it writes an executed change to
//!   the live realm and client tables inside the gate's transaction.
//! - [`WebhookDispatcher`] sends redacted audit batches to a SIEM, signed and SSRF-guarded.
//! - [`SsfPushTransmitter`] sends CAEP events as signed security event tokens to the push
//!   streams of a realm, through the same guard; [`verify_set`] is the receiving side.
//!
//! A bundle is read from disk exactly once, without following any symbolic link, into a
//! [`VerifiedBundleSnapshot`]; parsing, policy evaluation and digests all work on those bytes.
//! An approval is bound to one exact change by [`diff_sha256`], which covers the raw bytes of
//! every file: the execution recomputes it from the bundle it is about to apply and from the
//! applied state, and refuses on any difference, down to a single byte of whitespace.

mod authority;
mod change;
mod error;
mod gate;
mod onboarding;
mod paths;
mod pg_applier;
mod planner;
mod server;
mod snapshot;
mod ssf_caep;
mod triage;
mod webhook;

pub use authority::{PERMISSION_POLICY_APPLY_APPROVE, PERMISSION_POLICY_APPLY_EXECUTE};
pub use change::{PlannedChange, diff_sha256, required_approvals};
pub use error::Error;
pub use gate::{ApprovalReceipt, ChangeApplier, ExecutedChange, ExecutorSession, HitlGateService};
pub use onboarding::{
    AppType, CheckDiscoveryParams, ConnectNewServiceParams, DiscoveryCheck, DiscoveryReport,
    DocumentError, GenerateOnboardingParams, GeneratedOnboarding, Integration, OnboardingFile,
    Snippet, ValidateOnboardingParams, ValidationReport,
};
pub use paths::AllowedRoots;
pub use pg_applier::PgChangeApplier;
pub use planner::{ConfigPlanner, DriftReport, MAX_APPROVAL_TTL_SEC, ProposedChange};
pub use server::{BundleParams, ProposeChangeParams, SsoMcpServer, TriageAuditParams};
pub use snapshot::{MAX_BUNDLE_BYTES, MAX_FILE_BYTES, MAX_FILES, VerifiedBundleSnapshot};
pub use ssf_caep::{
    AssuranceDirection, CredentialChangeType, CredentialType, EventType, InitiatingEntity,
    JtiReplayCache, MAX_SET_BYTES, PushAuth, ReceivedSet, SetBuilder, SetSigner, SignedSet,
    SsfDeliveryReceipt, SsfError, SsfEvent, SsfPushEndpoint, SsfPushTransmitter, SsfStreamConfig,
    SsfStreamManager, SsfTransmitterMetadata, StreamStatus, Subject, verify_set,
};
pub use triage::{
    Anomaly, AuditQuery, AuditTriage, EventCount, KNOWN_ACTIONS, MAX_TRIAGE_EVENTS,
    MAX_TRIAGE_RESPONSE_BYTES, MAX_TRIAGE_SCAN_ROWS, MAX_TRIAGE_WINDOW, OTHER_ACTION, PseudonymKey,
    TRIAGE_STATEMENT_TIMEOUT_MS, TriageBudget, TriagedEvent, triage_audit,
};
pub use webhook::{
    DeliveryOutcome, DeliveryReceipt, LoopbackHttpTransport, MAX_WEBHOOK_ATTEMPTS,
    MAX_WEBHOOK_BODY_BYTES, WEBHOOK_TIMEOUT, WebhookDispatcher, WebhookEndpoint, WebhookError,
    WebhookRequest, WebhookTransport, is_public,
};
