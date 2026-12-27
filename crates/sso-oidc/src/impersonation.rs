//! Read-only admin impersonation (`POST /realms/{realm}/impersonation/start` and `/stop`).
//!
//! An operator of the workforce admin realm looks at an ecosystem subject's account as that
//! subject would see it. `{realm}` is the operator's realm; the token is issued by the
//! subject's realm, for one of its clients.
//!
//! - Only a realm of kind `workforce_admin` can start one, only for a subject of a realm of
//!   kind `ecosystem`: an operator can impersonate neither itself nor another operator.
//! - The operator is the host's [`ImpersonationCaller`] request extension: an active
//!   subject of the admin realm on a current session, holding the `impersonation:start`
//!   permission. To start, that session must be the operator's own (nobody acting for it,
//!   not itself an impersonation), freshly authenticated, with multi-factor evidence in
//!   `amr`.
//! - Starting also takes a human approval: a `hitl_approval_requests` row of the admin
//!   realm, `action_kind = 'impersonate'`, `approved` and unexpired, whose `diff_sha256`
//!   is [`ImpersonationIntent::diff_sha256`] of exactly this request (operator, subject,
//!   client, incident, lifetime, scope), approved by an active operator who is neither the
//!   caller, nor the subject, nor whoever filed the request. The row is locked and marked
//!   `executed` in the transaction that creates the session, so it authorises one start.
//! - An incident reference (`ABC-123`) and a reason are mandatory. The reason stays in the
//!   session row; the audit log carries the incident reference and the approval only.
//! - The session lasts at most 900 seconds (and at most the realm's
//!   `impersonation_max_sec`). Asking for more is refused, not shortened.
//! - The token says `imp_ro = true` and `act = {sub: operator, kind: admin_impersonation,
//!   realm}`, carries read-only scopes only, expires with the session and comes with no
//!   refresh token. It passes the online check and introspection only while the
//!   `impersonation_sessions` row is neither ended nor expired and the subject is active on
//!   the same session version; `/stop` (or the operator's logout) ends it at once.
//!
//! Both realms are touched, so the one transaction of a request switches its row-level
//! security context between them ([`switch_realm`]): the session row and the operator's
//! audit event belong to the admin realm, the subject, its client and its audit event to the
//! subject's realm. Everything commits together or not at all.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde_json::{Value, json};
use sqlx::PgConnection;
use sso_crypto::hash::sha256;
use sso_domain::{HitlActionKind, IMPERSONATION_MAX_SEC, Permission, RealmId, Scope};
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::client::load_client;
use crate::error::{ErrorCode, OAuthError, no_store};
use crate::params::{FormPairs, Params};
use crate::scopes::is_read_only_scope;
use crate::state::OidcState;
use crate::store::{Audit, audit_acted, share_active_subject};
use crate::tokens::{
    AccessClaims, ActClaim, ActKind, GrantKind, TokenUse, parse_scope, scope_string,
};

/// Permission an operator needs to start an impersonation.
pub const IMPERSONATION_START_PERMISSION: &str = "impersonation:start";

/// Permission that lets an operator end a session another operator started.
pub const IMPERSONATION_REVOKE_PERMISSION: &str = "impersonation:revoke";

/// How long ago the operator may have authenticated (step-up).
const STEP_UP_MAX_AGE: Duration = Duration::minutes(5);

const MAX_REASON_LEN: usize = 500;

/// A reference to the incident or support ticket an impersonation serves: a project key of
/// two to ten capitals and digits starting with a capital, a hyphen, and one to ten digits
/// (`HELP-4821`). Nothing else gets into the audit log as the "why".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentRef(String);

impl IncidentRef {
    /// `None` unless `value` has exactly the form above.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let (key, number) = value.split_once('-')?;
        let key_ok = (2..=10).contains(&key.len())
            && key.starts_with(|first: char| first.is_ascii_uppercase())
            && key
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
        let number_ok =
            (1..=10).contains(&number.len()) && number.chars().all(|c| c.is_ascii_digit());
        (key_ok && number_ok).then(|| Self(value.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Exactly what an impersonation approval authorises. Whoever files the approval request
/// stores [`Self::diff_sha256`] in `hitl_approval_requests.diff_sha256`; a start request that
/// differs in any field has another digest and is refused.
#[derive(Debug, Clone, Copy)]
pub struct ImpersonationIntent<'a> {
    pub operator_realm: &'a str,
    pub operator_sub: Uuid,
    pub target_realm: &'a str,
    pub target_sub: Uuid,
    pub client_id: &'a str,
    pub incident: &'a IncidentRef,
    /// The session's lifetime in seconds (900 when the request names none).
    pub ttl_secs: i64,
    /// The requested scope; `None` for "the client's read-only scopes".
    pub scope: Option<&'a BTreeSet<Scope>>,
}

impl ImpersonationIntent<'_> {
    /// SHA-256, as 64 lowercase hex digits, over the JSON array of the fields in declaration
    /// order, led by `"impersonate"`; the scope as a space-separated sorted string or `null`.
    #[must_use]
    pub fn diff_sha256(&self) -> String {
        let canonical = json!([
            "impersonate",
            self.operator_realm,
            self.operator_sub,
            self.target_realm,
            self.target_sub,
            self.client_id,
            self.incident.as_str(),
            self.ttl_secs,
            self.scope.map(scope_string),
        ]);
        let mut hex = String::with_capacity(64);
        for byte in sha256(canonical.to_string().as_bytes()) {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }
}

/// The operator of the current request.
///
/// The host authenticates the operator (passkey session of the admin realm), resolves its
/// permissions and puts this value into the request extensions, describing the credential
/// the request actually came with. Without it the endpoints answer 401. What is said here is
/// checked again where it can be: the subject must be active in the path's realm, on this
/// session version.
#[derive(Debug, Clone)]
pub struct ImpersonationCaller {
    /// Realm the operator signed in to. Any other realm's endpoint answers 403.
    pub realm: RealmId,
    pub sub: Uuid,
    /// `subjects.session_version` the operator's session was established under.
    pub session_version: i64,
    /// When the operator last actively authenticated. Starting needs this to be recent.
    pub auth_time: OffsetDateTime,
    /// How the operator authenticated then (RFC 8176 `amr` values). Starting needs `mfa`,
    /// or `hwk` together with `uv` (a hardware-bound key with user verification).
    pub amr: Vec<String>,
    /// `act` of the caller's credential: `Some` if somebody (an agent, a service, another
    /// operator) acts for `sub`. A delegate cannot start an impersonation.
    pub act: Option<ActClaim>,
    /// `imp_ro` of the caller's credential: it is itself an impersonation.
    pub imp_ro: bool,
    /// The operator's effective permissions.
    pub permissions: BTreeSet<Permission>,
}

impl ImpersonationCaller {
    fn holds(&self, permission: &str) -> bool {
        Permission::new(permission).is_ok_and(|needed| {
            self.permissions
                .iter()
                .any(|granted| granted.covers(&needed))
        })
    }

    /// The operator in person: nobody acts for it, and it is not an impersonation.
    const fn is_direct(&self) -> bool {
        self.act.is_none() && !self.imp_ro
    }

    fn has_mfa(&self) -> bool {
        let has = |method: &str| self.amr.iter().any(|value| value == method);
        has("mfa") || (has("hwk") && has("uv"))
    }
}

/// Points the transaction's row-level security context at `realm`, with no tenant.
///
/// The context is transaction-local (`set_config(.., is_local => true)`), exactly as
/// `sso_storage::begin_realm_tx` sets it; the realm is one this provider serves.
async fn switch_realm(conn: &mut PgConnection, realm: &RealmId) -> Result<(), OAuthError> {
    sqlx::query(
        "SELECT set_config('app.realm_id', $1, true), set_config('app.tenant_id', '', true), \
                set_config('app.tenant_scope', '', true)",
    )
    .bind(realm.as_str())
    .execute(conn)
    .await?;
    Ok(())
}

async fn realm_kind(
    conn: &mut PgConnection,
    realm: &str,
) -> Result<Option<(String, i32)>, OAuthError> {
    Ok(
        sqlx::query_as("SELECT kind, impersonation_max_sec FROM realms WHERE realm_id = $1")
            .bind(realm)
            .fetch_optional(conn)
            .await?,
    )
}

fn forbidden(description: &'static str) -> OAuthError {
    OAuthError::new(ErrorCode::Forbidden, description)
}

/// The operator of the request, if the host named one for this realm.
fn operator_of(
    state: &OidcState,
    realm: &str,
    operator: Option<ImpersonationCaller>,
) -> Result<(ImpersonationCaller, RealmId), OAuthError> {
    state.realm(realm)?;
    // Fail closed: no authenticated operator, no answer, before the body is looked at.
    let operator = operator.ok_or(OAuthError::new(
        ErrorCode::InvalidClient,
        "impersonation requires an authenticated operator",
    ))?;
    if operator.realm.as_str() != realm {
        return Err(forbidden("the operator is not authorized for this realm"));
    }
    let realm = operator.realm.clone();
    Ok((operator, realm))
}

/// Opens the transaction in the operator's realm, which must be a workforce admin realm.
/// Returns the realm's session limit.
async fn open_admin_tx(
    state: &OidcState,
    operator: &ImpersonationCaller,
) -> Result<(RealmTx, i64), OAuthError> {
    let mut tx = begin_realm_tx(state.pool(), operator.realm.as_str()).await?;
    let limit = match realm_kind(&mut tx, operator.realm.as_str()).await? {
        Some((kind, limit)) if kind == "workforce_admin" => i64::from(limit),
        _ => {
            return Err(forbidden(
                "impersonation is only available in the admin realm",
            ));
        }
    };
    Ok((tx, limit.min(i64::from(IMPERSONATION_MAX_SEC))))
}

/// Locks `subs` of the transaction's realm `FOR SHARE`, in ascending order (one order for
/// every request, so two of them never wait for each other), and returns the session
/// version of those that are active. Until the transaction ends none of them can be
/// suspended or signed out.
async fn share_subjects(
    conn: &mut PgConnection,
    subs: &BTreeSet<Uuid>,
) -> Result<BTreeMap<Uuid, i64>, OAuthError> {
    let mut active = BTreeMap::new();
    for sub in subs {
        if let Some(subject) = share_active_subject(conn, *sub).await? {
            active.insert(*sub, subject.session_version);
        }
    }
    Ok(active)
}

/// One line without control characters, at most `max` bytes, not blank.
fn single_line(value: &str, max: usize) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty() && value.len() <= max && !value.chars().any(char::is_control))
        .then_some(value)
}

pub(crate) async fn start(
    State(state): State<OidcState>,
    Path(realm): Path<String>,
    operator: Option<Extension<ImpersonationCaller>>,
    form: FormPairs,
) -> Response {
    let operator = operator.map(|Extension(operator)| operator);
    match start_session(&state, &realm, operator, form, OffsetDateTime::now_utc()).await {
        Ok(answer) => no_store(Json(answer)),
        Err(error) => error.into_response(),
    }
}

pub(crate) async fn stop(
    State(state): State<OidcState>,
    Path(realm): Path<String>,
    operator: Option<Extension<ImpersonationCaller>>,
    form: FormPairs,
) -> Response {
    let operator = operator.map(|Extension(operator)| operator);
    match stop_session(&state, &realm, operator, form).await {
        Ok(answer) => no_store(Json(answer)),
        Err(error) => error.into_response(),
    }
}

/// What the request asks for, validated as far as it can be without the database.
struct StartRequest {
    target_realm: RealmId,
    target_sub: Uuid,
    client_id: String,
    incident: IncidentRef,
    reason: String,
    approval_id: Uuid,
    ttl_secs: i64,
    scope: Option<BTreeSet<Scope>>,
}

impl StartRequest {
    fn parse(state: &OidcState, params: &Params) -> Result<Self, OAuthError> {
        let incident = IncidentRef::parse(params.require("ticket")?);
        let reason = single_line(params.require("reason")?, MAX_REASON_LEN);
        let (Some(incident), Some(reason)) = (incident, reason) else {
            return Err(OAuthError::invalid_request(
                "an incident reference (ABC-123) and a reason are required",
            ));
        };
        let approval_id = Uuid::try_parse(params.require("approval_id")?)
            .map_err(|_| OAuthError::invalid_request("approval_id is not a request id"))?;
        let ttl_secs = match params.get("ttl") {
            None => i64::from(IMPERSONATION_MAX_SEC),
            Some(ttl) => ttl
                .parse::<i64>()
                .ok()
                .filter(|ttl| (1..=i64::from(IMPERSONATION_MAX_SEC)).contains(ttl))
                .ok_or(OAuthError::invalid_request(
                    "ttl must be between 1 and 900 seconds",
                ))?,
        };
        let target_realm = RealmId::new(params.require("target_realm")?)
            .ok()
            .filter(|realm| state.realm(realm.as_str()).is_ok())
            .ok_or(OAuthError::invalid_request("unknown target realm"))?;
        let target_sub = Uuid::try_parse(params.require("target_sub")?)
            .map_err(|_| OAuthError::invalid_request("target_sub is not a subject id"))?;
        let scope = match params.get("scope") {
            None => None,
            Some(scope) => Some(
                parse_scope(scope)
                    .filter(|scope| !scope.is_empty())
                    .ok_or(OAuthError::new(ErrorCode::InvalidScope, "malformed scope"))?,
            ),
        };
        Ok(Self {
            target_realm,
            target_sub,
            client_id: params.require("client_id")?.to_owned(),
            incident,
            reason: reason.to_owned(),
            approval_id,
            ttl_secs,
            scope,
        })
    }
}

/// What the subject's realm says about the request.
struct Target {
    session_version: i64,
    audience: String,
    scope: BTreeSet<Scope>,
}

impl StartRequest {
    fn diff_sha256(&self, operator: &ImpersonationCaller) -> String {
        ImpersonationIntent {
            operator_realm: operator.realm.as_str(),
            operator_sub: operator.sub,
            target_realm: self.target_realm.as_str(),
            target_sub: self.target_sub,
            client_id: &self.client_id,
            incident: &self.incident,
            ttl_secs: self.ttl_secs,
            scope: self.scope.as_ref(),
        }
        .diff_sha256()
    }
}

/// Why a start was refused once the operator was known, for the audit log.
struct Refusal {
    reason: &'static str,
    error: OAuthError,
}

/// Reads the subject and the client. The transaction must be in the subject's realm.
async fn inspect_target(
    tx: &mut RealmTx,
    request: &StartRequest,
) -> Result<Result<Target, Refusal>, OAuthError> {
    let refusal = |reason, error| Ok(Err(Refusal { reason, error }));
    let Some(subject) = share_active_subject(tx, request.target_sub).await? else {
        return refusal(
            "target_not_active",
            forbidden("the subject cannot be impersonated"),
        );
    };
    let Some(client) = load_client(tx, &request.client_id).await? else {
        return refusal("unknown_client", OAuthError::invalid_client());
    };
    let readable: BTreeSet<Scope> = client
        .allowed_scopes
        .iter()
        .filter(|scope| is_read_only_scope(scope))
        .cloned()
        .collect();
    let scope = match &request.scope {
        Some(requested) if requested.is_subset(&readable) => requested.clone(),
        None if !readable.is_empty() => readable,
        _ => {
            return refusal(
                "scope_not_read_only",
                OAuthError::new(
                    ErrorCode::InvalidScope,
                    "impersonation is limited to the client's read-only scopes",
                ),
            );
        }
    };
    Ok(Ok(Target {
        session_version: subject.session_version,
        audience: client.audience.as_str().to_owned(),
        scope,
    }))
}

fn not_approved(reason: &'static str) -> Refusal {
    Refusal {
        reason,
        error: forbidden("the impersonation has not been approved"),
    }
}

/// Locks the approval row and spends it on this request. `active` are the active subjects
/// of the admin realm this transaction holds `FOR SHARE`; an approver outside it does not
/// count. Returns the approvers that did.
///
/// The transition to `executed` carries its own conditions (`approved`, unexpired on the
/// database clock at that instant), so of any number of concurrent starts naming one
/// approval, one creates a session.
async fn consume_approval(
    tx: &mut RealmTx,
    operator: &ImpersonationCaller,
    request: &StartRequest,
    active: &BTreeMap<Uuid, i64>,
) -> Result<Result<Vec<Uuid>, Refusal>, OAuthError> {
    type Row = (String, String, String, String, Vec<Uuid>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT action_kind, requested_by, diff_sha256, status, approved_by_subs \
         FROM hitl_approval_requests \
         WHERE request_id = $1 AND realm_id = app_realm_id() FOR UPDATE",
    )
    .bind(request.approval_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((action_kind, requested_by, diff_sha256, status, approved_by)) = row else {
        return Ok(Err(not_approved("approval_missing")));
    };
    if action_kind != "impersonate" {
        return Ok(Err(not_approved("approval_wrong_action")));
    }
    match status.as_str() {
        "approved" => {}
        "executed" => return Ok(Err(not_approved("approval_already_used"))),
        _ => return Ok(Err(not_approved("approval_not_approved"))),
    }
    if diff_sha256 != request.diff_sha256(operator) {
        return Ok(Err(not_approved("approval_mismatch")));
    }
    // Somebody else has to have looked at it: not the caller, not the subject, not whoever
    // filed the request, and only an operator who is active right now.
    let approvers: Vec<Uuid> = approved_by
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|approver| {
            *approver != operator.sub
                && *approver != request.target_sub
                && approver.as_hyphenated().to_string() != requested_by
                && active.contains_key(approver)
        })
        .collect();
    if approvers.len() < HitlActionKind::Impersonate.required_approvals() {
        return Ok(Err(not_approved("approval_without_independent_approver")));
    }
    let spent = sqlx::query(
        "UPDATE hitl_approval_requests SET status = 'executed' \
         WHERE request_id = $1 AND status = 'approved' AND expires_at > clock_timestamp()",
    )
    .bind(request.approval_id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if spent == 1 {
        Ok(Ok(approvers))
    } else {
        Ok(Err(not_approved("approval_expired")))
    }
}

async fn start_session(
    state: &OidcState,
    realm: &str,
    operator: Option<ImpersonationCaller>,
    form: FormPairs,
    now: OffsetDateTime,
) -> Result<Value, OAuthError> {
    let (operator, admin_realm) = operator_of(state, realm, operator)?;
    let params = Params::from_form(form)?;
    let request = StartRequest::parse(state, &params)?;
    let (mut tx, limit) = open_admin_tx(state, &operator).await?;

    // Read without a lock, only to learn whose rows to lock; an approver added afterwards
    // is not in `active` and does not count.
    let named: Option<Vec<Uuid>> = sqlx::query_scalar(
        "SELECT approved_by_subs FROM hitl_approval_requests \
         WHERE request_id = $1 AND realm_id = app_realm_id()",
    )
    .bind(request.approval_id)
    .fetch_optional(&mut *tx)
    .await?;
    let mut involved: BTreeSet<Uuid> = named.into_iter().flatten().collect();
    involved.insert(operator.sub);
    let active = share_subjects(&mut tx, &involved).await?;
    // The session the host vouches for must still be the operator's current one.
    if active.get(&operator.sub) != Some(&operator.session_version) {
        return Err(OAuthError::invalid_token());
    }

    let target_kind = realm_kind(&mut tx, request.target_realm.as_str())
        .await?
        .map(|(kind, _)| kind);
    if let Some(refusal) = precheck(&operator, &request, target_kind.as_deref(), limit, now) {
        return Err(refuse(tx, &operator, &request, refusal).await);
    }

    switch_realm(&mut tx, &request.target_realm).await?;
    let target = inspect_target(&mut tx, &request).await?;
    switch_realm(&mut tx, &admin_realm).await?;
    let target = match target {
        Ok(target) => target,
        Err(refusal) => return Err(refuse(tx, &operator, &request, refusal).await),
    };

    // Last: everything else holds, so the approval is spent on a session that is created
    // in this same transaction, or not at all.
    let approvers = match consume_approval(&mut tx, &operator, &request, &active).await? {
        Ok(approvers) => approvers,
        Err(refusal) => return Err(refuse(tx, &operator, &request, refusal).await),
    };
    issue(state, tx, &operator, &request, &target, &approvers, now).await
}

/// Why this operator may not start this session, as far as the admin realm can tell.
fn precheck(
    operator: &ImpersonationCaller,
    request: &StartRequest,
    target_kind: Option<&str>,
    limit: i64,
    now: OffsetDateTime,
) -> Option<Refusal> {
    let since_auth = now - operator.auth_time;
    let (reason, error) = if !operator.holds(IMPERSONATION_START_PERMISSION) {
        (
            "permission_missing",
            forbidden("the operator may not impersonate"),
        )
    } else if !operator.is_direct() {
        (
            "delegated_caller",
            forbidden("impersonation must be started by the operator in person"),
        )
    } else if !operator.has_mfa() {
        (
            "mfa_required",
            forbidden("impersonation requires multi-factor authentication"),
        )
    } else if since_auth.is_negative() || since_auth > STEP_UP_MAX_AGE {
        (
            "step_up_required",
            forbidden("impersonation requires a fresh authentication"),
        )
    } else if request.target_sub == operator.sub {
        ("self", forbidden("an operator cannot impersonate itself"))
    } else if request.target_realm == operator.realm || target_kind != Some("ecosystem") {
        (
            "target_not_ecosystem",
            forbidden("only ecosystem subjects can be impersonated"),
        )
    } else if request.ttl_secs > limit {
        (
            "ttl_over_realm_limit",
            OAuthError::invalid_request("ttl exceeds the realm's impersonation limit"),
        )
    } else {
        return None;
    };
    Some(Refusal { reason, error })
}

/// Creates the session row, signs the token, audits in both realms and commits. The
/// transaction must be in the operator's realm.
async fn issue(
    state: &OidcState,
    mut tx: RealmTx,
    operator: &ImpersonationCaller,
    request: &StartRequest,
    target: &Target,
    approvers: &[Uuid],
    now: OffsetDateTime,
) -> Result<Value, OAuthError> {
    let admin_realm = &operator.realm;
    // Both timestamps from one reading of the database clock, so that the table's
    // fifteen-minute check sees exactly the requested lifetime.
    let imp_id = Uuid::now_v7();
    let expires_at: OffsetDateTime = sqlx::query_scalar(
        "INSERT INTO impersonation_sessions \
             (imp_id, realm_id, actor_sub, target_realm_id, target_sub, ticket_reason, \
              read_only, created_at, expires_at) \
         SELECT $1, app_realm_id(), $2, $3, $4, $5, TRUE, t.now, \
                t.now + make_interval(secs => $6) \
         FROM (SELECT clock_timestamp() AS now) t \
         RETURNING expires_at",
    )
    .bind(imp_id)
    .bind(operator.sub)
    .bind(request.target_realm.as_str())
    .bind(request.target_sub)
    .bind(format!("{}: {}", request.incident.as_str(), request.reason))
    // Seconds as a float: at most 900, exactly representable.
    .bind(f64::from(
        i32::try_from(request.ttl_secs).map_err(|_| OAuthError::server_error())?,
    ))
    .fetch_one(&mut *tx)
    .await?;

    // Never past the session's end, and never more than the requested lifetime from now,
    // whichever clock is ahead.
    let issued_at = now.unix_timestamp();
    let exp = expires_at
        .unix_timestamp()
        .min(issued_at + request.ttl_secs);
    if exp <= issued_at {
        return Err(OAuthError::server_error());
    }
    let jti = Uuid::now_v7();
    let claims = AccessClaims {
        iss: state.issuer(request.target_realm.as_str()),
        sub: request.target_sub,
        aud: target.audience.clone(),
        exp,
        iat: issued_at,
        nbf: issued_at,
        jti,
        client_id: request.client_id.clone(),
        scope: scope_string(&target.scope),
        sv: Some(target.session_version),
        fid: None,
        token_use: TokenUse::Access,
        gty: GrantKind::Impersonation,
        act: Some(ActClaim {
            sub: operator.sub,
            kind: ActKind::AdminImpersonation,
            realm: admin_realm.as_str().to_owned(),
            act: None,
        }),
        imp_ro: true,
        imp_id: Some(imp_id),
        nhi_kind: None,
        cnf: None,
    };
    let access_token = state.sign(request.target_realm.as_str(), &claims)?;

    let metadata = json!({
        "imp_id": imp_id,
        "operator_realm": admin_realm.as_str(),
        "target_realm": request.target_realm.as_str(),
        "client_id": request.client_id,
        "audience": target.audience,
        "scopes": target.scope.iter().map(Scope::as_str).collect::<Vec<_>>(),
        "incident": request.incident.as_str(),
        "approval_id": request.approval_id,
        "approved_by": approvers,
        "read_only": true,
        "ttl_secs": request.ttl_secs,
        "jti": jti,
    });
    record(
        &mut tx,
        "impersonation.started",
        operator,
        request.target_sub,
        &metadata,
    )
    .await?;
    switch_realm(&mut tx, &request.target_realm).await?;
    record(
        &mut tx,
        "impersonation.started",
        operator,
        request.target_sub,
        &metadata,
    )
    .await?;
    tx.commit().await?;

    Ok(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": exp - issued_at,
        "scope": claims.scope,
        "imp_id": imp_id,
        "imp_ro": true,
    }))
}

/// Appends one impersonation event to the realm the transaction is in.
async fn record(
    tx: &mut RealmTx,
    event_type: &str,
    operator: &ImpersonationCaller,
    target_sub: Uuid,
    metadata: &Value,
) -> Result<(), OAuthError> {
    let event = Audit {
        event_type,
        outcome: AuditOutcome::Allow,
        sub: Some(target_sub),
        auth_method: "admin_impersonation",
        ip_country: None,
        metadata: metadata.clone(),
    };
    audit_acted(tx, event, operator.sub).await
}

/// Audits the refusal in the operator's realm, commits, and hands back the error.
async fn refuse(
    mut tx: RealmTx,
    operator: &ImpersonationCaller,
    request: &StartRequest,
    refusal: Refusal,
) -> OAuthError {
    let event = Audit {
        event_type: "impersonation.denied",
        outcome: AuditOutcome::Deny,
        sub: Some(request.target_sub),
        auth_method: "admin_impersonation",
        ip_country: None,
        metadata: json!({
            "reason": refusal.reason,
            "target_realm": request.target_realm.as_str(),
            "incident": request.incident.as_str(),
            "approval_id": request.approval_id,
        }),
    };
    let committed = match audit_acted(&mut tx, event, operator.sub).await {
        Ok(()) => tx.commit().await.map_err(OAuthError::from),
        Err(error) => Err(error),
    };
    // A refusal that could not be recorded is still a refusal.
    committed.map_or_else(|error| error, |()| refusal.error)
}

async fn stop_session(
    state: &OidcState,
    realm: &str,
    operator: Option<ImpersonationCaller>,
    form: FormPairs,
) -> Result<Value, OAuthError> {
    let (operator, admin_realm) = operator_of(state, realm, operator)?;
    let params = Params::from_form(form)?;
    let imp_id = Uuid::try_parse(params.require("imp_id")?)
        .map_err(|_| OAuthError::invalid_request("imp_id is not a session id"))?;
    let (mut tx, _) = open_admin_tx(state, &operator).await?;
    share_active_subject(&mut tx, operator.sub)
        .await?
        .filter(|subject| subject.session_version == operator.session_version)
        .ok_or(OAuthError::invalid_token())?;
    let unknown = || OAuthError::invalid_request("unknown impersonation session");

    // Under the row lock: of any number of concurrent stops, one ends the session.
    let session: Option<(Uuid, String, Uuid, bool)> = sqlx::query_as(
        "SELECT actor_sub, target_realm_id, target_sub, revoked_at IS NOT NULL \
         FROM impersonation_sessions \
         WHERE imp_id = $1 AND realm_id = app_realm_id() FOR UPDATE",
    )
    .bind(imp_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((actor_sub, target_realm, target_sub, already_ended)) = session else {
        return Err(unknown());
    };
    // Another operator's session looks like no session at all, unless this one may revoke.
    if actor_sub != operator.sub && !operator.holds(IMPERSONATION_REVOKE_PERMISSION) {
        return Err(unknown());
    }
    if already_ended {
        return Ok(json!({"imp_id": imp_id, "ended": true}));
    }
    sqlx::query(
        "UPDATE impersonation_sessions SET revoked_at = clock_timestamp() WHERE imp_id = $1",
    )
    .bind(imp_id)
    .execute(&mut *tx)
    .await?;

    let metadata = json!({
        "imp_id": imp_id,
        "operator_realm": admin_realm.as_str(),
        "target_realm": target_realm,
        "started_by": actor_sub,
    });
    record(
        &mut tx,
        "impersonation.ended",
        &operator,
        target_sub,
        &metadata,
    )
    .await?;
    let target_realm = RealmId::new(target_realm).map_err(|_| OAuthError::server_error())?;
    switch_realm(&mut tx, &target_realm).await?;
    record(
        &mut tx,
        "impersonation.ended",
        &operator,
        target_sub,
        &metadata,
    )
    .await?;
    tx.commit().await?;
    Ok(json!({"imp_id": imp_id, "ended": true}))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use sso_domain::{Permission, RealmId, Scope};
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{
        IMPERSONATION_REVOKE_PERMISSION, IMPERSONATION_START_PERMISSION, ImpersonationCaller,
        ImpersonationIntent, IncidentRef, single_line,
    };
    use crate::tokens::{ActClaim, ActKind};

    fn operator(permissions: &[&str]) -> ImpersonationCaller {
        ImpersonationCaller {
            realm: RealmId::new("admin").unwrap(),
            sub: Uuid::now_v7(),
            session_version: 1,
            auth_time: OffsetDateTime::UNIX_EPOCH,
            amr: vec!["hwk".to_owned(), "uv".to_owned()],
            act: None,
            imp_ro: false,
            permissions: permissions
                .iter()
                .map(|permission| Permission::new(*permission).unwrap())
                .collect::<BTreeSet<_>>(),
        }
    }

    #[test]
    fn the_start_permission_is_needed_by_name_or_by_a_covering_wildcard() {
        for granted in [&["impersonation:start"][..], &["impersonation:*"], &["*"]] {
            assert!(
                operator(granted).holds(IMPERSONATION_START_PERMISSION),
                "{granted:?}"
            );
        }
        for granted in [
            &[][..],
            &["impersonation:revoke"],
            &["impersonation"],
            &["support:tickets:read", "impersonation:start:other"],
        ] {
            assert!(
                !operator(granted).holds(IMPERSONATION_START_PERMISSION),
                "{granted:?}"
            );
        }
        assert!(!operator(&["impersonation:start"]).holds(IMPERSONATION_REVOKE_PERMISSION));
    }

    #[test]
    fn a_reason_must_be_one_non_blank_line() {
        assert_eq!(single_line("  cannot sign in ", 64), Some("cannot sign in"));
        for bad in ["", "   ", "\t", "a\nb", "a\u{0}b", "a\u{7f}"] {
            assert_eq!(single_line(bad, 64), None, "{bad:?}");
        }
        assert_eq!(single_line(&"x".repeat(65), 64), None);
    }

    #[test]
    fn an_incident_reference_is_a_project_key_and_a_number() {
        for good in [
            "HELP-4821",
            "OP-1",
            "INC2-0000000001",
            "ABCDEFGHIJ-1234567890",
        ] {
            assert_eq!(IncidentRef::parse(good).unwrap().as_str(), good);
        }
        for bad in [
            "",
            "HELP",
            "HELP-",
            "-4821",
            "help-4821",
            "H-1",
            "1HELP-1",
            "HELP-48a1",
            "HELP-12345678901",
            "ABCDEFGHIJK-1",
            "HELP-4821 ",
            " HELP-4821",
            "HELP-4821: the customer said so",
            "HELP-48-21",
            "HELP_4821",
            "HÉLP-1",
            "HELP-1\n",
        ] {
            assert_eq!(IncidentRef::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_the_operator_in_person_with_mfa_counts() {
        let direct = operator(&[]);
        assert!(direct.is_direct() && direct.has_mfa());
        let delegated = ImpersonationCaller {
            act: Some(ActClaim {
                sub: Uuid::now_v7(),
                kind: ActKind::AiAgent,
                realm: "admin".to_owned(),
                act: None,
            }),
            ..direct.clone()
        };
        let impersonating = ImpersonationCaller {
            imp_ro: true,
            ..direct.clone()
        };
        assert!(!delegated.is_direct() && !impersonating.is_direct());

        let with_amr = |amr: &[&str]| ImpersonationCaller {
            amr: amr.iter().map(|value| (*value).to_owned()).collect(),
            ..direct.clone()
        };
        for amr in [&["mfa"][..], &["pwd", "otp", "mfa"], &["uv", "hwk"]] {
            assert!(with_amr(amr).has_mfa(), "{amr:?}");
        }
        for amr in [
            &[][..],
            &["pwd"],
            &["hwk"],
            &["uv"],
            &["pwd", "otp"],
            &["MFA"],
            &["hwk uv"],
            &["swk", "uv"],
        ] {
            assert!(!with_amr(amr).has_mfa(), "{amr:?}");
        }
    }

    /// An approval is for one request: change anything, and the digest is another.
    #[test]
    fn the_approval_digest_binds_every_field_of_the_request() {
        let incident = IncidentRef::parse("HELP-4821").unwrap();
        let other_incident = IncidentRef::parse("HELP-4822").unwrap();
        let read: BTreeSet<Scope> = [Scope::new("orders:read").unwrap()].into();
        let more: BTreeSet<Scope> = ["orders:read", "profile:view"]
            .map(|scope| Scope::new(scope).unwrap())
            .into();
        let base = ImpersonationIntent {
            operator_realm: "admin",
            operator_sub: Uuid::from_u128(1),
            target_realm: "ecosystem",
            target_sub: Uuid::from_u128(2),
            client_id: "shop",
            incident: &incident,
            ttl_secs: 600,
            scope: Some(&read),
        };
        let digest = base.diff_sha256();
        assert_eq!(digest.len(), 64);
        assert!(
            digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(digest, base.diff_sha256());
        let variants = [
            ImpersonationIntent {
                operator_realm: "admin2",
                ..base
            },
            ImpersonationIntent {
                operator_sub: Uuid::from_u128(3),
                ..base
            },
            ImpersonationIntent {
                target_realm: "ecosystem2",
                ..base
            },
            ImpersonationIntent {
                target_sub: Uuid::from_u128(3),
                ..base
            },
            // Operator and subject swapped.
            ImpersonationIntent {
                operator_sub: Uuid::from_u128(2),
                target_sub: Uuid::from_u128(1),
                ..base
            },
            ImpersonationIntent {
                client_id: "forum",
                ..base
            },
            ImpersonationIntent {
                incident: &other_incident,
                ..base
            },
            ImpersonationIntent {
                ttl_secs: 601,
                ..base
            },
            ImpersonationIntent {
                scope: Some(&more),
                ..base
            },
            ImpersonationIntent {
                scope: None,
                ..base
            },
        ];
        let digests: BTreeSet<String> = variants
            .iter()
            .map(ImpersonationIntent::diff_sha256)
            .collect();
        assert_eq!(digests.len(), variants.len());
        assert!(!digests.contains(&digest));
    }
}
