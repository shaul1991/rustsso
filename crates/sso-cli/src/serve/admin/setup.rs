//! The realms and clients of applications, looked at and changed as the documents they are.
//!
//! | route | answers |
//! |---|---|
//! | `GET /admin/v1/setup` | `direct_setup_enabled`, `can_manage_realms`, `can_manage_clients`, `public_base_url`, `portal_enabled`, `dpop_supported`, the first [`MAX_LISTED`] `realms` of `realm_id`, `served`, `client_count`, and `realms_truncated` |
//! | `POST /admin/v1/setup/preview` | `valid`, `files` of `path`, `content`, and `violations`; writes nothing |
//! | `POST /admin/v1/realms` | the realm, `result` and `snapshot_id` |
//! | `GET`, `PUT /admin/v1/realms/{realm}/config` | the realm; for a change also `result` and `snapshot_id` |
//! | `POST /admin/v1/realms/{realm}/clients` | the client, `result` and `snapshot_id` |
//! | `GET`, `PUT /admin/v1/realms/{realm}/clients/{client}/config` | the client; for a change also `result` and `snapshot_id` |
//! | `GET /admin/v1/realms/{realm}/clients/{client}/readiness` | whether anybody signed in through it lately |
//!
//! A `config` is the document of `realms/*.yaml` or `apps/*.yaml` as JSON, and `file` the
//! same document as YAML: committed to the configuration directory, it plans as no change.
//!
//! These routes are for `ecosystem` realms. What the database says is a `workforce_admin`
//! realm, the realm `admin` and the operator's own are 403 `realm_protected`, to read as well
//! as to change. [`PERMISSION_REALMS_MANAGE`] and [`PERMISSION_CLIENTS_MANAGE`] are asked for
//! by name, and a change also takes a user verification within [`STEP_UP_MAX_AGE`].
//!
//! The four that write are 409 `direct_setup_disabled` unless
//! [`ENV_DIRECT_SETUP_ENABLED`](crate::serve::ops_runtime::ENV_DIRECT_SETUP_ENABLED) is on.
//! One operator is enough for them, so they refuse what loosens a guardrail
//! (`gitops_only_field`, [`rules`]): that takes an approved change. Each is one transaction of
//! the configuration-apply role, serialised with every apply ([`store`]): the operator is
//! judged again, the row is written, and so are the `reconcile_snapshots` row the next plan
//! starts from and an audit event in either realm. All of it is there afterwards, or nothing.
//!
//! No client has a secret, and none is ever made up here: PKCE `S256` protects the code.

mod rules;
mod store;

use axum::body::Bytes;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sso_domain::ClientId;
use sso_policy::model::{AppConfig, RealmConfig};
use sso_policy::{ConfigBundle, Error, Violation};
use time::OffsetDateTime;

use self::store::{Current, Document, Setting, Source};
use super::auth::{AdminError, AdminPrincipal};
use super::me::Members;
use super::mutate::{Answer, NOT_FOUND, Refusal, conflict, rfc3339};
use super::read::{NoQuery, read_tx, realm_slug};
use super::{AdminState, STEP_UP_MAX_AGE};

/// Permission an operator needs to see, create and change the realms of applications.
pub const PERMISSION_REALMS_MANAGE: &str = "admin:realms:manage";
/// Permission an operator needs to see, create and change the clients of those realms.
pub const PERMISSION_CLIENTS_MANAGE: &str = "admin:clients:manage";

/// Most realms `GET /setup` lists.
const MAX_LISTED: usize = 100;
/// How far back `readiness` looks.
const READINESS_HOURS: i32 = 24;

type Asked = Result<Query<NoQuery>, QueryRejection>;

fn invalid_config(field: &str) -> Refusal {
    let body = json!({ "error": "invalid_config", "field": field });
    Refusal::Explained(StatusCode::UNPROCESSABLE_ENTITY, body)
}

fn no_query(asked: Asked) -> Result<(), AdminError> {
    asked.map(drop).map_err(|_| AdminError::InvalidRequest)
}

fn client_slug(client: &str) -> Result<(), AdminError> {
    let slug = ClientId::new(client).map(drop);
    slug.map_err(|_| AdminError::InvalidRequest)
}

/// Passes if `principal` may make a change that takes `permission`, and changes are made here.
fn may_write(
    state: &AdminState,
    principal: &AdminPrincipal,
    permission: &str,
) -> Result<(), Refusal> {
    principal.require(permission)?;
    if !principal.fresh_uv_within(STEP_UP_MAX_AGE) {
        return Err(AdminError::StepUpRequired.into());
    }
    match state.apply_pool {
        Some(_) => Ok(()),
        None => Err(conflict("direct_setup_disabled")),
    }
}

/// Whether `given` spells `read`, which was read from it, as the document it is: an object
/// where that has one and nowhere else, which a derived implementation does not insist on,
/// and no NUL, which PostgreSQL does not store.
fn plainly(given: &Value, read: &Value) -> bool {
    match (given, read) {
        (Value::Object(given), Value::Object(read)) => given.iter().all(|(name, given)| {
            !name.contains('\0') && read.get(name).is_none_or(|read| plainly(given, read))
        }),
        (Value::Object(_), _) | (_, Value::Object(_)) => false,
        (Value::Array(given), _) => given.iter().all(|item| plainly(item, &Value::Null)),
        (Value::String(text), _) => !text.contains('\0'),
        _ => true,
    }
}

/// The document `given` is, with no key the schema does not know.
fn document<T: DeserializeOwned + Serialize>(given: Option<Value>) -> Result<T, AdminError> {
    let given = given.ok_or(AdminError::InvalidRequest)?;
    let read: Option<T> = serde_json::from_value(given.clone()).ok();
    let read = read.filter(|read| serde_json::to_value(read).is_ok_and(|v| plainly(&given, &v)));
    read.ok_or(AdminError::InvalidRequest)
}

/// `{ config }`, and for a change of what is there `{ config, expected_config_sha256 }`.
fn written<T: DeserializeOwned + Serialize>(
    body: &[u8],
    update: bool,
) -> Result<(T, Option<String>), AdminError> {
    let names = ["config", "expected_config_sha256"];
    let mut members = Members::of(body, &names[..if update { 2 } else { 1 }])?;
    let expected = members.text(names[1])?;
    let is_hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    let is_digest = |text: &String| text.len() == 64 && text.bytes().all(is_hex);
    if expected.as_ref().is_some_and(is_digest) != update {
        return Err(AdminError::InvalidRequest);
    }
    Ok((document(members.0.remove("config"))?, expected))
}

/// What the policies say against `wanted` being written to the realm `now` is.
///
/// Everything they say of the documents of `wanted`, and of the others in the realm what
/// they did not say before: a realm that takes its cap on SMS away breaks its clients. A row
/// that broke a rule already is no reason to refuse.
fn violations(
    state: &AdminState,
    now: &Setting,
    wanted: &[Document],
) -> Result<Vec<Violation>, Refusal> {
    let before = now.bundle()?;
    let mut after = before.clone();
    let mut named = Vec::new();
    for document in wanted {
        named.push(document.key().to_string());
        match document.clone() {
            Document::Realm(realm) => {
                after.realms.insert(realm.realm_id.clone(), realm);
            }
            Document::Client(app) => {
                after.apps.insert(app.app_id.clone(), *app);
            }
        }
    }
    let at = OffsetDateTime::now_utc().unix_timestamp();
    let evaluate = |bundle: &ConfigBundle| state.inner.evaluator.evaluate(bundle, at);
    let of_wanted = |app: &String| named.contains(&format!("apps/{app}"));
    let mut found = match evaluate(&after) {
        Ok(report) => report.violations,
        Err(Error::DuplicateAudience { first, second, .. })
            if of_wanted(&first) || of_wanted(&second) =>
        {
            return Err(conflict("audience_taken"));
        }
        Err(Error::InvalidUsProfile { app_id }) if of_wanted(&app_id) => {
            return Err(invalid_config("verification_requirements"));
        }
        Err(Error::Policy { policy, reason }) => {
            tracing::error!(policy, reason, "a policy could not be evaluated");
            return Err(AdminError::Unavailable.into());
        }
        // Another row of the realm is what the bundle is refused for.
        Err(_) => return Err(conflict("config_unreadable")),
    };
    if found.iter().any(|v| !named.contains(&v.resource)) {
        let known = evaluate(&before).map_or_else(|_| Vec::new(), |report| report.violations);
        found.retain(|v| named.contains(&v.resource) || !known.contains(v));
    }
    Ok(found)
}

fn file(document: &Document) -> Result<Value, AdminError> {
    let content = document.yaml().map_err(|_| AdminError::Unavailable)?;
    Ok(json!({ "path": format!("{}.yaml", document.key()), "content": content }))
}

/// `RealmView` or `ClientView` of the contract with the console.
fn view(state: &AdminState, current: &Current) -> Result<Value, AdminError> {
    let document = &current.document;
    let realm = document.realm();
    let issuer = format!("{}/realms/{realm}", state.inner.public_base_url);
    let mut view = json!({
        "realm_id": realm,
        "source": match current.source {
            Source::Applied => "applied",
            Source::Unmanaged => "unmanaged",
            Source::Drifted => "drifted",
        },
        "assumed_fields": current.assumed,
        "config": document.json(),
        "config_sha256": current.sha256,
        "file": file(document)?,
        "served": state.inner.realms.contains_key(realm),
        "discovery_url": format!("{issuer}/.well-known/openid-configuration"),
        "issuer": issuer,
    });
    if let Document::Client(app) = document {
        view["client_id"] = json!(app.app_id);
        view["token_endpoint_auth_method"] = json!("none");
        view["updated_at"] = json!(current.updated_at.map(rfc3339).transpose()?);
    }
    Ok(view)
}

/// Writes `wanted` and answers with it: see [`store::save`].
async fn save(
    state: &AdminState,
    principal: &AdminPrincipal,
    wanted: Document,
    expected: Option<&str>,
) -> Answer {
    let saved = store::save(state, principal, wanted, expected).await?;
    let mut answer = view(state, &saved.current)?;
    answer["result"] = json!(saved.result);
    answer["snapshot_id"] = json!(saved.snapshot_id);
    Ok(Json(answer))
}

/// `GET /admin/v1/setup`.
async fn setup(State(state): State<AdminState>, principal: AdminPrincipal, asked: Asked) -> Answer {
    no_query(asked)?;
    let mut tx = read_tx(&state, &principal.realm).await?;
    let mut ids: Vec<String> = sqlx::query_scalar(
        "SELECT realm_id FROM realms \
         WHERE kind = 'ecosystem' AND realm_id <> 'admin' AND realm_id <> $1 \
         ORDER BY realm_id COLLATE \"C\" LIMIT $2",
    )
    .bind(&principal.realm)
    .bind(i64::try_from(MAX_LISTED + 1).unwrap_or(i64::MAX))
    .fetch_all(&mut *tx)
    .await?;
    let truncated = ids.len() > MAX_LISTED;
    ids.truncate(MAX_LISTED);
    let mut realms = Vec::with_capacity(ids.len());
    for id in ids {
        store::enter_realm(&mut tx, &id).await?;
        let count = "SELECT count(*) FROM clients WHERE realm_id = app_realm_id()";
        let count: i64 = sqlx::query_scalar(count).fetch_one(&mut *tx).await?;
        let served = state.inner.realms.contains_key(&id);
        realms.push(json!({ "realm_id": id, "served": served, "client_count": count }));
    }
    Ok(Json(json!({
        "direct_setup_enabled": state.apply_pool.is_some(),
        "can_manage_realms": principal.has(PERMISSION_REALMS_MANAGE),
        "can_manage_clients": principal.has(PERMISSION_CLIENTS_MANAGE),
        "public_base_url": state.inner.public_base_url,
        "portal_enabled": state.features.portal,
        "dpop_supported": state.features.dpop,
        "realms": realms,
        "realms_truncated": truncated,
    })))
}

/// `POST /admin/v1/setup/preview`: what writing `{ realm, client }`, one of them or both,
/// would be told by the rules and the policies, and the files to commit.
async fn preview(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    asked: Asked,
    body: Bytes,
) -> Answer {
    no_query(asked)?;
    // Whoever may have nothing of it previewed is told so before the body is read.
    if !principal.has(PERMISSION_REALMS_MANAGE) {
        principal.require(PERMISSION_CLIENTS_MANAGE)?;
    }
    let mut members = Members::of(&body, &["realm", "client"])?;
    let mut wanted = Vec::new();
    if let Some(realm) = members.0.remove("realm") {
        wanted.push(Document::Realm(document::<RealmConfig>(Some(realm))?));
    }
    if let Some(client) = members.0.remove("client") {
        let client = document::<AppConfig>(Some(client))?;
        wanted.push(Document::Client(Box::new(client)));
    }
    let realm = wanted.first().ok_or(AdminError::InvalidRequest)?.realm();
    let realm = realm.to_owned();
    if wanted.iter().any(|document| document.realm() != realm) {
        return Err(AdminError::InvalidRequest.into());
    }
    for document in &wanted {
        principal.require(document.permission())?;
    }
    let mut tx = read_tx(&state, &principal.realm).await?;
    let now = Setting::read(&mut tx, &principal, &realm).await?;
    drop(tx);
    if now.realm.is_none() && !matches!(wanted[0], Document::Realm(_)) {
        return Err(NOT_FOUND);
    }
    for document in &wanted {
        let current = now.current(document)?;
        rules::check(document, current.as_ref().map(|current| &current.document))?;
    }
    let violations = violations(&state, &now, &wanted)?;
    let valid = violations.is_empty();
    let files = wanted.iter().filter(|_| valid).map(file);
    let files = files.collect::<Result<Vec<_>, _>>()?;
    Ok(Json(
        json!({ "valid": valid, "files": files, "violations": violations }),
    ))
}

/// `POST /admin/v1/realms`.
async fn create_realm(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    asked: Asked,
    body: Bytes,
) -> Answer {
    no_query(asked)?;
    may_write(&state, &principal, PERMISSION_REALMS_MANAGE)?;
    let (realm, _) = written::<RealmConfig>(&body, false)?;
    save(&state, &principal, Document::Realm(realm), None).await
}

/// `GET /admin/v1/realms/{realm}/config`.
async fn realm_config(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    asked: Asked,
) -> Answer {
    realm_slug(&realm)?;
    no_query(asked)?;
    principal.require(PERMISSION_REALMS_MANAGE)?;
    let mut tx = read_tx(&state, &principal.realm).await?;
    let now = Setting::read(&mut tx, &principal, &realm).await?;
    Ok(Json(view(&state, &now.current_realm()?.ok_or(NOT_FOUND)?)?))
}

/// `PUT /admin/v1/realms/{realm}/config`.
async fn update_realm(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    asked: Asked,
    body: Bytes,
) -> Answer {
    realm_slug(&realm)?;
    no_query(asked)?;
    may_write(&state, &principal, PERMISSION_REALMS_MANAGE)?;
    let (config, expected) = written::<RealmConfig>(&body, true)?;
    if config.realm_id != realm {
        return Err(AdminError::InvalidRequest.into());
    }
    let wanted = Document::Realm(config);
    save(&state, &principal, wanted, expected.as_deref()).await
}

/// `POST /admin/v1/realms/{realm}/clients`.
async fn create_client(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path(realm): Path<String>,
    asked: Asked,
    body: Bytes,
) -> Answer {
    realm_slug(&realm)?;
    no_query(asked)?;
    may_write(&state, &principal, PERMISSION_CLIENTS_MANAGE)?;
    let (config, _) = written::<AppConfig>(&body, false)?;
    if config.realm != realm {
        return Err(AdminError::InvalidRequest.into());
    }
    let wanted = Document::Client(Box::new(config));
    save(&state, &principal, wanted, None).await
}

/// `GET /admin/v1/realms/{realm}/clients/{client}/config`.
async fn client_config(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path((realm, client)): Path<(String, String)>,
    asked: Asked,
) -> Answer {
    realm_slug(&realm)?;
    client_slug(&client)?;
    no_query(asked)?;
    principal.require(PERMISSION_CLIENTS_MANAGE)?;
    let mut tx = read_tx(&state, &principal.realm).await?;
    let now = Setting::read(&mut tx, &principal, &realm).await?;
    let current = now.current_client(&client)?.ok_or(NOT_FOUND)?;
    Ok(Json(view(&state, &current)?))
}

/// `PUT /admin/v1/realms/{realm}/clients/{client}/config`.
async fn update_client(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path((realm, client)): Path<(String, String)>,
    asked: Asked,
    body: Bytes,
) -> Answer {
    realm_slug(&realm)?;
    client_slug(&client)?;
    no_query(asked)?;
    may_write(&state, &principal, PERMISSION_CLIENTS_MANAGE)?;
    let (config, expected) = written::<AppConfig>(&body, true)?;
    if config.realm != realm || config.app_id != client {
        return Err(AdminError::InvalidRequest.into());
    }
    let wanted = Document::Client(Box::new(config));
    save(&state, &principal, wanted, expected.as_deref()).await
}

/// `GET /admin/v1/realms/{realm}/clients/{client}/readiness`: from the audit events of the
/// realm, when a code and a token were last issued to the client. Names nobody, and asks no
/// address outside.
async fn readiness(
    State(state): State<AdminState>,
    principal: AdminPrincipal,
    Path((realm, client)): Path<(String, String)>,
    asked: Asked,
) -> Answer {
    realm_slug(&realm)?;
    client_slug(&client)?;
    no_query(asked)?;
    principal.require(PERMISSION_CLIENTS_MANAGE)?;
    let mut tx = read_tx(&state, &principal.realm).await?;
    let found = store::realm_row(&mut tx, &principal, &realm, false).await?;
    found.ok_or(NOT_FOUND)?;
    store::enter_realm(&mut tx, &realm).await?;
    let redirect_uris: Option<i32> = sqlx::query_scalar(
        "SELECT cardinality(redirect_uris) FROM clients \
         WHERE realm_id = app_realm_id() AND client_id = $1",
    )
    .bind(&client)
    .fetch_optional(&mut *tx)
    .await?;
    let redirect_uris = redirect_uris.ok_or(NOT_FOUND)?;
    let (code, token): (Option<OffsetDateTime>, Option<OffsetDateTime>) = sqlx::query_as(
        "SELECT max(occurred_at) FILTER (WHERE event_type = 'oauth.authorize'), \
                max(occurred_at) FILTER (WHERE event_type = 'token.issue') \
         FROM audit_events \
         WHERE realm_id = app_realm_id() AND occurred_at > now() - make_interval(hours => $2) \
           AND event_type IN ('oauth.authorize', 'token.issue') AND outcome = 'allow' \
           AND metadata->>'client_id' = $1",
    )
    .bind(&client)
    .bind(READINESS_HOURS)
    .fetch_one(&mut *tx)
    .await?;
    Ok(Json(json!({
        "realm_served": state.inner.realms.contains_key(&realm),
        "client_registered": true,
        "redirect_uri_count": redirect_uris,
        "portal_enabled": state.features.portal,
        "last_code_issued_at": code.map(rfc3339).transpose()?,
        "last_token_issued_at": token.map(rfc3339).transpose()?,
        "window_hours": READINESS_HOURS,
        "login_verified": token.is_some(),
    })))
}

/// The nine routes. [`super::build_admin_router`] puts them behind the session.
pub(super) fn router(state: AdminState) -> Router {
    let client = "/admin/v1/realms/{realm}/clients/{client}";
    Router::new()
        .route("/admin/v1/setup", get(setup))
        .route("/admin/v1/setup/preview", post(preview))
        .route("/admin/v1/realms", post(create_realm))
        .route(
            "/admin/v1/realms/{realm}/config",
            get(realm_config).put(update_realm),
        )
        .route("/admin/v1/realms/{realm}/clients", post(create_client))
        .route(
            &format!("{client}/config"),
            get(client_config).put(update_client),
        )
        .route(&format!("{client}/readiness"), get(readiness))
        .with_state(state)
}
