//! SCIM 2.0 provisioning (RFC 7643, RFC 7644), off unless [`ENV_SCIM_ENABLED`] is `true`:
//!
//! | route | methods |
//! |---|---|
//! | `/realms/{realm}/scim/v2/Users` | `GET` (`filter`, `startIndex`, `count`), `POST` |
//! | `/realms/{realm}/scim/v2/Users/{id}` | `GET`, `PUT`, `PATCH`, `DELETE` |
//! | `/realms/{realm}/scim/v2/Groups` | the same |
//! | `/realms/{realm}/scim/v2/Groups/{id}` | the same |
//!
//! A client is a bearer token of one realm, of which the server knows the SHA-256
//! ([`ScimClient`]). Reading needs the scope `scim:read`, everything else `scim:write`; each
//! contains nothing of the other. A client sees the users of its own `provider` only, and
//! may make only those members of a group. Groups belong to the realm; they grant nothing.
//!
//! **What is kept of a user** is `externalId` and `active`. Names, addresses and every other
//! attribute are personal data this server does not store in the clear: they are accepted,
//! dropped, and not in any answer. `externalId` is required for that reason, must not be an
//! address, and is answered, and filtered by, as `userName` too.
//!
//! `DELETE` of a user suspends the account and ends its sessions and tokens; the user is
//! still there afterwards, `"active": false`. Each change is one transaction with its audit
//! event.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use sso_crypto::hash::{constant_time_eq, sha256};
use sso_domain::CountryCode;
use sso_storage::{
    AuditOutcome, NewAuditEvent, NewScimUser, PgScimStore, RealmTx, ScimGroup, ScimUser,
    StorageError, append_audit_event, begin_realm_tx,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use super::{ServeError, keyfile};

/// Set to `true`, mounts the routes.
pub const ENV_SCIM_ENABLED: &str = "RUSTSSO_SCIM_ENABLED";
/// Path of a file with a JSON list of [`ScimClient`], mode `0600` or `0400`.
pub const ENV_SCIM_CONFIG_PATH: &str = "RUSTSSO_SCIM_CONFIG_PATH";

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
/// Most resources on a page, and as many as there are without `count`.
const MAX_PAGE: u32 = 200;
/// Most members one request may name.
const MAX_MEMBERS: usize = 1000;

/// What a token may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum ScimScope {
    #[serde(rename = "scim:read")]
    Read,
    #[serde(rename = "scim:write")]
    Write,
}

/// One client of the endpoints, as the configuration file has it:
///
/// ```json
/// [{"realm": "eco", "provider": "b2b_oidc:external:okta",
///   "home_region": "EU", "declared_country": "DE",
///   "token_sha256": "<64 hex digits>", "scopes": ["scim:read", "scim:write"],
///   "expires_at": "2027-06-30T00:00:00Z"}]
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimClient {
    pub realm: String,
    /// `identities.provider` of its users. `b2b_oidc:external:<slug>` is that of the external
    /// sign-in with this slug: whoever is provisioned under the `sub` the provider gives them
    /// signs in to the provisioned account.
    pub provider: String,
    /// Of the accounts it creates.
    pub home_region: String,
    pub declared_country: String,
    /// SHA-256 of the token, which must be 32 random bytes or more, in lower-case hex.
    pub token_sha256: String,
    pub scopes: Vec<ScimScope>,
    /// After this the token is refused.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// The clients in the file at `path`, every one of a realm that `served` knows.
///
/// # Errors
/// [`ServeError::InvalidSetting`] naming [`ENV_SCIM_CONFIG_PATH`].
pub fn load_clients(
    path: &str,
    served: impl Fn(&str) -> bool,
) -> Result<Vec<ScimClient>, ServeError> {
    let refused = |reason| ServeError::InvalidSetting(ENV_SCIM_CONFIG_PATH, reason);
    let raw = keyfile::read_config(std::path::Path::new(path)).map_err(refused)?;
    let clients: Vec<ScimClient> = serde_json::from_slice(&raw)
        .map_err(|_| refused("it is not a JSON list of the documented shape"))?;
    let check = |ok: bool, reason| ok.then_some(()).ok_or(refused(reason));
    check(!clients.is_empty(), "it lists no client")?;
    for (at, client) in clients.iter().enumerate() {
        check(
            served(&client.realm),
            "a realm is not one of the configuration",
        )?;
        let id = client.provider.split_once(':');
        let business = id.is_some_and(|(kind, id)| {
            let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.:".contains(&b);
            ["b2b_oidc", "b2b_saml"].contains(&kind)
                && (1..=128).contains(&id.len())
                && id.bytes().all(plain)
        });
        check(business, "a provider is not b2b_oidc:<id> or b2b_saml:<id>")?;
        let region = ["KR", "JP", "EU", "US"].contains(&client.home_region.as_str());
        let country = CountryCode::new(client.declared_country.clone()).is_ok();
        check(
            region && country,
            "a home_region or declared_country is none",
        )?;
        let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        let digest = client.token_sha256.len() == 64 && client.token_sha256.bytes().all(hex);
        check(digest, "a token_sha256 is not 64 lower-case hex digits")?;
        check(!client.scopes.is_empty(), "a client has no scope")?;
        let mut others = clients[..at].iter();
        let twice = others.any(|other| other.token_sha256 == client.token_sha256);
        check(!twice, "two clients have the same token")?;
    }
    Ok(clients)
}

/// A refusal: status, `scimType` and `detail`.
#[derive(Debug)]
struct Refusal(StatusCode, Option<&'static str>, &'static str);

const NOT_FOUND: Refusal = Refusal(StatusCode::NOT_FOUND, None, "no such resource");

const fn invalid(detail: &'static str) -> Refusal {
    Refusal(StatusCode::BAD_REQUEST, Some("invalidValue"), detail)
}

fn scim_json(status: StatusCode, body: &Value) -> Response {
    let head = [
        (CONTENT_TYPE, "application/scim+json"),
        (CACHE_CONTROL, "no-store"),
    ];
    (status, head, body.to_string()).into_response()
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let Self(status, kind, detail) = self;
        let mut body = json!({
            "schemas": [ERROR], "status": status.as_u16().to_string(), "detail": detail,
        });
        if let Some(kind) = kind {
            body["scimType"] = json!(kind);
        }
        let mut response = scim_json(status, &body);
        if status == StatusCode::UNAUTHORIZED {
            let bearer = HeaderValue::from_static("Bearer realm=\"scim\"");
            response.headers_mut().insert(WWW_AUTHENTICATE, bearer);
        }
        response
    }
}

impl From<StorageError> for Refusal {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::NotFound => NOT_FOUND,
            StorageError::Conflict => {
                let taken = "the externalId or displayName is taken";
                Self(StatusCode::CONFLICT, Some("uniqueness"), taken)
            }
            StorageError::InvalidInput(_) => invalid("a value is not acceptable"),
            error => {
                tracing::error!(%error, "a SCIM request failed");
                let unavailable = "the service is unavailable";
                Self(StatusCode::SERVICE_UNAVAILABLE, None, unavailable)
            }
        }
    }
}

impl From<sqlx::Error> for Refusal {
    fn from(error: sqlx::Error) -> Self {
        StorageError::from(error).into()
    }
}

type Reply = Result<Response, Refusal>;

struct Inner {
    clients: Vec<ScimClient>,
    base_url: String,
    pool: PgPool,
}

type St = State<Arc<Inner>>;

/// A request that was allowed: its client, and the transaction it happens in.
struct Call<'a> {
    client: &'a ScimClient,
    inner: &'a Inner,
    tx: RealmTx,
}

impl Inner {
    /// The client whose token `headers` carry, if it may do what `scope` says in `realm`.
    /// Every refusal of a token is the same `401`, whatever realm it is of.
    async fn allow(
        &self,
        realm: &str,
        headers: &HeaderMap,
        scope: ScimScope,
    ) -> Result<Call<'_>, Refusal> {
        let refused = || {
            Refusal(
                StatusCode::UNAUTHORIZED,
                None,
                "the bearer token is not valid",
            )
        };
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let value = values.next().filter(|_| values.next().is_none());
        let value = value.and_then(|value| value.to_str().ok());
        let (scheme, token) = value.and_then(|v| v.split_once(' ')).ok_or_else(refused)?;
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
            return Err(refused());
        }
        let digest =
            sha256(token.as_bytes())
                .iter()
                .fold(String::with_capacity(64), |mut hex, byte| {
                    hex.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or_default());
                    hex.push(char::from_digit(u32::from(byte & 15), 16).unwrap_or_default());
                    hex
                });
        let now = OffsetDateTime::now_utc();
        let own = |client: &&ScimClient| {
            let same = constant_time_eq(client.token_sha256.as_bytes(), digest.as_bytes());
            same && client.realm == realm && now < client.expires_at
        };
        let client = self.clients.iter().find(own).ok_or_else(refused)?;
        if !client.scopes.contains(&scope) {
            let lacking = "the token lacks the scope";
            return Err(Refusal(StatusCode::FORBIDDEN, None, lacking));
        }
        let tx = begin_realm_tx(&self.pool, realm).await?;
        Ok(Call {
            client,
            inner: self,
            tx,
        })
    }
}

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

impl Call<'_> {
    fn store(&mut self) -> PgScimStore<'_> {
        PgScimStore::new(&mut self.tx, self.client.provider.as_str())
    }

    fn location(&self, kind: &str, id: Uuid) -> String {
        let (base, realm) = (&self.inner.base_url, &self.client.realm);
        format!("{base}/realms/{realm}/scim/v2/{kind}/{id}")
    }

    fn user(&self, user: &ScimUser) -> Value {
        json!({
            "schemas": [USER], "id": user.id, "externalId": user.external_id,
            "userName": user.external_id, "active": user.active,
            "meta": {
                "resourceType": "User", "created": rfc3339(user.created_at),
                "location": self.location("Users", user.id),
            },
        })
    }

    async fn group(&mut self, group: &ScimGroup) -> Result<Value, Refusal> {
        let members = self.store().group_members(group.id).await?;
        let members: Vec<Value> = members.iter().map(|id| json!({ "value": id })).collect();
        let mut body = json!({
            "schemas": [GROUP], "id": group.id, "displayName": group.display_name,
            "members": members,
            "meta": {
                "resourceType": "Group", "created": rfc3339(group.created_at),
                "lastModified": rfc3339(group.updated_at),
                "location": self.location("Groups", group.id),
            },
        });
        if let Some(external_id) = &group.external_id {
            body["externalId"] = json!(external_id);
        }
        Ok(body)
    }

    /// Records the change, commits, and answers `body` with its location if it is new.
    async fn done(
        mut self,
        event: Option<(&'static str, Option<Uuid>, Value)>,
        status: StatusCode,
        body: Option<Value>,
    ) -> Reply {
        if let Some((event_type, subject_sub, metadata)) = event {
            let actor = format!("scim:{}", self.client.provider);
            let event = NewAuditEvent {
                tenant_id: None,
                subject_sub,
                actor_sub: Some(&actor),
                auth_method: "scim_bearer",
                event_type,
                outcome: AuditOutcome::Allow,
                ip_country: None,
                metadata,
            };
            append_audit_event(&mut self.tx, &event).await?;
        }
        self.tx.commit().await?;
        let Some(body) = body else {
            return Ok((status, [(CACHE_CONTROL, "no-store")]).into_response());
        };
        let mut response = scim_json(status, &body);
        let location = body["meta"]["location"].as_str();
        if let (StatusCode::CREATED, Some(Ok(location))) =
            (status, location.map(HeaderValue::from_str))
        {
            response.headers_mut().insert(LOCATION, location);
        }
        Ok(response)
    }

    /// Makes the user active or not, if that is a change.
    async fn activate(mut self, id: Uuid, active: Option<bool>) -> Reply {
        let user = self.store().get_user(id).await?.ok_or(NOT_FOUND)?;
        let Some(active) = active.filter(|active| *active != user.active) else {
            let body = self.user(&user);
            return self.done(None, StatusCode::OK, Some(body)).await;
        };
        let user = self.store().set_user_active(id, active).await?;
        let event = if active {
            "scim.user_reactivated"
        } else {
            "scim.user_deprovisioned"
        };
        let body = self.user(&user);
        let event = (event, Some(id), json!({ "trigger": "provisioning" }));
        self.done(Some(event), StatusCode::OK, Some(body)).await
    }
}

/// `body` as a JSON object of the schema `schema`.
fn message(body: &[u8], schema: &str) -> Result<Map<String, Value>, Refusal> {
    let syntax = |detail| Refusal(StatusCode::BAD_REQUEST, Some("invalidSyntax"), detail);
    let body: Map<String, Value> =
        serde_json::from_slice(body).map_err(|_| syntax("the body is not a JSON object"))?;
    let schemas = body.get("schemas").and_then(Value::as_array);
    let named = schemas.is_some_and(|all| all.iter().any(|one| one == schema));
    named
        .then_some(body)
        .ok_or(syntax("schemas does not name the schema of the resource"))
}

/// Printable text of 1 to 256 characters.
fn text(value: &Value, detail: &'static str) -> Result<String, Refusal> {
    let text = value.as_str().filter(|text| {
        (1..=256).contains(&text.chars().count())
            && !text.trim().is_empty()
            && !text.chars().any(char::is_control)
    });
    text.map(str::to_owned).ok_or(invalid(detail))
}

fn external_id(body: &Map<String, Value>) -> Result<String, Refusal> {
    let needed = "externalId is required, and must be an opaque id and not an address";
    let id = text(body.get("externalId").unwrap_or(&Value::Null), needed)?;
    (!id.contains('@')).then_some(id).ok_or(invalid(needed))
}

/// `active`, which some clients send as text.
fn active(value: &Value) -> Result<bool, Refusal> {
    let text = value.as_str().map(str::to_ascii_lowercase);
    match (value.as_bool(), text.as_deref()) {
        (Some(active), _) => Ok(active),
        (None, Some("true")) => Ok(true),
        (None, Some("false")) => Ok(false),
        _ => Err(invalid("active is not a boolean")),
    }
}

/// `startIndex` and `count`, and the one comparison `filter` makes.
struct Listing {
    offset: u32,
    count: u32,
    filter: Option<(String, String)>,
}

impl Listing {
    fn of(query: Option<String>) -> Result<Self, Refusal> {
        let query = query.unwrap_or_default();
        let (mut start, mut count, mut filter) = (1, MAX_PAGE, None);
        for (name, value) in form_pairs(&query) {
            // RFC 7644 §3.4.2.4: less than the least is the least.
            let number = || value.parse::<i64>().map_err(|_| invalid("not a number"));
            match name.as_str() {
                "startIndex" => start = u32::try_from(number()?.max(1)).unwrap_or(u32::MAX),
                "count" => {
                    count = u32::try_from(number()?.max(0)).unwrap_or(MAX_PAGE);
                }
                "filter" => filter = Some(comparison(&value)?),
                _ => {}
            }
        }
        Ok(Self {
            offset: start - 1,
            count: count.min(MAX_PAGE),
            filter,
        })
    }

    fn page(&self, total: i64, resources: &[Value]) -> Response {
        let body = json!({
            "schemas": [LIST], "totalResults": total, "startIndex": self.offset + 1,
            "itemsPerPage": resources.len(), "Resources": resources,
        });
        scim_json(StatusCode::OK, &body)
    }
}

fn form_pairs(query: &str) -> Vec<(String, String)> {
    let url = webauthn_rs::prelude::Url::parse(&format!("scim:?{query}"));
    let owned = |url: webauthn_rs::prelude::Url| url.query_pairs().into_owned().collect();
    url.map(owned).unwrap_or_default()
}

/// `attribute eq "value"`, all of RFC 7644 §3.4.2.2 that is served.
fn comparison(filter: &str) -> Result<(String, String), Refusal> {
    let parsed = || {
        let (attribute, rest) = filter.trim().split_once(' ')?;
        let (operator, value) = rest.trim_start().split_once(' ')?;
        let value: String = serde_json::from_str(value.trim()).ok()?;
        let eq = operator.eq_ignore_ascii_case("eq");
        eq.then(|| (attribute.to_ascii_lowercase(), value))
    };
    let unsupported = "only `attribute eq \"value\"` is supported";
    let refused = Refusal(StatusCode::BAD_REQUEST, Some("invalidFilter"), unsupported);
    parsed().ok_or(refused)
}

fn unfilterable() -> Refusal {
    let detail = "the resources cannot be filtered by this attribute";
    Refusal(StatusCode::BAD_REQUEST, Some("invalidFilter"), detail)
}

type Resource = Path<(String, String)>;

fn resource_id(id: &str) -> Result<Uuid, Refusal> {
    Uuid::try_parse(id).map_err(|_| NOT_FOUND)
}

async fn list_users(
    State(state): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Reply {
    let mut call = state.allow(&realm, &headers, ScimScope::Read).await?;
    let listing = Listing::of(query)?;
    let (mut id, mut external) = (None, None);
    match &listing.filter {
        None => {}
        Some((name, value)) if name == "externalid" || name == "username" => {
            external = Some(value.as_str());
        }
        Some((name, value)) if name == "id" => match Uuid::try_parse(value) {
            Ok(value) => id = Some(value),
            Err(_) => return Ok(listing.page(0, &[])),
        },
        Some(_) => return Err(unfilterable()),
    }
    let total = call.store().count_users(id, external).await?;
    let (offset, count) = (listing.offset, listing.count);
    let users = call.store().list_users(id, external, offset, count).await?;
    let users: Vec<Value> = users.iter().map(|user| call.user(user)).collect();
    Ok(listing.page(total, &users))
}

async fn create_user(
    State(state): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let mut call = state.allow(&realm, &headers, ScimScope::Write).await?;
    let body = message(&body, USER)?;
    let external_id = external_id(&body)?;
    let wanted = body.get("active").map_or(Ok(true), active)?;
    let new = NewScimUser {
        external_id: &external_id,
        home_region: &call.client.home_region,
        declared_country: &call.client.declared_country,
    };
    let mut user = call.store().create_user(new).await?;
    if !wanted {
        user = call.store().set_user_active(user.id, false).await?;
    }
    let event = (
        "scim.user_created",
        Some(user.id),
        json!({ "active": user.active }),
    );
    let body = call.user(&user);
    call.done(Some(event), StatusCode::CREATED, Some(body))
        .await
}

async fn read_user(State(state): St, Path((realm, id)): Resource, headers: HeaderMap) -> Reply {
    let mut call = state.allow(&realm, &headers, ScimScope::Read).await?;
    let user = call.store().get_user(resource_id(&id)?).await?;
    Ok(scim_json(
        StatusCode::OK,
        &call.user(&user.ok_or(NOT_FOUND)?),
    ))
}

/// `externalId` is what the user is found by at the provider, and stays.
async fn same_external_id(call: &mut Call<'_>, id: Uuid, value: &Value) -> Result<(), Refusal> {
    let user = call.store().get_user(id).await?.ok_or(NOT_FOUND)?;
    let fixed = "externalId cannot be changed";
    let refused = Refusal(StatusCode::BAD_REQUEST, Some("mutability"), fixed);
    (value == &user.external_id).then_some(()).ok_or(refused)
}

async fn replace_user(
    State(state): St,
    Path((realm, id)): Resource,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let mut call = state.allow(&realm, &headers, ScimScope::Write).await?;
    let (id, body) = (resource_id(&id)?, message(&body, USER)?);
    let external_id = json!(external_id(&body)?);
    same_external_id(&mut call, id, &external_id).await?;
    // Left out is not "deactivate": that has to be said.
    let wanted = body.get("active").map(active).transpose()?;
    call.activate(id, wanted).await
}

/// One operation of a `PATCH`: its lower-case `op`, its `path` and its `value`.
struct Operation {
    op: String,
    path: Option<String>,
    value: Value,
}

fn operations(body: &[u8]) -> Result<Vec<Operation>, Refusal> {
    let syntax = Refusal(
        StatusCode::BAD_REQUEST,
        Some("invalidSyntax"),
        "Operations is not a list of add, replace and remove",
    );
    let mut body = message(body, PATCH)?;
    let mut parsed = || {
        let all = body.remove("Operations")?;
        let Value::Array(all) = all else { return None };
        let one = |operation: Value| {
            let Value::Object(mut operation) = operation else {
                return None;
            };
            let op = operation.remove("op")?.as_str()?.to_ascii_lowercase();
            let path = match operation.remove("path") {
                None | Some(Value::Null) => None,
                Some(path) => Some(path.as_str()?.to_owned()),
            };
            let known = ["add", "replace", "remove"].contains(&op.as_str());
            // Only a removal names nothing but a path, and it has to name one.
            let whole = op != "remove" || path.is_some();
            let value = operation.remove("value").unwrap_or_default();
            (known && whole).then_some(Operation { op, path, value })
        };
        let all: Option<Vec<Operation>> = all.into_iter().map(one).collect();
        all.filter(|all| !all.is_empty())
    };
    parsed().ok_or(syntax)
}

/// The attributes `operation` sets, by lower-case name.
fn assigned(operation: &Operation) -> Result<Vec<(String, &Value)>, Refusal> {
    let lower = |name: &str| name.to_ascii_lowercase();
    match (&operation.path, &operation.value) {
        (Some(path), value) => Ok(vec![(lower(path), value)]),
        (None, Value::Object(all)) => Ok(all.iter().map(|(k, v)| (lower(k), v)).collect()),
        (None, _) => Err(invalid("an operation without a path needs an object")),
    }
}

async fn patch_user(
    State(state): St,
    Path((realm, id)): Resource,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let mut call = state.allow(&realm, &headers, ScimScope::Write).await?;
    let id = resource_id(&id)?;
    let mut wanted = None;
    for operation in operations(&body)? {
        for (name, value) in assigned(&operation)? {
            match name.as_str() {
                "active" if operation.op == "remove" => {
                    return Err(invalid("active cannot be removed"));
                }
                "active" => wanted = Some(active(value)?),
                "externalid" => same_external_id(&mut call, id, value).await?,
                // An attribute this server does not keep.
                _ => {}
            }
        }
    }
    call.activate(id, wanted).await
}

async fn delete_user(State(state): St, Path((realm, id)): Resource, headers: HeaderMap) -> Reply {
    let call = state.allow(&realm, &headers, ScimScope::Write).await?;
    let done = call.activate(resource_id(&id)?, Some(false)).await?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    let no_store = done.headers().get(CACHE_CONTROL).cloned();
    response
        .headers_mut()
        .extend(no_store.map(|value| (CACHE_CONTROL, value)));
    Ok(response)
}

async fn list_groups(
    State(state): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Reply {
    let mut call = state.allow(&realm, &headers, ScimScope::Read).await?;
    let listing = Listing::of(query)?;
    let (mut name, mut external) = (None, None);
    match &listing.filter {
        None => {}
        Some((by, value)) if by == "displayname" => name = Some(value.as_str()),
        Some((by, value)) if by == "externalid" => external = Some(value.as_str()),
        Some(_) => return Err(unfilterable()),
    }
    let (offset, count) = (listing.offset, listing.count);
    let mut store = call.store();
    let (groups, total) = store.find_groups(name, external, offset, count).await?;
    let mut page = Vec::with_capacity(groups.len());
    for group in &groups {
        page.push(call.group(group).await?);
    }
    Ok(listing.page(total, &page))
}

/// The ids in a list of `{"value": "<id>"}`.
fn member_ids(value: &Value) -> Result<Vec<Uuid>, Refusal> {
    let malformed = invalid("members is not a list of user ids");
    let all = match value {
        Value::Array(all) => all.as_slice(),
        one @ Value::Object(_) => std::slice::from_ref(one),
        _ => return Err(malformed),
    };
    let id = |member: &Value| Uuid::try_parse(member["value"].as_str()?).ok();
    let ids: Option<Vec<Uuid>> = all.iter().map(id).collect();
    ids.filter(|ids| ids.len() <= MAX_MEMBERS).ok_or(malformed)
}

/// [`member_ids`], each of a user of the client. Who only leaves a group may be anybody.
async fn members(call: &mut Call<'_>, value: &Value) -> Result<Vec<Uuid>, Refusal> {
    let ids = member_ids(value)?;
    let own = call.store().has_users(&ids).await?;
    own.then_some(ids)
        .ok_or(invalid("a member is not a user of this client"))
}

/// The live group `id`.
async fn live_group(call: &mut Call<'_>, id: &str) -> Result<ScimGroup, Refusal> {
    let group = call.store().get_group(resource_id(id)?).await?;
    group.filter(|group| group.active).ok_or(NOT_FOUND)
}

/// [`live_group`], for a change: nobody else changes it until this request is through, so
/// what is written back is made of what is true now.
async fn locked_group(call: &mut Call<'_>, id: &str) -> Result<ScimGroup, Refusal> {
    let group = call.store().lock_group_row(resource_id(id)?).await?;
    group.filter(|group| group.active).ok_or(NOT_FOUND)
}

/// `displayName` and `externalId` of a group.
fn group_names(body: &Map<String, Value>) -> Result<(String, Option<String>), Refusal> {
    let needed = "displayName is required";
    let name = text(body.get("displayName").unwrap_or(&Value::Null), needed)?;
    let external = body.get("externalId").filter(|value| !value.is_null());
    let external = external.map(|value| text(value, "externalId is not text"));
    Ok((name, external.transpose()?))
}

/// Answers a group after a change with what is now true of it.
async fn changed_group(
    mut call: Call<'_>,
    id: Uuid,
    event: &'static str,
    status: StatusCode,
) -> Reply {
    let group = call.store().get_group(id).await?.ok_or(NOT_FOUND)?;
    let body = call.group(&group).await?;
    let members = body["members"].as_array().map_or(0, Vec::len);
    let event = (event, None, json!({ "group_id": id, "members": members }));
    call.done(Some(event), status, Some(body)).await
}

async fn create_group(
    State(state): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let mut call = state.allow(&realm, &headers, ScimScope::Write).await?;
    let body = message(&body, GROUP)?;
    let (name, external) = group_names(&body)?;
    let ids = members(&mut call, body.get("members").unwrap_or(&json!([]))).await?;
    let mut store = call.store();
    let id = store.create_group(&name, external.as_deref()).await?.id;
    call.store().add_group_members(id, &ids).await?;
    changed_group(call, id, "scim.group_created", StatusCode::CREATED).await
}

async fn read_group(State(state): St, Path((realm, id)): Resource, headers: HeaderMap) -> Reply {
    let mut call = state.allow(&realm, &headers, ScimScope::Read).await?;
    let group = live_group(&mut call, &id).await?;
    Ok(scim_json(StatusCode::OK, &call.group(&group).await?))
}

async fn replace_group(
    State(state): St,
    Path((realm, id)): Resource,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let mut call = state.allow(&realm, &headers, ScimScope::Write).await?;
    let (body, id) = (
        message(&body, GROUP)?,
        locked_group(&mut call, &id).await?.id,
    );
    let (name, external) = group_names(&body)?;
    let ids = members(&mut call, body.get("members").unwrap_or(&json!([]))).await?;
    call.store()
        .update_group(id, &name, external.as_deref())
        .await?;
    call.store().sync_group_members(id, &ids).await?;
    changed_group(call, id, "scim.group_updated", StatusCode::OK).await
}

/// The user in `members[value eq "<id>"]`.
fn one_member(path: &str) -> Option<Value> {
    let filter = path.strip_prefix("members[")?.strip_suffix(']')?;
    let (attribute, id) = comparison(filter).ok()?;
    (attribute == "value").then(|| json!([{ "value": id }]))
}

async fn patch_group(
    State(state): St,
    Path((realm, id)): Resource,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let mut call = state.allow(&realm, &headers, ScimScope::Write).await?;
    let operations = operations(&body)?;
    let group = locked_group(&mut call, &id).await?;
    let id = group.id;
    let (mut name, mut external) = (group.display_name, group.external_id);
    for operation in operations {
        if let Some(member) = operation.path.as_deref().and_then(one_member) {
            if operation.op != "remove" {
                return Err(invalid("a member can only be removed by a filter"));
            }
            let ids = member_ids(&member)?;
            call.store().remove_group_members(id, &ids).await?;
            continue;
        }
        let removes = operation.op == "remove";
        for (attribute, value) in assigned(&operation)? {
            match attribute.as_str() {
                // Without a value: all of them.
                "members" if removes && value.is_null() => {
                    call.store().sync_group_members(id, &[]).await?;
                }
                "members" if removes => {
                    let ids = member_ids(value)?;
                    call.store().remove_group_members(id, &ids).await?;
                }
                "members" => {
                    let ids = members(&mut call, value).await?;
                    if operation.op == "add" {
                        call.store().add_group_members(id, &ids).await?;
                    } else {
                        call.store().sync_group_members(id, &ids).await?;
                    }
                }
                "externalid" if removes => external = None,
                "externalid" => external = Some(text(value, "externalId is not text")?),
                "displayname" if !removes => name = text(value, "displayName is not text")?,
                "id" | "schemas" => {}
                _ => {
                    let detail = "the attribute cannot be changed";
                    let kind = Some("invalidPath");
                    return Err(Refusal(StatusCode::BAD_REQUEST, kind, detail));
                }
            }
        }
    }
    call.store()
        .update_group(id, &name, external.as_deref())
        .await?;
    changed_group(call, id, "scim.group_updated", StatusCode::OK).await
}

async fn delete_group(State(state): St, Path((realm, id)): Resource, headers: HeaderMap) -> Reply {
    let mut call = state.allow(&realm, &headers, ScimScope::Write).await?;
    let id = locked_group(&mut call, &id).await?.id;
    call.store().deactivate_group(id).await?;
    let event = ("scim.group_deleted", None, json!({ "group_id": id }));
    call.done(Some(event), StatusCode::NO_CONTENT, None).await
}

/// The routes for `clients`, on `pool` connected as `rustsso_app`. `base_url` is the public
/// origin of the server.
pub fn build_scim_router(clients: Vec<ScimClient>, base_url: &str, pool: PgPool) -> Router {
    let (base, one) = ("/realms/{realm}/scim/v2", "/{id}");
    let user = get(read_user).put(replace_user).patch(patch_user);
    let group = get(read_group).put(replace_group).patch(patch_group);
    Router::new()
        .route(&format!("{base}/Users"), get(list_users).post(create_user))
        .route(&format!("{base}/Users{one}"), user.delete(delete_user))
        .route(
            &format!("{base}/Groups"),
            get(list_groups).post(create_group),
        )
        .route(&format!("{base}/Groups{one}"), group.delete(delete_group))
        .with_state(Arc::new(Inner {
            clients,
            base_url: base_url.to_owned(),
            pool,
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filter_is_one_equality() {
        let parsed = |text| comparison(text).ok();
        let expected = Some(("externalid".to_owned(), "a \"b\"".to_owned()));
        assert_eq!(parsed(r#"externalId Eq "a \"b\"""#), expected);
        for other in [
            "",
            "externalId",
            r#"externalId co "a""#,
            r#"externalId eq "a" or id eq "b""#,
            "externalId eq a",
        ] {
            assert_eq!(parsed(other), None, "{other}");
        }
        let member = one_member(r#"members[value eq "x"]"#);
        assert_eq!(member, Some(json!([{ "value": "x" }])));
        assert_eq!(one_member("members"), None);
    }

    #[test]
    fn pages_are_bounded_whatever_is_asked_for() {
        let of = |query: &str| Listing::of(Some(query.to_owned()));
        let page = |query| of(query).map(|page| (page.offset, page.count)).unwrap();
        assert_eq!(page(""), (0, MAX_PAGE));
        assert_eq!(page("startIndex=0&count=-3"), (0, 0));
        assert_eq!(page("startIndex=11&count=5"), (10, 5));
        assert_eq!(
            page("startIndex=99999999999&count=100000"),
            (u32::MAX - 1, MAX_PAGE)
        );
        assert!(of("count=many").is_err());
    }
}
