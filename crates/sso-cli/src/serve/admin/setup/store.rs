//! The realms and clients in the database as the documents they were written from, and the
//! one transaction that writes another.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Map, Value, json};
use sqlx::{FromRow, PgConnection};
use sso_policy::model::{AppConfig, RealmConfig, SCHEMA_VERSION};
use sso_policy::{Change, ChangeAction, ConfigBundle, ResourceKey, ResourceKind};
use sso_storage::{AuditOutcome, NewAuditEvent, append_audit_event};
use time::OffsetDateTime;
use uuid::Uuid;

use super::super::auth::{AdminError, AdminPrincipal};
use super::super::mutate::{self, NOT_FOUND, Refusal, conflict};
use super::super::{AdminState, mutate::audit};
use super::{PERMISSION_CLIENTS_MANAGE, PERMISSION_REALMS_MANAGE, StatusCode, rules, violations};
use crate::gitops::{self, GitopsError};

/// The `pg_advisory_xact_lock` key `sso_mcp::HitlGateService` serialises executions with,
/// so that each change starts from the snapshot the one before it left.
const APPLY_LOCK_KEY: i64 = 0x7273_736f_2d63_6667;

/// A realm as `realms/*.yaml` declares it: every field has a column.
const REALM: &str = "SELECT kind, jsonb_build_object('schema_version', $2::int, \
         'realm_id', realm_id, 'kind', kind, 'mfa_policy', mfa_policy, \
         'session_idle_sec', session_idle_sec, 'prevent_email_merge', prevent_email_merge, \
         'allow_self_recovery', allow_self_recovery, \
         'impersonation_max_sec', impersonation_max_sec, 'sms_daily_cap', sms_daily_cap) \
     FROM realms WHERE realm_id = $1";

/// The clients of the realm of the transaction. `live` has the columns its declaration
/// decides, spelled as [`columns`] spells them.
const CLIENTS: &str = "SELECT client_id, config_sha256, updated_at, \
         jsonb_build_object('tier', tier, 'audience', audience, \
         'redirect_uris', redirect_uris, 'backchannel_logout_uri', backchannel_logout_uri, \
         'allowed_scopes', allowed_scopes, 'allowed_exchange_auds', allowed_exchange_auds, \
         'pairwise_sector', pairwise_sector, 'region_policy', region_policy_json, \
         'auth_methods', auth_methods, 'verification_requirements', verification_rules, \
         'access_token_ttl_sec', access_ttl_sec) AS live \
     FROM clients WHERE realm_id = app_realm_id()";

/// The fields of a client that have no column: only the snapshot of an apply has them.
const NO_COLUMN: [&str; 7] = [
    "oidc.pkce_required",
    "oidc.pkce_method",
    "oidc.refresh_token_rotation",
    "oidc.consent_required",
    "oidc.token_exchange.require_actor_claim",
    "authz",
    "legacy_migration",
];
/// Those that cannot be told from the columns of a client that may exchange no token.
const NO_EXCHANGE: [&str; 2] = [
    "oidc.token_exchange.enabled",
    "oidc.token_exchange.allowed_target_audiences",
];

/// A document of the configuration this API writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Document {
    Realm(RealmConfig),
    Client(Box<AppConfig>),
}

impl Document {
    pub(super) fn key(&self) -> ResourceKey {
        match self {
            Self::Realm(realm) => ResourceKey::new(ResourceKind::Realm, &realm.realm_id),
            Self::Client(app) => ResourceKey::new(ResourceKind::App, &app.app_id),
        }
    }

    /// The realm it is, or is in.
    pub(super) fn realm(&self) -> &str {
        match self {
            Self::Realm(realm) => &realm.realm_id,
            Self::Client(app) => &app.realm,
        }
    }

    pub(super) fn permission(&self) -> &'static str {
        match self {
            Self::Realm(_) => PERMISSION_REALMS_MANAGE,
            Self::Client(_) => PERMISSION_CLIENTS_MANAGE,
        }
    }

    pub(super) fn json(&self) -> Value {
        match self {
            Self::Realm(realm) => json!(realm),
            Self::Client(app) => json!(app),
        }
    }

    pub(super) fn yaml(&self) -> Result<String, serde_yaml_ng::Error> {
        match self {
            Self::Realm(realm) => serde_yaml_ng::to_string(realm),
            Self::Client(app) => serde_yaml_ng::to_string(app),
        }
    }

    /// Its fingerprint, as a plan computes it.
    pub(super) fn sha256(&self) -> Result<String, AdminError> {
        let mut bundle = ConfigBundle::default();
        match self.clone() {
            Self::Realm(realm) => {
                bundle.realms.insert(realm.realm_id.clone(), realm);
            }
            Self::Client(app) => {
                bundle.apps.insert(app.app_id.clone(), *app);
            }
        }
        let all = bundle.fingerprints().ok();
        let sha256 = all.and_then(|all| all.into_values().next());
        sha256.ok_or(AdminError::Unavailable)
    }
}

/// How what is in the database compares with the latest applied snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Source {
    /// It is what was applied.
    Applied,
    /// Nothing of it was: somebody wrote the row by hand.
    Unmanaged,
    /// Something else was applied.
    Drifted,
}

/// What is in the database.
pub(super) struct Current {
    pub document: Document,
    pub sha256: String,
    pub source: Source,
    /// The fields of `document` that are defaults because nothing says what they are.
    pub assumed: Vec<&'static str>,
    /// `None` for a realm.
    pub updated_at: Option<OffsetDateTime>,
}

#[derive(FromRow)]
struct ClientRow {
    client_id: String,
    config_sha256: String,
    updated_at: OffsetDateTime,
    live: Value,
}

/// The target audiences `app` may exchange a token for: none unless exchange is enabled.
fn exchange_auds(app: &AppConfig) -> BTreeSet<String> {
    let exchange = &app.oidc.token_exchange;
    let allowed = exchange
        .enabled
        .then_some(&exchange.allowed_target_audiences);
    allowed.cloned().unwrap_or_default()
}

/// `live` of [`CLIENTS`] as writing `app` leaves it. [`sso_mcp::PgChangeApplier`] compares
/// the same columns before it changes a client.
fn columns(app: &AppConfig) -> Value {
    json!({
        "tier": app.tier, "audience": app.oidc.audience,
        "redirect_uris": app.oidc.redirect_uris,
        "backchannel_logout_uri": app.oidc.backchannel_logout_uri,
        "allowed_scopes": app.oidc.allowed_scopes,
        "allowed_exchange_auds": exchange_auds(app),
        "pairwise_sector": app.oidc.pairwise_sector, "region_policy": app.region_policy,
        "auth_methods": app.auth_methods,
        "verification_requirements": app.verification_requirements,
        "access_token_ttl_sec": app.oidc.access_token_ttl_sec,
    })
}

impl ClientRow {
    /// The declaration the columns make in `realm`, with defaults where there is no column,
    /// and which fields those are. `None` if it is none.
    fn declared(&self, realm: &str) -> Option<(AppConfig, Vec<&'static str>)> {
        let live = &self.live;
        let exchanges = !live["allowed_exchange_auds"].as_array()?.is_empty();
        let declared = json!({
            "schema_version": SCHEMA_VERSION, "app_id": self.client_id, "realm": realm,
            "tier": live["tier"], "region_policy": live["region_policy"],
            "auth_methods": live["auth_methods"],
            "verification_requirements": live["verification_requirements"],
            "oidc": {
                "pkce_required": true, "pkce_method": "S256", "refresh_token_rotation": true,
                "audience": live["audience"],
                "access_token_ttl_sec": live["access_token_ttl_sec"],
                "redirect_uris": live["redirect_uris"],
                "backchannel_logout_uri": live["backchannel_logout_uri"],
                "allowed_scopes": live["allowed_scopes"],
                "token_exchange": {
                    "enabled": exchanges,
                    "allowed_target_audiences": live["allowed_exchange_auds"],
                },
                "pairwise_sector": live["pairwise_sector"],
            },
        });
        let mut assumed = NO_COLUMN.to_vec();
        assumed.extend(NO_EXCHANGE.into_iter().filter(|_| !exchanges));
        assumed.sort_unstable();
        Some((serde_json::from_value(declared).ok()?, assumed))
    }
}

/// The latest applied snapshot; empty before the first apply.
#[derive(Default)]
struct Applied {
    fingerprints: BTreeMap<ResourceKey, String>,
    /// The declaration of every client that was applied, and the realm of each.
    apps: Map<String, Value>,
    app_realms: Map<String, Value>,
}

impl Applied {
    async fn read(conn: &mut PgConnection) -> Result<Self, Refusal> {
        let unreadable = || conflict("applied_state_unreadable");
        let latest = gitops::latest_applied(conn).await;
        let latest = latest.map_err(|err| match err {
            GitopsError::Database => AdminError::Unavailable.into(),
            _ => unreadable(),
        })?;
        let Some((applied, mut summary)) = latest else {
            return Ok(Self::default());
        };
        // A snapshot of before these two were recorded has neither.
        let mut recorded = |name| match summary.get_mut(name).map(Value::take) {
            None => Ok(Map::new()),
            Some(Value::Object(recorded)) => Ok(recorded),
            Some(_) => Err(unreadable()),
        };
        Ok(Self {
            fingerprints: applied.fingerprints,
            apps: recorded("apps")?,
            app_realms: recorded("app_realms")?,
        })
    }

    fn realm(&self, live: &RealmConfig) -> Result<Current, Refusal> {
        let document = Document::Realm(live.clone());
        let sha256 = document.sha256()?;
        let source = match self.fingerprints.get(&document.key()) {
            None => Source::Unmanaged,
            Some(applied) if *applied == sha256 => Source::Applied,
            Some(_) => Source::Drifted,
        };
        Ok(Current {
            document,
            sha256,
            source,
            assumed: Vec::new(),
            updated_at: None,
        })
    }

    /// The client of `row`, which is in `realm`. It is the one that was applied only if the
    /// declaration of the snapshot has the fingerprint of the snapshot and of the row, and
    /// puts in every column what is there.
    fn client(&self, row: &ClientRow, realm: &str) -> Result<Current, Refusal> {
        let current = |app: AppConfig, source, assumed| {
            let document = Document::Client(Box::new(app));
            let sha256 = document.sha256()?;
            Ok::<_, Refusal>(Current {
                document,
                sha256,
                source,
                assumed,
                updated_at: Some(row.updated_at),
            })
        };
        let key = ResourceKey::new(ResourceKind::App, &row.client_id);
        let applied = self.fingerprints.get(&key);
        let vouched = applied.filter(|applied| **applied == row.config_sha256);
        if let Some(applied) = vouched {
            let recorded = self.apps.get(&row.client_id).cloned();
            let recorded = recorded.and_then(|app| serde_json::from_value::<AppConfig>(app).ok());
            let recorded = recorded.filter(|app| app.realm == realm && columns(app) == row.live);
            // Of a snapshot without it, the columns may still make the very same declaration.
            let declared = || row.declared(realm).map(|(app, _)| app);
            if let Some(app) = recorded.or_else(declared) {
                let current = current(app, Source::Applied, Vec::new())?;
                if current.sha256 == *applied {
                    return Ok(current);
                }
            }
        }
        let (app, assumed) = row
            .declared(realm)
            .ok_or_else(|| conflict("config_unreadable"))?;
        let source = if applied.is_some() {
            Source::Drifted
        } else {
            Source::Unmanaged
        };
        current(app, source, assumed)
    }

    /// Records a snapshot with `wanted` in it, and with `parent` if that is not yet: the
    /// realm of a client, whose row a plan would otherwise want to create.
    async fn record(
        mut self,
        conn: &mut PgConnection,
        principal: &AdminPrincipal,
        parent: Option<&RealmConfig>,
        change: &Change,
        wanted: &Document,
    ) -> Result<Uuid, Refusal> {
        if let Some(parent) = parent {
            let parent = Document::Realm(parent.clone());
            let sha256 = parent.sha256()?;
            self.fingerprints.entry(parent.key()).or_insert(sha256);
        }
        let after = change.after_sha256.clone().unwrap_or_default();
        self.fingerprints.insert(change.resource.clone(), after);
        if let Document::Client(app) = wanted {
            self.apps.insert(app.app_id.clone(), wanted.json());
            let realm = Value::from(app.realm.as_str());
            self.app_realms.insert(app.app_id.clone(), realm);
        }
        let fingerprints = self.fingerprints.iter();
        let fingerprints: Map<String, Value> = fingerprints
            .map(|(key, sha256)| (key.to_string(), Value::from(sha256.as_str())))
            .collect();
        let summary = json!({
            "origin": "admin_console",
            "changes": [change],
            "approved_by_subs": [],
            "fingerprints": fingerprints,
            "app_realms": self.app_realms,
            "apps": self.apps,
        });
        let snapshot_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO reconcile_snapshots \
                 (snapshot_id, source_ref, config_sha256, status, summary, applied_by, applied_at) \
             VALUES ($1, 'admin-console', $2, 'applied', $3, $4, clock_timestamp())",
        )
        .bind(snapshot_id)
        .bind(gitops::bundle_sha256(&self.fingerprints))
        .bind(summary)
        .bind(format!("sub:{}", principal.sub))
        .execute(conn)
        .await?;
        Ok(snapshot_id)
    }
}

/// The realm of the following statements under row-level security, until the transaction ends.
pub(super) async fn enter_realm(conn: &mut PgConnection, realm: &str) -> Result<(), AdminError> {
    sqlx::query("SELECT set_config('app.realm_id', $1, true)")
        .bind(realm)
        .execute(conn)
        .await?;
    Ok(())
}

/// The realm `id`, held as it is until the transaction ends if `lock`.
///
/// # Errors
///
/// 403 `realm_protected` for a realm of operators, 409 `config_unreadable` for a row that is
/// no declaration.
pub(super) async fn realm_row(
    conn: &mut PgConnection,
    principal: &AdminPrincipal,
    id: &str,
    lock: bool,
) -> Result<Option<RealmConfig>, Refusal> {
    const PROTECTED: Refusal = Refusal::Other(StatusCode::FORBIDDEN, "realm_protected");
    if id == "admin" || id == principal.realm {
        return Err(PROTECTED);
    }
    let lock = if lock { " FOR NO KEY UPDATE" } else { "" };
    let row = sqlx::AssertSqlSafe(format!("{REALM}{lock}"));
    let row = sqlx::query_as(row).bind(id);
    let row = row.bind(i32::try_from(SCHEMA_VERSION).unwrap_or(i32::MAX));
    let row: Option<(String, Value)> = row.fetch_optional(conn).await?;
    let Some((kind, realm)) = row else {
        return Ok(None);
    };
    if kind != "ecosystem" {
        return Err(PROTECTED);
    }
    let realm = serde_json::from_value(realm);
    realm.map(Some).map_err(|_| conflict("config_unreadable"))
}

/// A realm, its clients and what was applied, all of one moment.
pub(super) struct Setting {
    id: String,
    /// `None` if there is no such realm.
    pub realm: Option<RealmConfig>,
    clients: Vec<ClientRow>,
    applied: Applied,
}

impl Setting {
    /// The realm `id`, read by a transaction that waits for a change that is being made. The
    /// transaction is in that realm afterwards.
    ///
    /// # Errors
    ///
    /// Those of [`realm_row`], and 409 `applied_state_unreadable`.
    pub(super) async fn read(
        conn: &mut PgConnection,
        principal: &AdminPrincipal,
        id: &str,
    ) -> Result<Self, Refusal> {
        // Its statements would otherwise see the row of one moment and the snapshot of
        // another, and take that for drift.
        sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
            .bind(APPLY_LOCK_KEY)
            .execute(&mut *conn)
            .await?;
        Self::of(conn, principal, id, None).await
    }

    /// With `lock`, the row of the realm stays locked, and that of the client it names.
    async fn of(
        conn: &mut PgConnection,
        principal: &AdminPrincipal,
        id: &str,
        lock: Option<&Document>,
    ) -> Result<Self, Refusal> {
        let realm = realm_row(conn, principal, id, lock.is_some()).await?;
        let applied = Applied::read(conn).await?;
        enter_realm(conn, id).await?;
        if let Some(Document::Client(app)) = lock {
            let row = "SELECT FROM clients WHERE realm_id = app_realm_id() AND client_id = $1 \
                       FOR UPDATE";
            let row = sqlx::query(row).bind(&app.app_id);
            row.execute(&mut *conn).await?;
        }
        let clients = sqlx::query_as(CLIENTS).fetch_all(conn).await?;
        Ok(Self {
            id: id.to_owned(),
            realm,
            clients,
            applied,
        })
    }

    pub(super) fn current_realm(&self) -> Result<Option<Current>, Refusal> {
        let realm = self.realm.as_ref();
        realm.map(|realm| self.applied.realm(realm)).transpose()
    }

    pub(super) fn current_client(&self, id: &str) -> Result<Option<Current>, Refusal> {
        let row = self.clients.iter().find(|row| row.client_id == id);
        row.map(|row| self.applied.client(row, &self.id))
            .transpose()
    }

    /// What is there of the resource `wanted` declares.
    pub(super) fn current(&self, wanted: &Document) -> Result<Option<Current>, Refusal> {
        match wanted {
            Document::Realm(_) => self.current_realm(),
            Document::Client(app) => self.current_client(&app.app_id),
        }
    }

    /// The realm and every client of it as a configuration of their own.
    ///
    /// # Errors
    ///
    /// 409 `config_unreadable` if one of the clients is no declaration.
    pub(super) fn bundle(&self) -> Result<ConfigBundle, Refusal> {
        let mut bundle = ConfigBundle::default();
        let realm = self.realm.iter().cloned();
        bundle
            .realms
            .extend(realm.map(|realm| (realm.realm_id.clone(), realm)));
        for row in &self.clients {
            if let Document::Client(app) = self.applied.client(row, &self.id)?.document {
                bundle.apps.insert(app.app_id.clone(), *app);
            }
        }
        Ok(bundle)
    }

    /// Whether the snapshot has a resource that `wanted` would create in this realm: its row
    /// was deleted by hand. A client that was applied to another realm is not one.
    fn lost(&self, wanted: &Document) -> bool {
        let known = self.applied.fingerprints.contains_key(&wanted.key());
        let here = match wanted {
            Document::Realm(_) => true,
            Document::Client(app) => {
                let realm = self.applied.app_realms.get(&app.app_id);
                realm.and_then(Value::as_str) == Some(app.realm.as_str())
            }
        };
        known && here
    }
}

/// What came of a request to write.
pub(super) struct Saved {
    pub current: Current,
    pub result: &'static str,
    /// `None` if nothing was written.
    pub snapshot_id: Option<Uuid>,
}

/// Writes `wanted`: anew without `expected`, and otherwise over the document with that
/// fingerprint. If it is there already, nothing is written and that is no error.
///
/// Everything happens in one transaction of the configuration-apply role that holds the lock
/// every apply takes, and the operator is judged once it does. Dropped anywhere before its
/// commit, it leaves nothing.
pub(super) async fn save(
    state: &AdminState,
    principal: &AdminPrincipal,
    wanted: Document,
    expected: Option<&str>,
) -> Result<Saved, Refusal> {
    let pool = state.apply_pool.as_ref();
    let pool = pool.ok_or_else(|| conflict("direct_setup_disabled"))?;
    let mut tx = mutate::begin(pool, &principal.realm).await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(APPLY_LOCK_KEY)
        .execute(&mut *tx)
        .await?;
    mutate::judge(&mut tx, principal, wanted.permission()).await?;
    // SEC-24: only a person changes the configuration, whatever a machine was granted.
    let machine: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM nhi_principals \
                        WHERE realm_id = app_realm_id() AND nhi_id = $1)",
    )
    .bind(principal.sub)
    .fetch_one(&mut *tx)
    .await?;
    if machine {
        return Err(AdminError::Forbidden.into());
    }

    let now = Setting::of(&mut tx, principal, wanted.realm(), Some(&wanted)).await?;
    if now.realm.is_none() && matches!(wanted, Document::Client(_)) {
        return Err(NOT_FOUND);
    }
    let before = now.current(&wanted)?;
    if let Some(before) = before {
        let same = before.document == wanted;
        if expected.is_none() && !same {
            return Err(conflict(match wanted {
                Document::Realm(_) => "realm_exists",
                Document::Client(_) => "client_id_taken",
            }));
        }
        if before.source == Source::Drifted {
            return Err(conflict("config_drifted"));
        }
        if same {
            return Ok(Saved {
                current: before,
                result: "unchanged",
                snapshot_id: None,
            });
        }
        if expected != Some(before.sha256.as_str()) {
            return Err(conflict("config_changed"));
        }
        permitted(state, &now, &wanted, Some(&before.document))?;
        return write(state, principal, tx, now, wanted, Some(before)).await;
    }
    if expected.is_some() {
        return Err(NOT_FOUND);
    }
    if now.lost(&wanted) {
        return Err(conflict("config_drifted"));
    }
    permitted(state, &now, &wanted, None)?;
    write(state, principal, tx, now, wanted, None).await
}

/// Passes if the rules and the policies let `wanted` be written over `current`.
fn permitted(
    state: &AdminState,
    now: &Setting,
    wanted: &Document,
    current: Option<&Document>,
) -> Result<(), Refusal> {
    rules::check(wanted, current)?;
    let violations = violations(state, now, std::slice::from_ref(wanted))?;
    if violations.is_empty() {
        return Ok(());
    }
    let body = json!({ "error": "policy_violation", "violations": violations });
    Err(Refusal::Explained(StatusCode::UNPROCESSABLE_ENTITY, body))
}

/// The names of the fields in which `after` is not `before`, those of `oidc` one by one.
fn changed_fields(before: Option<&Value>, after: &Value) -> Vec<String> {
    let mut changed = Vec::new();
    for (name, value) in after.as_object().into_iter().flatten() {
        let was = before.and_then(|before| before.get(name));
        if was == Some(value) {
            continue;
        }
        if name == "oidc" {
            let fields = changed_fields(was, value);
            changed.extend(fields.into_iter().map(|field| format!("oidc.{field}")));
        } else {
            changed.push(name.clone());
        }
    }
    changed
}

/// Writes the row, the snapshot and the two audit events, and commits them.
async fn write(
    state: &AdminState,
    principal: &AdminPrincipal,
    mut tx: sso_storage::RealmTx,
    now: Setting,
    wanted: Document,
    before: Option<Current>,
) -> Result<Saved, Refusal> {
    let sha256 = wanted.sha256()?;
    let create = before.is_none();
    let updated_at = match &wanted {
        Document::Realm(realm) => {
            write_realm(&mut tx, realm, create).await?;
            None
        }
        Document::Client(app) => Some(write_client(&mut tx, app, &sha256, create).await?),
    };
    let change = Change {
        resource: wanted.key(),
        action: if create {
            ChangeAction::Create
        } else {
            ChangeAction::Update
        },
        before_sha256: before.as_ref().map(|before| before.sha256.clone()),
        after_sha256: Some(sha256.clone()),
    };
    let parent = now
        .realm
        .as_ref()
        .filter(|_| matches!(wanted, Document::Client(_)));
    let recorded = now
        .applied
        .record(&mut tx, principal, parent, &change, &wanted);
    let snapshot_id = recorded.await?;

    let was = before.as_ref().map(|before| before.document.json());
    let mut metadata = json!({
        "realm_id": wanted.realm(),
        "snapshot_id": snapshot_id,
        "before_sha256": change.before_sha256,
        "after_sha256": sha256,
        "changed_fields": changed_fields(was.as_ref(), &wanted.json()),
    });
    if let Document::Client(app) = &wanted {
        metadata["client_id"] = json!(app.app_id);
    }
    let (theirs, ours) = match (&wanted, create) {
        (Document::Realm(_), true) => ("realm.config.create", "admin.realm.created"),
        (Document::Realm(_), false) => ("realm.config.update", "admin.realm.updated"),
        (Document::Client(_), true) => ("realm.client.create", "admin.client.created"),
        (Document::Client(_), false) => ("realm.client.update", "admin.client.updated"),
    };
    let actor = principal.sub.to_string();
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: None,
        actor_sub: Some(&actor),
        auth_method: "admin_session",
        event_type: theirs,
        outcome: AuditOutcome::Allow,
        ip_country: None,
        metadata: metadata.clone(),
    };
    append_audit_event(&mut tx, &event).await?;
    enter_realm(&mut tx, &principal.realm).await?;
    let receipt = audit(&mut tx, principal, ours, metadata).await?;
    tx.commit().await?;
    state.notify(ours, "allow", &receipt);
    Ok(Saved {
        current: Current {
            document: wanted,
            sha256,
            source: Source::Applied,
            assumed: Vec::new(),
            updated_at,
        },
        result: if create { "created" } else { "updated" },
        snapshot_id: Some(snapshot_id),
    })
}

/// What a row that somebody else has already is told as. Whose it is stays unsaid.
fn taken(err: sqlx::Error) -> Refusal {
    let database = err.as_database_error();
    let unique = database.filter(|err| err.is_unique_violation());
    match unique.and_then(sqlx::error::DatabaseError::constraint) {
        Some("realms_pkey") => conflict("realm_exists"),
        Some("clients_pkey" | "clients_realm_client_key") => conflict("client_id_taken"),
        Some("clients_audience_key") => conflict("audience_taken"),
        _ => err.into(),
    }
}

/// The database spelling of a unit enum of the declaration.
fn code<T: Serialize>(value: &T) -> Result<String, AdminError> {
    let code = serde_json::to_value(value).ok();
    let code = code.and_then(|code| code.as_str().map(str::to_owned));
    code.ok_or(AdminError::Unavailable)
}

fn int(value: u32) -> Result<i32, AdminError> {
    i32::try_from(value).map_err(|_| AdminError::Unavailable)
}

async fn write_realm(
    conn: &mut PgConnection,
    realm: &RealmConfig,
    create: bool,
) -> Result<(), Refusal> {
    let sql = if create {
        "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec, prevent_email_merge, \
                             allow_self_recovery, impersonation_max_sec, sms_daily_cap) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING realm_id"
    } else {
        "UPDATE realms SET (mfa_policy, session_idle_sec, prevent_email_merge, \
                            allow_self_recovery, impersonation_max_sec, sms_daily_cap) \
                         = ($3, $4, $5, $6, $7, $8) \
         WHERE realm_id = $1 AND kind = $2 RETURNING realm_id"
    };
    let row = sqlx::query(sql)
        .bind(&realm.realm_id)
        .bind(code(&realm.kind)?)
        .bind(code(&realm.mfa_policy)?)
        .bind(int(realm.session_idle_sec)?)
        .bind(realm.prevent_email_merge)
        .bind(realm.allow_self_recovery)
        .bind(int(realm.impersonation_max_sec)?)
        .bind(int(realm.sms_daily_cap)?);
    row.fetch_one(conn).await.map(drop).map_err(taken)
}

/// Writes the client in the realm of the transaction, which is its own, and returns when.
async fn write_client(
    conn: &mut PgConnection,
    app: &AppConfig,
    sha256: &str,
    create: bool,
) -> Result<OffsetDateTime, Refusal> {
    let sql = if create {
        "INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, \
                              backchannel_logout_uri, allowed_scopes, allowed_exchange_auds, \
                              pairwise_sector, region_policy_json, auth_methods, \
                              verification_rules, access_ttl_sec, config_sha256, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, clock_timestamp()) \
         RETURNING updated_at"
    } else {
        "UPDATE clients SET (tier, audience, redirect_uris, backchannel_logout_uri, \
                             allowed_scopes, allowed_exchange_auds, pairwise_sector, \
                             region_policy_json, auth_methods, verification_rules, \
                             access_ttl_sec, config_sha256, updated_at) \
                          = ($3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, clock_timestamp()) \
         WHERE client_id = $1 AND realm_id = $2 RETURNING updated_at"
    };
    let list = |set: &BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>();
    let row = sqlx::query_scalar(sql)
        .bind(&app.app_id)
        .bind(&app.realm)
        .bind(code(&app.tier)?)
        .bind(&app.oidc.audience)
        .bind(list(&app.oidc.redirect_uris))
        .bind(&app.oidc.backchannel_logout_uri)
        .bind(list(&app.oidc.allowed_scopes))
        .bind(list(&exchange_auds(app)))
        .bind(&app.oidc.pairwise_sector)
        .bind(json!(app.region_policy))
        .bind(list(&app.auth_methods))
        .bind(json!(app.verification_requirements))
        .bind(int(app.oidc.access_token_ttl_sec)?)
        .bind(sha256);
    row.fetch_one(conn).await.map_err(taken)
}
