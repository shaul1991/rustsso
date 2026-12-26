//! The scratch database of a run, and the provider instance the checks drive.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection, PgPool};
use sso_crypto::hash::pkce_s256_challenge;
use sso_crypto::{JwksKeyRing, SecretBytes, SigningAlgorithm, SigningKey, VerifyingKey};
use sso_domain::RealmId;
use sso_oidc::{
    AuthenticatedSession, LogoutDelivery, LogoutDispatch, LogoutDispatcher, NhiKeyResolver,
    OidcConfig, OidcState, PgJtiReplayStore, RealmKeys,
};
use sso_storage::{DbRole, run_migrations};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt as _;
use uuid::Uuid;

use super::doubles::{Double, DoublesUsed, Witness};
use super::{Failed, Step, VerifyError};
use crate::db::{self, DatabaseUrl};

pub(crate) const ADMIN: &str = "admin";
pub(crate) const ECOSYSTEM: &str = "ecosystem";
pub(crate) const BASE_URL: &str = "https://auth.verify.invalid";
pub(crate) const REDIRECT_URI: &str = "https://app.verify.invalid/auth/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

fn random_hex(bytes: usize) -> Result<String, VerifyError> {
    let mut buffer = vec![0u8; bytes];
    SystemRandom::new()
        .fill(&mut buffer)
        .map_err(|_| VerifyError::Setup)?;
    let mut hex = String::with_capacity(bytes * 2);
    for byte in buffer {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

/// The cluster-wide roles the migrations expect, and create if they are missing.
const GROUP_ROLES: [DbRole; 3] = [DbRole::App, DbRole::RealmAdmin, DbRole::LegalHold];

/// The attributes `migrations/0002_forced_rls_and_audit_worm.sql` gives a group role.
const GROUP_ROLE_ATTRIBUTES: &str =
    "NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS";

/// `duplicate_object`: the role exists.
const DUPLICATE_OBJECT: &str = "42710";
/// `unique_violation`: somebody else's `CREATE ROLE` of that name committed first.
const UNIQUE_VIOLATION: &str = "23505";

/// A role this run created itself: its name, and the `pg_roles.oid` it was given.
///
/// The OID is what makes it this run's. A role of the same name with another OID is
/// somebody else's (it was dropped and made again, or made by another run), and is left
/// alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnedRole {
    name: String,
    oid: i64,
}

/// The advisory lock every creation and removal of the role `name` is done under: a
/// transaction-level lock on a key derived from the name, so two sessions that mean the
/// same role take the same lock, and the one that comes second waits until the first has
/// committed or rolled back.
///
/// `name` is one of this module's own role names (lower-case letters, digits, `_`).
fn role_lock(name: &str) -> String {
    format!("pg_advisory_xact_lock(hashtextextended('rustsso.role:{name}', 0))")
}

/// Creates the role `name` and reports it as owned only if this very statement created it.
///
/// `Ok(None)` if a role of that name exists already, whoever made it and whenever: that
/// role is not this run's. The lock of the name ([`role_lock`]) is taken first and held to
/// the commit, and the OID is read in between, in the transaction that creates the role:
/// it is the OID of the role created here and of no other.
async fn create_role(
    connection: &mut PgConnection,
    name: &str,
    attributes: &str,
) -> Result<Option<OwnedRole>, sqlx::Error> {
    let mut transaction = connection.begin().await?;
    transaction
        .execute(AssertSqlSafe(format!("SELECT {}", role_lock(name))))
        .await?;
    let created = transaction
        .execute(AssertSqlSafe(format!("CREATE ROLE {name} {attributes}")))
        .await;
    match created {
        Ok(_) => {}
        Err(sqlx::Error::Database(err))
            if matches!(
                err.code().as_deref(),
                Some(DUPLICATE_OBJECT | UNIQUE_VIOLATION)
            ) =>
        {
            transaction.rollback().await?;
            return Ok(None);
        }
        Err(err) => return Err(err),
    }
    let oid: i64 = sqlx::query_scalar("SELECT oid::bigint FROM pg_roles WHERE rolname = $1")
        .bind(name)
        .fetch_one(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(Some(OwnedRole {
        name: name.to_owned(),
        oid,
    }))
}

/// Creates those of `names` that do not exist, and returns the ones it created.
async fn create_missing_roles(
    connection: &mut PgConnection,
    names: &[&str],
    attributes: &str,
    owned: &mut Vec<OwnedRole>,
) -> Result<(), sqlx::Error> {
    for name in names {
        // Recorded one by one: a failure further down still knows what to remove.
        owned.extend(create_role(connection, name, attributes).await?);
    }
    Ok(())
}

/// Drops `role` if, and only if, the role of that name still has the OID this run was
/// given for it.
///
/// One statement, and so one transaction: it takes the lock of the name ([`role_lock`]),
/// which it holds until it ends; with the lock held it looks the role up again by name and
/// OID; and only if both still match does it drop the role, before the lock is released.
/// Whoever creates or drops a role of that name under the same lock does so entirely
/// before this statement looks, or entirely after it has finished.
fn drop_owned_role(role: &OwnedRole) -> String {
    let OwnedRole { name, oid } = role;
    let lock = role_lock(name);
    format!(
        "DO $$ BEGIN \
           PERFORM {lock}; \
           IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{name}' AND oid = {oid}) THEN \
             DROP ROLE {name}; \
           END IF; \
         END $$"
    )
}

/// The statements that remove what a run put on the server, in the order they must run:
/// its database, the login roles it created, and the group roles it created. Nothing is
/// named that the run did not create itself.
fn removal_statements(
    database: &str,
    run_roles: &[OwnedRole],
    group_roles: &[OwnedRole],
) -> Vec<String> {
    let mut statements = vec![format!("DROP DATABASE IF EXISTS {database} WITH (FORCE)")];
    statements.extend(run_roles.iter().chain(group_roles).map(drop_owned_role));
    statements
}

/// Runs `statements` on a connection of its own. `true` only if every one succeeded.
async fn execute_all(options: &PgConnectOptions, statements: &[String]) -> bool {
    let Ok(mut connection) = PgConnection::connect_with(options).await else {
        return false;
    };
    let mut clean = true;
    for statement in statements {
        clean &= connection
            .execute(AssertSqlSafe(statement.clone()))
            .await
            .is_ok();
    }
    let _ = connection.close().await;
    clean
}

/// A database and the roles that exist for one run, and the guard that removes them.
///
/// The names end in random hex generated here, so every statement that carries one is built
/// from this module's own text only.
///
/// Everything is removed by [`Scratch::drop_all`]. If the value is dropped without it (a
/// panic, a cancelled future), `Drop` does the same on a thread of its own, so nothing of a
/// run outlives it either way.
pub(crate) struct Scratch {
    /// `DATABASE_URL` as given: where the scratch objects are created and dropped from.
    server_options: PgConnectOptions,
    /// `DATABASE_URL` pointed at the scratch database, still as its own role.
    owner_options: PgConnectOptions,
    /// The scratch login role on the scratch database.
    login_options: PgConnectOptions,
    /// A login role that is a member of `rustsso_app` only, as a deployment's is.
    pub(crate) serve_app_options: PgConnectOptions,
    /// A login role that is a member of `rustsso_realm_admin` only.
    pub(crate) serve_admin_options: PgConnectOptions,
    database: String,
    /// `LOGIN NOINHERIT`, member of the group roles: it has no privilege until it does
    /// `SET ROLE`, which each pool does once per connection.
    login_role: String,
    /// Test role for both `GitOps` apply and offline recovery.
    ledger_role: String,
    /// The roles of this run that it has created so far.
    run_roles: Vec<OwnedRole>,
    /// Those of [`GROUP_ROLES`] that this run created because they did not exist. Empty on
    /// a server that had them.
    group_roles: Vec<OwnedRole>,
    removed: bool,
}

impl Scratch {
    pub(crate) async fn create(url: &DatabaseUrl) -> Result<Self, VerifyError> {
        let base = url.options().map_err(|_| VerifyError::Unreachable)?;
        let server = db::connect(base.clone(), 1)
            .await
            .map_err(|_| VerifyError::Unreachable)?;
        let version: Result<String, _> = sqlx::query_scalar("SHOW server_version_num")
            .fetch_one(&server)
            .await;
        server.close().await;
        let version = version.map_err(|_| VerifyError::Unreachable)?;
        if !(version.starts_with("16") && version.len() == 6) {
            return Err(VerifyError::NotPostgres16);
        }
        let id = random_hex(8)?;
        let password = random_hex(32)?;
        let database = format!("rustsso_verify_{id}");
        let role = |purpose: &str| format!("rustsso_verify_{purpose}_{id}");
        let on_scratch = |role: &str| {
            base.clone()
                .database(&database)
                .username(role)
                .password(&password)
        };
        let mut scratch = Self {
            owner_options: base.clone().database(&database),
            login_options: on_scratch(&role("login")),
            serve_app_options: on_scratch(&role("app")),
            serve_admin_options: on_scratch(&role("admin")),
            login_role: role("login"),
            ledger_role: role("ledger"),
            run_roles: Vec::new(),
            group_roles: Vec::new(),
            removed: false,
            server_options: base,
            database,
        };
        if scratch.prepare(&password).await.is_err() {
            // Whatever part of it exists is removed again; the setup failure is what counts.
            let _ = scratch.drop_all().await;
            return Err(VerifyError::Setup);
        }
        Ok(scratch)
    }

    async fn prepare(&mut self, password: &str) -> Result<(), sqlx::Error> {
        let mut server = PgConnection::connect_with(&self.server_options).await?;
        let prepared = self.prepare_on(&mut server, password).await;
        let _ = server.close().await;
        prepared
    }

    async fn prepare_on(
        &mut self,
        server: &mut PgConnection,
        password: &str,
    ) -> Result<(), sqlx::Error> {
        // The group roles first, by this run's own `CREATE ROLE`: the migrations then find
        // them, and which of them are this run's is known from the statement that made
        // them, not guessed from what was there a moment ago.
        let groups = GROUP_ROLES.map(DbRole::name);
        create_missing_roles(
            server,
            &groups,
            GROUP_ROLE_ATTRIBUTES,
            &mut self.group_roles,
        )
        .await?;
        server
            .execute(AssertSqlSafe(format!("CREATE DATABASE {}", self.database)))
            .await?;

        let owner = self.owner_pool(2).await?;
        let migrated = async {
            run_migrations(&owner)
                .await
                .map_err(|_| sqlx::Error::PoolClosed)?;
            PgJtiReplayStore::install(&owner).await
        }
        .await;
        if let Err(err) = migrated {
            owner.close().await;
            return Err(err);
        }

        let (ledger_role, login_role) = (self.ledger_role.clone(), self.login_role.clone());
        let app_role = self.serve_app_options.get_username().to_owned();
        let admin_role = self.serve_admin_options.get_username().to_owned();
        let seeded = async {
            for (name, attributes) in [
                (
                    &ledger_role,
                    "NOLOGIN IN ROLE rustsso_realm_admin".to_owned(),
                ),
                (
                    &login_role,
                    format!(
                        "LOGIN NOINHERIT PASSWORD '{password}' IN ROLE rustsso_app, \
                         rustsso_realm_admin, rustsso_legal_hold, {ledger_role}"
                    ),
                ),
                (
                    &app_role,
                    format!("LOGIN PASSWORD '{password}' IN ROLE rustsso_app"),
                ),
                (
                    &admin_role,
                    format!("LOGIN PASSWORD '{password}' IN ROLE rustsso_realm_admin"),
                ),
            ] {
                // The names are random: one that exists already is not this run's, and
                // the run does not go on with it.
                let role = create_role(server, name, &attributes)
                    .await?
                    .ok_or(sqlx::Error::RowNotFound)?;
                self.run_roles.push(role);
            }
            owner
                .execute(AssertSqlSafe(format!(
                    "GRANT INSERT ON reconcile_snapshots, break_glass_consumed TO {ledger_role}"
                )))
                .await?;
            sqlx::query(
                "INSERT INTO realms \
                     (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery) VALUES \
                     ('admin', 'workforce_admin', 'required_passkey', 900, FALSE), \
                     ('ecosystem', 'ecosystem', 'optional_step_up', 1800, TRUE)",
            )
            .execute(&owner)
            .await
            .map(|_| ())
        }
        .await;
        owner.close().await;
        seeded
    }

    async fn owner_pool(&self, connections: u32) -> Result<PgPool, sqlx::Error> {
        db::connect(self.owner_options.clone(), connections)
            .await
            .map_err(|_| sqlx::Error::PoolClosed)
    }

    /// A pool on the scratch database whose every connection has become `role`.
    async fn pool_as(&self, role: &str, connections: u32) -> Result<PgPool, sqlx::Error> {
        let set_role = format!("SET ROLE {role}");
        PgPoolOptions::new()
            .max_connections(connections)
            .acquire_timeout(std::time::Duration::from_secs(10))
            .after_connect(move |connection, _| {
                let set_role = set_role.clone();
                Box::pin(async move {
                    connection.execute(AssertSqlSafe(set_role)).await?;
                    Ok(())
                })
            })
            .connect_with(self.login_options.clone())
            .await
    }

    fn removal(&self) -> Vec<String> {
        removal_statements(&self.database, &self.run_roles, &self.group_roles)
    }

    /// Drops the database and the roles this run created itself, each only while it still
    /// has the OID it was created with. Safe to call on a half-created scratch.
    pub(crate) async fn drop_all(&mut self) -> Result<(), VerifyError> {
        if self.removed {
            return Ok(());
        }
        if execute_all(&self.server_options, &self.removal()).await {
            self.removed = true;
            Ok(())
        } else {
            Err(VerifyError::Cleanup)
        }
    }
}

impl Drop for Scratch {
    /// The way out that [`Scratch::drop_all`] did not cover: a panic or a cancelled run.
    /// Blocks until the server has answered, on a thread and a runtime of its own, because
    /// this may run inside the runtime that is being torn down.
    fn drop(&mut self) {
        if self.removed {
            return;
        }
        let (options, statements) = (self.server_options.clone(), self.removal());
        let removal = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .is_ok_and(|runtime| runtime.block_on(execute_all(&options, &statements)))
        });
        self.removed = removal.join().unwrap_or(false);
    }
}

/// The public keys of the machine identities the checks register: the host's side of
/// `sso_oidc::NhiKeyResolver`.
#[derive(Debug)]
pub(crate) struct MachineKeys {
    keys: Mutex<HashMap<(String, Uuid), VerifyingKey>>,
    recorded: Witness,
}

impl NhiKeyResolver for MachineKeys {
    fn keys(&self, realm: &str, nhi_id: Uuid) -> Vec<VerifyingKey> {
        self.recorded.used();
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        keys.get(&(realm.to_owned(), nhi_id))
            .cloned()
            .into_iter()
            .collect()
    }
}

/// An in-process relying party: it keeps every Logout Token it is sent.
#[derive(Debug)]
pub(crate) struct Outbox {
    deliveries: Mutex<Vec<LogoutDelivery>>,
    recorded: Witness,
}

impl LogoutDispatcher for Outbox {
    fn dispatch<'a>(&'a self, delivery: &'a LogoutDelivery) -> LogoutDispatch<'a> {
        self.recorded.used();
        Box::pin(async move {
            let mut deliveries = self
                .deliveries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            deliveries.push(delivery.clone());
            Ok(())
        })
    }
}

impl Outbox {
    pub(crate) fn delivered_to(&self, client_id: &str) -> Vec<LogoutDelivery> {
        self.recorded.used();
        let deliveries = self
            .deliveries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        deliveries
            .iter()
            .filter(|delivery| delivery.client_id == client_id)
            .cloned()
            .collect()
    }
}

/// A registered client and the API it stands for.
pub(crate) struct App {
    pub(crate) id: String,
    pub(crate) audience: String,
}

/// A machine identity and its private key.
pub(crate) struct Machine {
    pub(crate) id: Uuid,
    pub(crate) key: SigningKey,
}

/// A fresh signing key, its ring with that key active, its copy for Logout Tokens, and its
/// public half.
pub(crate) fn realm_keys() -> Result<(RealmKeys, VerifyingKey), Failed> {
    const CHECK: &str = "realm keys are generated";
    let key = SigningKey::generate(SigningAlgorithm::EdDsa).step(CHECK)?;
    let copy = copy_of(&key).step(CHECK)?;
    let public = key.verifying_key().clone();
    let kid = key.kid().to_owned();
    let mut ring = JwksKeyRing::new();
    ring.stage(key).step(CHECK)?;
    ring.activate(&kid, OffsetDateTime::now_utc(), Duration::seconds(900))
        .step(CHECK)?;
    let keys = RealmKeys {
        signing: ring,
        mac_key: SecretBytes::new(
            [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat(),
        ),
        logout_signing: Some(copy),
    };
    Ok((keys, public))
}

/// The same private key once more, under the same `kid`.
pub(crate) fn copy_of(key: &SigningKey) -> Option<SigningKey> {
    SigningKey::from_pkcs8_der(key.kid(), key.algorithm(), key.expose_pkcs8_der()).ok()
}

/// One provider serving both realms, and the pools of every database role.
pub(crate) struct Fixture {
    /// The `DATABASE_URL` role on the scratch database: seeds and inspects rows.
    pub(crate) owner: PgPool,
    /// `rustsso_app`: what requests are served from. Row-level security applies.
    pub(crate) app: PgPool,
    /// `rustsso_realm_admin`.
    pub(crate) realm_admin: PgPool,
    /// `rustsso_legal_hold`.
    pub(crate) legal_hold: PgPool,
    /// The break-glass role of a deployment.
    pub(crate) ledger: PgPool,
    /// The scratch login role without `SET ROLE`: enough to `LISTEN`.
    pub(crate) listen_options: PgConnectOptions,
    /// Login roles as a deployment gives them to `serve`: members of `rustsso_app` and of
    /// `rustsso_realm_admin`, each of nothing else.
    pub(crate) serve_app_options: PgConnectOptions,
    pub(crate) serve_admin_options: PgConnectOptions,
    pub(crate) config_dir: PathBuf,
    /// Holds the realm keys generated here: reached through [`Self::oidc`].
    oidc: OidcState,
    router: Router,
    machine_keys: Arc<MachineKeys>,
    pub(crate) outbox: Arc<Outbox>,
    /// The record of the stand-ins the running requirement has used.
    pub(crate) doubles: Arc<DoublesUsed>,
    /// Per realm, the public keys a resource server would have fetched from its JWKS.
    published: Mutex<HashMap<String, Vec<VerifyingKey>>>,
}

impl Fixture {
    pub(crate) async fn build(scratch: &Scratch, config_dir: PathBuf) -> Result<Self, VerifyError> {
        let setup = |_| VerifyError::Setup;
        let owner = scratch.owner_pool(4).await.map_err(setup)?;
        let app = scratch
            .pool_as(DbRole::App.name(), 8)
            .await
            .map_err(setup)?;
        let realm_admin = scratch
            .pool_as(DbRole::RealmAdmin.name(), 6)
            .await
            .map_err(setup)?;
        let legal_hold = scratch
            .pool_as(DbRole::LegalHold.name(), 1)
            .await
            .map_err(setup)?;
        let ledger = scratch
            .pool_as(&scratch.ledger_role, 2)
            .await
            .map_err(setup)?;

        // These two live as long as the fixture: each records itself again whenever a
        // requirement makes the provider ask it for something.
        let doubles = Arc::new(DoublesUsed::default());
        let machine_keys = Arc::new(MachineKeys {
            keys: Mutex::default(),
            recorded: doubles.witness(Double::NhiKeys),
        });
        let outbox = Arc::new(Outbox {
            deliveries: Mutex::default(),
            recorded: doubles.witness(Double::LogoutOutbox),
        });
        let replays = PgJtiReplayStore::open(realm_admin.clone())
            .await
            .map_err(|_| VerifyError::Setup)?;
        let config = OidcConfig {
            nhi_keys: Some(machine_keys.clone()),
            jti_replay_store: Some(Arc::new(replays)),
            logout_dispatcher: Some(outbox.clone()),
            logout_retry_backoff: std::time::Duration::from_millis(5),
            ..OidcConfig::new(BASE_URL)
        };
        let mut realms = Vec::new();
        let mut published = HashMap::new();
        for realm in [ADMIN, ECOSYSTEM] {
            let id = RealmId::new(realm).map_err(|_| VerifyError::Setup)?;
            let (keys, public) = realm_keys().map_err(|_| VerifyError::Setup)?;
            realms.push((id, keys));
            published.insert(realm.to_owned(), vec![public]);
        }
        let oidc = OidcState::new(&config, app.clone(), realms).map_err(|_| VerifyError::Setup)?;
        Ok(Self {
            router: sso_oidc::router(oidc.clone()),
            owner,
            app,
            realm_admin,
            legal_hold,
            ledger,
            listen_options: scratch.login_options.clone(),
            serve_app_options: scratch.serve_app_options.clone(),
            serve_admin_options: scratch.serve_admin_options.clone(),
            config_dir,
            oidc,
            machine_keys,
            outbox,
            doubles,
            published: Mutex::new(published),
        })
    }

    /// The provider's state, which signs and verifies with the realm keys generated here.
    pub(crate) fn oidc(&self) -> &OidcState {
        self.doubles.stand_in(Double::DeploymentKeys, &self.oidc)
    }

    /// The public keys of `realm`, as a resource server's JWKS cache would hold them.
    pub(crate) fn published_keys(&self, realm: &str) -> Vec<VerifyingKey> {
        self.doubles.stand_in(Double::DeploymentKeys, ());
        let published = self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        published.get(realm).cloned().unwrap_or_default()
    }

    /// Records that `realm` now also publishes `key`.
    pub(crate) fn publish_key(&self, realm: &str, key: VerifyingKey) {
        let mut published = self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        published.entry(realm.to_owned()).or_default().push(key);
    }

    pub(crate) async fn close(&self) {
        for pool in [
            &self.owner,
            &self.app,
            &self.realm_admin,
            &self.legal_hold,
            &self.ledger,
        ] {
            pool.close().await;
        }
    }

    /// Registers a first-party client of `realm` that serves `KR`.
    pub(crate) async fn client(
        &self,
        realm: &str,
        scopes: &[&str],
        exchange_auds: &[&str],
    ) -> Result<App, Failed> {
        let id = format!("c-{}", Uuid::now_v7().simple());
        let app = App {
            audience: format!("api:{id}"),
            id,
        };
        let owned = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        sqlx::query(
            "INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, \
                 allowed_scopes, allowed_exchange_auds, region_policy_json, auth_methods, \
                 access_ttl_sec, config_sha256) \
             VALUES ($1, $2, 'first_party', $3, $4, $5, $6, $7, '{passkey}', 300, \
                     repeat('0', 64))",
        )
        .bind(&app.id)
        .bind(realm)
        .bind(&app.audience)
        .bind(vec![REDIRECT_URI.to_owned()])
        .bind(owned(scopes))
        .bind(owned(exchange_auds))
        .bind(json!({"supported_regions": ["KR"], "cross_region_access": "deny"}))
        .execute(&self.owner)
        .await
        .step("a client is registered")?;
        Ok(app)
    }

    /// Creates an active subject of `realm` whose home region is `KR`.
    pub(crate) async fn subject(&self, realm: &str) -> Result<Uuid, Failed> {
        let sub = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country, locale) \
             VALUES ($1, $2, 'active', 'KR', 'KR', 'ko-KR')",
        )
        .bind(sub)
        .bind(realm)
        .execute(&self.owner)
        .await
        .step("a subject is created")?;
        Ok(sub)
    }

    /// Registers a machine identity owned by `owner`, valid for a day.
    pub(crate) async fn machine(
        &self,
        realm: &str,
        kind: &str,
        owner: Uuid,
        scopes: &[&str],
        audiences: &[&str],
    ) -> Result<Machine, Failed> {
        const CHECK: &str = "a machine identity is registered";
        let machine = Machine {
            id: Uuid::now_v7(),
            key: SigningKey::generate(SigningAlgorithm::EdDsa).step(CHECK)?,
        };
        let texts = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        sqlx::query(
            "INSERT INTO nhi_principals (nhi_id, realm_id, kind, name, owner_sub, \
                 allowed_scopes, allowed_audiences, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, now() + interval '1 day')",
        )
        .bind(machine.id)
        .bind(realm)
        .bind(kind)
        .bind(format!("m-{}", machine.id.simple()))
        .bind(owner)
        .bind(texts(scopes))
        .bind(texts(audiences))
        .execute(&self.owner)
        .await
        .step(CHECK)?;
        self.machine_keys
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                (realm.to_owned(), machine.id),
                machine.key.verifying_key().clone(),
            );
        Ok(machine)
    }

    /// Sends `request` to the provider: status, `Location` and JSON body.
    pub(crate) async fn send(
        &self,
        request: Request<Body>,
    ) -> Result<(StatusCode, Option<String>, Value), Failed> {
        const CHECK: &str = "the provider answers";
        // The provider signs with, and publishes, the realm keys generated here.
        let router = self.doubles.stand_in(Double::DeploymentKeys, &self.router);
        let response = router.clone().oneshot(request).await.step(CHECK)?;
        let status = response.status();
        let location = response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = to_bytes(response.into_body(), 1 << 20).await.step(CHECK)?;
        Ok((
            status,
            location,
            serde_json::from_slice(&body).unwrap_or(Value::Null),
        ))
    }

    /// `POST /realms/{realm}/oauth2/token`.
    pub(crate) async fn token(
        &self,
        realm: &str,
        form: &[(&str, &str)],
    ) -> Result<(StatusCode, Value), Failed> {
        let request = post(&format!("/realms/{realm}/oauth2/token"), form)?;
        let (status, _, body) = self.send(request).await?;
        Ok((status, body))
    }

    /// Signs `session` in to `request`, as a host's session layer would after a sign-in of
    /// its own.
    pub(crate) fn as_signed_in(&self, request: &mut Request<Body>, session: AuthenticatedSession) {
        self.doubles.as_host(Double::Session, request, session);
    }

    /// `GET /authorize` for `app` as `session` with the PKCE method and challenge given:
    /// the status and the query parameters of the redirect, if it is one.
    pub(crate) async fn authorize(
        &self,
        realm: &str,
        app: &App,
        session: Option<AuthenticatedSession>,
        scope: &str,
        pkce: Option<(&str, &str)>,
    ) -> Result<(StatusCode, Vec<(String, String)>), Failed> {
        let mut params = vec![
            ("response_type", "code"),
            ("client_id", app.id.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("scope", scope),
            ("state", "st-1"),
        ];
        if let Some((method, challenge)) = pkce {
            params.push(("code_challenge", challenge));
            params.push(("code_challenge_method", method));
        }
        let uri = format!("/realms/{realm}/oauth2/authorize?{}", urlencode(&params));
        let mut request = Request::get(uri)
            .body(Body::empty())
            .step("a request is built")?;
        if let Some(session) = session {
            self.as_signed_in(&mut request, session);
        }
        let (status, location, _) = self.send(request).await?;
        let query = location
            .as_deref()
            .and_then(|location| location.split_once('?'))
            .map(|(_, query)| {
                query
                    .split('&')
                    .filter_map(|pair| pair.split_once('='))
                    .map(|(name, value)| (name.to_owned(), value.to_owned()))
                    .collect()
            })
            .unwrap_or_default();
        Ok((status, query))
    }

    /// The authorization code flow with PKCE `S256` for `sub` on its first session version:
    /// the token response.
    pub(crate) async fn sign_in(
        &self,
        realm: &str,
        app: &App,
        sub: Uuid,
        scope: &str,
    ) -> Result<Value, Failed> {
        const CHECK: &str = "the authorization code flow completes";
        let challenge = pkce_s256_challenge(VERIFIER);
        let (status, query) = self
            .authorize(
                realm,
                app,
                Some(session(realm, sub, 1)?),
                scope,
                Some(("S256", &challenge)),
            )
            .await?;
        let code = param(&query, "code").step(CHECK)?;
        if status != StatusCode::SEE_OTHER {
            return Err(Failed(CHECK));
        }
        let (status, tokens) = self.code_exchange(realm, app, code, VERIFIER).await?;
        if status != StatusCode::OK {
            return Err(Failed(CHECK));
        }
        Ok(tokens)
    }

    /// Redeems an authorization code.
    pub(crate) async fn code_exchange(
        &self,
        realm: &str,
        app: &App,
        code: &str,
        verifier: &str,
    ) -> Result<(StatusCode, Value), Failed> {
        let form = [
            ("grant_type", "authorization_code"),
            ("client_id", app.id.as_str()),
            ("code", code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", verifier),
        ];
        self.token(realm, &form).await
    }

    /// `subjects.session_version` of `sub`.
    pub(crate) async fn session_version(&self, sub: Uuid) -> Result<i64, Failed> {
        sqlx::query_scalar("SELECT session_version FROM subjects WHERE sub = $1")
            .bind(sub)
            .fetch_one(&self.owner)
            .await
            .step("the session version is read")
    }

    /// Whether a resource server of `audience` would accept `token` right now.
    pub(crate) async fn is_live(&self, realm: &str, audience: &str, token: &str) -> bool {
        self.oidc()
            .verify_access_token_online(realm, audience, token, OffsetDateTime::now_utc())
            .await
            .is_ok()
    }
}

/// The PKCE verifier [`Fixture::sign_in`] uses, and its `S256` challenge.
pub(crate) fn pkce() -> (&'static str, String) {
    (VERIFIER, pkce_s256_challenge(VERIFIER))
}

/// A session of `sub` that authenticated five seconds ago.
pub(crate) fn session(
    realm: &str,
    sub: Uuid,
    session_version: i64,
) -> Result<AuthenticatedSession, Failed> {
    Ok(AuthenticatedSession {
        realm: RealmId::new(realm).step("a realm id is valid")?,
        sub,
        session_version,
        auth_time: OffsetDateTime::now_utc() - Duration::seconds(5),
        acr: Some("urn:rustsso:acr:passkey".to_owned()),
        ip_country: None,
    })
}

pub(crate) fn post(path: &str, form: &[(&str, &str)]) -> Result<Request<Body>, Failed> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(urlencode(form)))
        .step("a request is built")
}

pub(crate) fn urlencode(params: &[(&str, &str)]) -> String {
    let encode = |value: &str| {
        let mut out = String::new();
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    out.push(char::from(byte));
                }
                _ => {
                    let _ = write!(out, "%{byte:02X}");
                }
            }
        }
        out
    };
    params
        .iter()
        .map(|(name, value)| format!("{name}={}", encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

pub(crate) fn param<'a>(query: &'a [(String, String)], name: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// A string field of a JSON answer.
pub(crate) fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, Failed> {
    value[field]
        .as_str()
        .step("the answer has the expected field")
}

/// Runs create cluster-wide roles, which two of them must not do at the same moment: every
/// test of this crate that starts one holds this.
#[cfg(test)]
pub(crate) static CLUSTER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(name: &str, oid: i64) -> OwnedRole {
        OwnedRole {
            name: name.to_owned(),
            oid,
        }
    }

    #[test]
    fn only_what_the_run_created_is_removed_and_only_under_its_own_oid() {
        let run = [
            owned("rustsso_verify_login_ab", 16501),
            owned("rustsso_verify_app_ab", 16502),
        ];
        // A server that had the group roles: the run created none, and names none.
        let statements = removal_statements("rustsso_verify_ab", &run, &[]);
        assert_eq!(statements.len(), 3);
        // The database goes first: the roles own nothing once it is gone.
        assert_eq!(
            statements[0],
            "DROP DATABASE IF EXISTS rustsso_verify_ab WITH (FORCE)"
        );
        for group in GROUP_ROLES {
            assert!(
                statements.iter().all(|s| !s.contains(group.name())),
                "{}",
                group.name()
            );
        }
        // Every role is dropped by a statement that first checks name and OID together.
        for (statement, role) in statements[1..].iter().zip(&run) {
            assert!(
                statement.contains(&format!(
                    "WHERE rolname = '{}' AND oid = {}) THEN DROP ROLE {};",
                    role.name, role.oid, role.name
                )),
                "{statement}"
            );
            assert!(!statement.contains("DROP ROLE IF EXISTS"), "{statement}");
        }

        // A group role the run did create goes last, under its OID like the others.
        let group = [owned("rustsso_legal_hold", 16400)];
        let statements = removal_statements("rustsso_verify_ab", &run, &group);
        assert_eq!(statements.len(), 4);
        assert!(statements[3].contains("rolname = 'rustsso_legal_hold' AND oid = 16400"));
        assert!(!statements[3].contains("rustsso_app"));
    }

    #[test]
    fn a_role_is_dropped_under_the_lock_of_its_name_after_looking_again() {
        let role = owned("rustsso_verify_app_ab", 16502);
        let statement = drop_owned_role(&role);
        let lock = "PERFORM pg_advisory_xact_lock(hashtextextended(\
                    'rustsso.role:rustsso_verify_app_ab', 0));";
        let at = |part: &str| {
            statement
                .find(part)
                .unwrap_or_else(|| panic!("no `{part}` in {statement}"))
        };
        // One statement, so one transaction: lock, look, drop, in that order.
        assert!(statement.starts_with("DO $$ BEGIN") && statement.ends_with("END $$"));
        assert!(at(lock) < at("IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname ="));
        assert!(at("AND oid = 16502) THEN") < at("DROP ROLE rustsso_verify_app_ab;"));
        assert_eq!(statement.matches("pg_advisory_xact_lock").count(), 1);
        // Creating takes the same lock, and another name takes another.
        assert!(lock.contains(&role_lock("rustsso_verify_app_ab")));
        assert_ne!(
            role_lock("rustsso_verify_app_ab"),
            role_lock("rustsso_verify_app_ac")
        );
    }

    use super::CLUSTER;

    /// Holds the lock of the role `name` in a transaction of `holder`.
    async fn hold_lock(holder: &mut PgConnection, name: &str) {
        holder
            .execute(AssertSqlSafe(format!("BEGIN; SELECT {}", role_lock(name))))
            .await
            .unwrap();
    }

    /// `true` if `task` has not finished after a wait several times as long as the
    /// statement it runs takes when nothing is in its way.
    async fn still_waiting<T>(task: &tokio::task::JoinHandle<T>) -> bool {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        !task.is_finished()
    }

    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
    async fn dropping_a_role_waits_for_the_lock_of_its_name_and_then_looks_again() {
        let _cluster = CLUSTER.lock().await;
        let (options, mut connection) = server().await;
        let mut holder = PgConnection::connect_with(&options).await.unwrap();
        let name = format!("rustsso_verify_lock_{}", random_hex(6).unwrap());
        let ours = create_role(&mut connection, &name, "NOLOGIN")
            .await
            .unwrap()
            .expect("created here");

        // Somebody holds the lock of the name: the removal does not look and does not drop.
        hold_lock(&mut holder, &name).await;
        let removal = {
            let (options, statement) = (options.clone(), drop_owned_role(&ours));
            tokio::spawn(async move { execute_all(&options, &[statement]).await })
        };
        assert!(still_waiting(&removal).await);
        assert_eq!(oid_of(&mut connection, &name).await, Some(ours.oid));

        // While it waits, the role is replaced under the lock by one of the same name.
        holder
            .execute(AssertSqlSafe(format!(
                "DROP ROLE {name}; CREATE ROLE {name} NOLOGIN; COMMIT"
            )))
            .await
            .unwrap();
        // The removal goes on only now, looks again, finds another OID, and drops nothing.
        assert!(removal.await.unwrap());
        let theirs = oid_of(&mut connection, &name).await.unwrap();
        assert_ne!(theirs, ours.oid);

        // The lock of another name is in nobody's way: the role this run does own goes.
        let other = format!("{name}_other");
        hold_lock(&mut holder, &other).await;
        let current = owned(&name, theirs);
        assert!(execute_all(&options, &[drop_owned_role(&current)]).await);
        assert_eq!(oid_of(&mut connection, &name).await, None);
        holder.execute("ROLLBACK").await.unwrap();

        holder.close().await.unwrap();
        connection.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
    async fn creating_a_role_waits_for_the_lock_of_its_name_and_owns_only_what_it_made() {
        let _cluster = CLUSTER.lock().await;
        let (options, mut connection) = server().await;
        let mut holder = PgConnection::connect_with(&options).await.unwrap();
        let name = format!("rustsso_verify_lock_{}", random_hex(6).unwrap());

        hold_lock(&mut holder, &name).await;
        let creation = {
            let (options, name) = (options.clone(), name.clone());
            tokio::spawn(async move {
                let mut connection = PgConnection::connect_with(&options).await.unwrap();
                let created = create_role(&mut connection, &name, "NOLOGIN").await;
                connection.close().await.unwrap();
                created
            })
        };
        assert!(still_waiting(&creation).await);
        assert_eq!(oid_of(&mut connection, &name).await, None);

        // The holder creates the role and lets go: the creation that waited finds it
        // there and owns nothing, so it has nothing to drop later.
        holder
            .execute(AssertSqlSafe(format!("CREATE ROLE {name} NOLOGIN; COMMIT")))
            .await
            .unwrap();
        assert_eq!(creation.await.unwrap().unwrap(), None);
        let theirs = oid_of(&mut connection, &name).await.unwrap();

        // With the lock free, a creation goes through at once and owns what it made.
        let free = format!("{name}_free");
        let ours = create_role(&mut connection, &free, "NOLOGIN")
            .await
            .unwrap()
            .expect("created here");
        assert_eq!(oid_of(&mut connection, &free).await, Some(ours.oid));
        assert!(execute_all(&options, &[drop_owned_role(&ours)]).await);
        assert_eq!(oid_of(&mut connection, &free).await, None);
        assert_eq!(oid_of(&mut connection, &name).await, Some(theirs));

        connection
            .execute(AssertSqlSafe(format!("DROP ROLE {name}")))
            .await
            .unwrap();
        holder.close().await.unwrap();
        connection.close().await.unwrap();
    }

    async fn server() -> (PgConnectOptions, PgConnection) {
        let url = DatabaseUrl::from_env("DATABASE_URL").expect("DATABASE_URL");
        let options = url.options().unwrap();
        let connection = PgConnection::connect_with(&options).await.unwrap();
        (options, connection)
    }

    async fn oid_of(connection: &mut PgConnection, role: &str) -> Option<i64> {
        sqlx::query_scalar("SELECT oid::bigint FROM pg_roles WHERE rolname = $1")
            .bind(role)
            .fetch_optional(connection)
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
    async fn a_role_is_owned_only_if_this_run_created_it_and_dropped_only_under_its_oid() {
        let _cluster = CLUSTER.lock().await;
        let (options, mut connection) = server().await;
        let id = random_hex(6).unwrap();
        let (theirs, ours) = (
            format!("rustsso_verify_group_{id}_theirs"),
            format!("rustsso_verify_group_{id}_ours"),
        );
        // Somebody else made one of the two before the run looked.
        connection
            .execute(AssertSqlSafe(format!("CREATE ROLE {theirs} NOLOGIN")))
            .await
            .unwrap();
        let their_oid = oid_of(&mut connection, &theirs).await.unwrap();

        let mut created = Vec::new();
        create_missing_roles(
            &mut connection,
            &[&theirs, &ours],
            GROUP_ROLE_ATTRIBUTES,
            &mut created,
        )
        .await
        .unwrap();
        // Owned: the one this run's own `CREATE ROLE` made, under the OID it was given.
        let our_oid = oid_of(&mut connection, &ours).await.unwrap();
        assert_eq!(created, [owned(&ours, our_oid)]);
        // Asked again, it creates nothing and owns nothing more.
        let mut again = Vec::new();
        create_missing_roles(
            &mut connection,
            &[&theirs, &ours],
            GROUP_ROLE_ATTRIBUTES,
            &mut again,
        )
        .await
        .unwrap();
        assert_eq!(again, []);

        // The role is dropped and made again by somebody else: same name, another OID.
        connection
            .execute(AssertSqlSafe(format!(
                "DROP ROLE {ours}; CREATE ROLE {ours} NOLOGIN"
            )))
            .await
            .unwrap();
        let replaced_oid = oid_of(&mut connection, &ours).await.unwrap();
        assert_ne!(replaced_oid, our_oid);
        let statements = removal_statements("rustsso_verify_no_such_db", &[], &created);
        assert!(execute_all(&options, &statements).await);
        assert_eq!(oid_of(&mut connection, &ours).await, Some(replaced_oid));
        assert_eq!(oid_of(&mut connection, &theirs).await, Some(their_oid));

        // While it is still the role this run created, it is dropped, and only it.
        let current = [owned(&ours, replaced_oid)];
        let statements = removal_statements("rustsso_verify_no_such_db", &[], &current);
        assert!(execute_all(&options, &statements).await);
        assert_eq!(oid_of(&mut connection, &ours).await, None);
        assert_eq!(oid_of(&mut connection, &theirs).await, Some(their_oid));

        connection
            .execute(AssertSqlSafe(format!("DROP ROLE {theirs}")))
            .await
            .unwrap();
        connection.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
    async fn a_run_leaves_the_group_roles_and_a_replaced_role_of_its_name_alone() {
        let _cluster = CLUSTER.lock().await;
        let (_, mut connection) = server().await;
        // The group roles exist before the run, made by somebody else.
        for group in GROUP_ROLES {
            create_role(&mut connection, group.name(), GROUP_ROLE_ATTRIBUTES)
                .await
                .unwrap();
        }
        let mut before = Vec::new();
        for group in GROUP_ROLES {
            before.push(oid_of(&mut connection, group.name()).await.unwrap());
        }

        let (mut scratch, server, database, id) = new_run().await;
        assert_eq!(scratch.group_roles, [], "the run owns no group role");
        assert_eq!(scratch.run_roles.len(), 4);
        for role in &scratch.run_roles {
            assert_eq!(oid_of(&mut connection, &role.name).await, Some(role.oid));
        }

        // One of the run's roles is replaced under its name while the run is going on.
        let replaced = scratch.serve_admin_options.get_username().to_owned();
        connection
            .execute(AssertSqlSafe(format!(
                "DROP ROLE {replaced}; CREATE ROLE {replaced} NOLOGIN"
            )))
            .await
            .unwrap();
        let replaced_oid = oid_of(&mut connection, &replaced).await.unwrap();

        scratch.drop_all().await.unwrap();
        // Gone: the database and the three roles that were still the run's. Not gone: the
        // role that is somebody else's now, and the group roles, under the OIDs they had.
        assert_eq!(left_behind(&server, &database, &id).await, 1);
        assert_eq!(oid_of(&mut connection, &replaced).await, Some(replaced_oid));
        let mut after = Vec::new();
        for group in GROUP_ROLES {
            after.push(oid_of(&mut connection, group.name()).await.unwrap());
        }
        assert_eq!(after, before);

        connection
            .execute(AssertSqlSafe(format!("DROP ROLE {replaced}")))
            .await
            .unwrap();
        connection.close().await.unwrap();
    }

    async fn left_behind(server: &PgConnectOptions, scratch_database: &str, id: &str) -> i64 {
        let mut connection = PgConnection::connect_with(server).await.unwrap();
        let left: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM pg_database WHERE datname = $1) \
                  + (SELECT count(*) FROM pg_roles WHERE rolname LIKE $2)",
        )
        .bind(scratch_database)
        .bind(format!("rustsso\\_verify\\_%\\_{id}"))
        .fetch_one(&mut connection)
        .await
        .unwrap();
        connection.close().await.unwrap();
        left
    }

    /// The scratch of a run and how to recognise what it put on the server.
    async fn new_run() -> (Scratch, PgConnectOptions, String, String) {
        let url = DatabaseUrl::from_env("DATABASE_URL").expect("DATABASE_URL");
        let scratch = Scratch::create(&url).await.expect("a scratch database");
        let server = scratch.server_options.clone();
        let database = scratch.database.clone();
        let id = database.trim_start_matches("rustsso_verify_").to_owned();
        (scratch, server, database, id)
    }

    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
    async fn the_database_and_every_role_of_a_run_are_removed_when_it_ends() {
        let _cluster = CLUSTER.lock().await;
        let (mut scratch, server, database, id) = new_run().await;
        // The database, and the four roles of the run.
        assert_eq!(left_behind(&server, &database, &id).await, 5);
        scratch.drop_all().await.unwrap();
        assert_eq!(left_behind(&server, &database, &id).await, 0);
        // Asked twice, it is still done.
        scratch.drop_all().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
    async fn a_run_that_is_dropped_or_panics_leaves_nothing_behind_either() {
        let _cluster = CLUSTER.lock().await;
        // Dropped without `drop_all`, with a pool still connected to the scratch database.
        let (scratch, server, database, id) = new_run().await;
        let busy = scratch.owner_pool(1).await.unwrap();
        sqlx::query("SELECT 1").execute(&busy).await.unwrap();
        drop(scratch);
        assert_eq!(left_behind(&server, &database, &id).await, 0);
        busy.close().await;

        // A panic in the task that owns it.
        let (scratch, server, database, id) = new_run().await;
        let task = tokio::spawn(async move {
            let _owned = scratch;
            panic!("a check blew up");
        });
        assert!(task.await.unwrap_err().is_panic());
        assert_eq!(left_behind(&server, &database, &id).await, 0);

        // A run that is cancelled while it waits.
        let (scratch, server, database, id) = new_run().await;
        let task = tokio::spawn(async move {
            let _owned = scratch;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(left_behind(&server, &database, &id).await, 0);
    }
}
