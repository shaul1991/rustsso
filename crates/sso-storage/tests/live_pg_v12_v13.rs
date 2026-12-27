//! Migration 0007 and its repositories against a live PostgreSQL 16, as `rustsso_app`.
//!
//! `DATABASE_URL` as for `live_pg_rls`. Without it at build time these tests are reported as
//! ignored. Every test works in realms of its own.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::error::DatabaseError;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use sso_storage::{
    DbRole, EphemeralNamespace, EphemeralStep, KeyEncryptionKey, NewScimUser, NewSigningKey,
    OrganizationRole, OrganizationStatus, PgEphemeralStore, PgOrganizationStore, PgRateLimitStore,
    PgScimStore, PgSigningKeyStore, RateLimitDecision, RateLimitPolicy, SigningAlgorithm,
    SigningKeyState, StorageError, begin_realm_tx, provision_login_role, run_migrations,
};
use tokio::sync::{Barrier, OnceCell};
use tokio::task::JoinSet;
use uuid::Uuid;

const TABLES: &str = "ephemeral_state_entries realm_signing_keys organizations \
    organization_domains organization_memberships scim_groups scim_group_members \
    auth_rate_limit_buckets";
const DENIED: &str = "42501";
const PROVIDER: &str = "b2b_oidc:corp";
const MINUTE: Duration = Duration::from_secs(60);
const LIMIT: RateLimitPolicy = RateLimitPolicy {
    limit: 5,
    window: MINUTE,
    block_for: Duration::from_secs(300),
};

/// The value of a call that has to succeed.
macro_rules! ok {
    ($call:expr) => {
        $call.await.unwrap()
    };
}

/// Asserts that a call fails with the given [`StorageError`].
macro_rules! refused {
    ($call:expr, $error:ident) => {
        assert!(matches!($call.await, Err(StorageError::$error { .. })))
    };
}

static PASSWORD: OnceCell<String> = OnceCell::const_new();

fn options() -> PgConnectOptions {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    PgConnectOptions::from_str(&url).expect("parse DATABASE_URL")
}

/// A pool as the schema owner, which row-level security does not restrict.
async fn owner() -> PgPool {
    ok!(PgPool::connect_with(options()))
}

/// A pool as `role`; the first call migrates.
async fn pool(role: DbRole) -> PgPool {
    let password = PASSWORD
        .get_or_init(|| async {
            let owner = owner().await;
            run_migrations(&owner).await.expect("apply migrations");
            let password = Uuid::now_v7().simple().to_string();
            for role in [DbRole::App, DbRole::RealmAdmin, DbRole::LegalHold] {
                ok!(provision_login_role(&owner, role, &password));
            }
            password
        })
        .await;
    ok!(PgPoolOptions::new()
        .max_connections(8)
        .connect_with(options().username(role.name()).password(password)))
}

async fn realm() -> String {
    let realm = format!("t{}", Uuid::now_v7().simple());
    let insert = "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec) \
         VALUES ($1, 'ecosystem', 'optional_step_up', 3600)";
    ok!(as_owner(&realm, insert));
    realm
}

/// Users of [`PROVIDER`] in `realm`, committed.
async fn users<const N: usize>(app: &PgPool, realm: &str) -> [Uuid; N] {
    let mut tx = ok!(begin_realm_tx(app, realm));
    let mut ids = [Uuid::nil(); N];
    for id in &mut ids {
        let external_id = Uuid::now_v7().to_string();
        let user = NewScimUser {
            external_id: &external_id,
            home_region: "KR",
            declared_country: "KR",
        };
        *id = ok!(PgScimStore::new(&mut tx, PROVIDER).create_user(user)).id;
    }
    ok!(tx.commit());
    ids
}

fn sqlstate<T: std::fmt::Debug>(result: Result<T, sqlx::Error>) -> String {
    let err = result.expect_err("statement must fail");
    let code = err.as_database_error().and_then(DatabaseError::code);
    code.unwrap_or_else(|| panic!("not a database error: {err}"))
        .into_owned()
}

/// Starts `n` tasks at the same moment and returns what they return.
async fn race<F>(n: usize, task: impl Fn(usize) -> F) -> Vec<F::Output>
where
    F: Future<Output: Send> + Send + 'static,
{
    let barrier = Arc::new(Barrier::new(n));
    let mut tasks = JoinSet::new();
    for i in 0..n {
        let (barrier, task) = (barrier.clone(), task(i));
        tasks.spawn(async move {
            barrier.wait().await;
            task.await
        });
    }
    tasks.join_all().await
}

fn jwk(kid: &str) -> Value {
    json!({ "kty": "OKP", "crv": "Ed25519", "x": "AA", "kid": kid })
}

fn new_key<'a>(kid: &'a str, public_jwk: &'a Value) -> NewSigningKey<'a> {
    NewSigningKey {
        kid,
        algorithm: SigningAlgorithm::EdDsa,
        public_jwk,
        pkcs8: b"private key document",
    }
}

/// Rotates to a key of its own JWK named `kid`.
async fn rotate(
    store: &PgSigningKeyStore,
    realm: &str,
    kid: &str,
    replaces: Option<&str>,
) -> Result<(), StorageError> {
    let public_jwk = jwk(kid);
    let key = new_key(kid, &public_jwk);
    store.rotate_active_key(realm, key, replaces, MINUTE).await
}

async fn active_kid(store: &PgSigningKeyStore, realm: &str) -> String {
    ok!(store.active_key(realm)).expect("an active key").kid
}

/// Runs `sql` as the schema owner with `$1 = realm`; returns the rows affected.
async fn as_owner(realm: &str, sql: &str) -> Result<u64, sqlx::Error> {
    let query = sqlx::query(AssertSqlSafe(sql.to_owned())).bind(realm);
    let done = query.execute(&owner().await).await?;
    Ok(done.rows_affected())
}

fn signing_keys(app: &PgPool) -> PgSigningKeyStore {
    PgSigningKeyStore::new(app.clone(), KeyEncryptionKey::new(1, &[7; 32]), vec![])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn an_entry_is_consumed_at_most_once() {
    let (app, realm) = (pool(DbRole::App).await, realm().await);
    let store = PgEphemeralStore::new(app.clone());
    let ns = EphemeralNamespace::ParUri;
    let payload = json!({ "client_id": "c1" });
    assert!(ok!(store.put(&realm, ns, "k", &payload, MINUTE)));
    // Taken; the same key in another namespace is another entry.
    assert!(!ok!(store.put(&realm, ns, "k", &json!(1), MINUTE)));
    let other = EphemeralNamespace::DpopJti;
    assert!(ok!(store.put(&realm, other, "k", &json!(2), MINUTE)));
    let active = ok!(store.get_active(&realm, ns, "k"));
    assert_eq!(active.as_ref(), Some(&payload));

    let results = race(8, |_| {
        let (store, realm) = (store.clone(), realm.clone());
        async move { ok!(store.consume_once(&realm, ns, "k")) }
    });
    let won: Vec<Value> = results.await.into_iter().flatten().collect();
    assert_eq!(won, [payload]);

    // Spent, but still taken, and neither pruning nor a plain DELETE frees it.
    assert_eq!(ok!(store.get_active(&realm, ns, "k")), None);
    assert!(!ok!(store.put(&realm, ns, "k", &json!(1), MINUTE)));
    assert_eq!(ok!(store.prune_expired(&realm)), 0);
    let mut tx = ok!(begin_realm_tx(&app, &realm));
    let deleted = ok!(sqlx::query("DELETE FROM ephemeral_state_entries").execute(&mut *tx));
    assert_eq!(deleted.rows_affected(), 0);
    drop(tx);

    // Expired: not readable, not consumable, replaceable, prunable.
    let expire = "UPDATE ephemeral_state_entries SET created_at = now() - interval '2 hours', \
                  expires_at = now() - interval '1 hour' WHERE realm_id = $1";
    assert_eq!(ok!(as_owner(&realm, expire)), 2);
    assert_eq!(ok!(store.get_active(&realm, other, "k")), None);
    assert_eq!(ok!(store.consume_once(&realm, other, "k")), None);
    assert!(ok!(store.put(&realm, ns, "k", &json!(3), MINUTE)));
    assert_eq!(ok!(store.prune_expired(&realm)), 1);
    assert_eq!(ok!(store.consume_once(&realm, ns, "k")), Some(json!(3)));
    refused!(
        store.put(&realm, ns, "z", &json!(1), Duration::ZERO),
        InvalidInput
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_realm_has_one_active_signing_key_through_rotation_and_retirement() {
    let (app, realm) = (pool(DbRole::App).await, realm().await);
    let store = signing_keys(&app);
    assert!(ok!(store.active_key(&realm)).is_none());
    ok!(rotate(&store, &realm, "k1", None));
    let active = ok!(store.active_key(&realm)).unwrap();
    assert_eq!(active.kid, "k1");
    assert_eq!(active.pkcs8.as_slice(), b"private key document");
    assert!(!format!("{active:?}").contains("112"), "{active:?}");
    let sealed = "SELECT FROM realm_signing_keys \
         WHERE realm_id = $1 AND position('private'::bytea IN encrypted_pkcs8) = 0";
    assert_eq!(ok!(as_owner(&realm, sealed)), 1);

    // Eight replicas rotate at once: one wins, and the realm never has two active keys.
    let results = race(8, |n| {
        let (store, realm) = (store.clone(), realm.clone());
        async move { rotate(&store, &realm, &format!("next-{n}"), Some("k1")).await }
    });
    let results = results.await;
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let conflict = |r: &&Result<_, _>| matches!(r, Err(StorageError::Conflict));
    assert_eq!(results.iter().filter(conflict).count(), 7);
    let current = active_kid(&store, &realm).await;
    assert!(current.starts_with("next-"));
    refused!(rotate(&store, &realm, "k9", None), Conflict);
    let raw = "UPDATE realm_signing_keys SET state = 'active', rotated_at = NULL, grace_until = NULL, \
         encrypted_pkcs8 = repeat('x', 17)::bytea, nonce = repeat('x', 12)::bytea \
         WHERE realm_id = $1 AND kid = 'k1'";
    assert_eq!(sqlstate(as_owner(&realm, raw).await), "23505");

    // Both are published; the demoted key has no private material left.
    let published = ok!(store.list_published_jwks(&realm));
    assert_eq!(published.len(), 2);
    assert_eq!(published[0].state, SigningKeyState::VerifyOnly);
    assert_eq!(published[1].state, SigningKeyState::Active);
    assert_eq!(published[0].public_jwk, jwk("k1"));
    let erased = "SELECT FROM realm_signing_keys \
         WHERE realm_id = $1 AND kid = 'k1' AND encrypted_pkcs8 = ''::bytea";
    assert_eq!(ok!(as_owner(&realm, erased)), 1);

    // Neither the signing key nor one within its grace window can be retired.
    let retire = |kid| store.retire_key(&realm, kid);
    refused!(retire(&current), SigningKeyActive);
    refused!(retire("k1"), SigningKeyInGrace);
    refused!(retire("k0"), NotFound);
    let end_grace = "UPDATE realm_signing_keys SET rotated_at = now() - interval '2 hours', \
         grace_until = now() - interval '1 hour' WHERE realm_id = $1 AND kid = 'k1'";
    assert_eq!(ok!(as_owner(&realm, end_grace)), 1);
    assert_eq!(ok!(store.list_published_jwks(&realm)).len(), 1);
    ok!(retire("k1"));
    ok!(retire("k1"));
    refused!(rotate(&store, &realm, "k1", Some(&current)), Conflict);
    // The failed rotation rolled its demotion back.
    assert_eq!(active_kid(&store, &realm).await, current);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn signing_keys_decrypt_only_in_their_row_and_under_their_key_version() {
    let (app, realm, target) = (pool(DbRole::App).await, realm().await, realm().await);
    let store = signing_keys(&app);
    let (k1, k2) = (jwk("k1"), jwk("k2"));
    ok!(rotate(&store, &realm, "k1", None));

    // A private JWK, and one of another kid, are refused.
    let mut private = k2.clone();
    private["d"] = json!("AA");
    for bad in [&private, &k1] {
        refused!(
            store.rotate_active_key(&realm, new_key("k2", bad), Some("k1"), MINUTE),
            InvalidInput
        );
    }

    // Copied to another realm, the row does not decrypt.
    let copy = format!(
        "INSERT INTO realm_signing_keys (realm_id, kid, algorithm, public_jwk, encrypted_pkcs8, \
             nonce, state) \
         SELECT '{target}', kid, algorithm, public_jwk, encrypted_pkcs8, nonce, state \
         FROM realm_signing_keys WHERE realm_id = $1"
    );
    assert_eq!(ok!(as_owner(&realm, &copy)), 1);
    refused!(store.active_key(&target), SigningKeyCrypto);

    // A new key-encryption key: old rows need the old one, new rows use the new one.
    let kek = |version, byte| KeyEncryptionKey::new(version, &[byte; 32]);
    let without_old = PgSigningKeyStore::new(app.clone(), kek(2, 8), vec![]);
    refused!(without_old.active_key(&realm), SigningKeyCrypto);
    let with_old = PgSigningKeyStore::new(app, kek(2, 8), vec![kek(1, 7)]);
    assert_eq!(active_kid(&with_old, &realm).await, "k1");
    ok!(rotate(&with_old, &realm, "k2", Some("k1")));
    assert_eq!(active_kid(&without_old, &realm).await, "k2");
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn verified_domains_route_and_memberships_end() {
    let (app, realm) = (pool(DbRole::App).await, realm().await);
    let [alice] = users(&app, &realm).await;
    let mut tx = ok!(begin_realm_tx(&app, &realm));
    let mut orgs = PgOrganizationStore::new(&mut tx);
    let acme = ok!(orgs.create("acme", "Acme")).id;
    let rival = ok!(orgs.create("rival", "Rival")).id;
    let page = ok!(orgs.list(Some("acme"), 10));
    assert_eq!(page.iter().map(|o| o.id).collect::<Vec<_>>(), [rival]);

    // A squatted claim is replaced; its token no longer verifies.
    ok!(orgs.claim_domain(rival, "acme.example", &[1; 32]));
    ok!(orgs.claim_domain(acme, "ACME.example", &[2; 32]));
    ok!(orgs.set_domain_idp(acme, "acme.example", Some("corp")));
    let email = "Alice@Acme.Example";
    assert_eq!(ok!(orgs.resolve_idp_by_email_domain(email)), None);
    for (org, token) in [(rival, [1; 32]), (rival, [2; 32]), (acme, [1; 32])] {
        refused!(orgs.verify_domain(org, "acme.example", &token), NotFound);
    }
    ok!(orgs.verify_domain(acme, "acme.example", &[2; 32]));
    let route = ok!(orgs.resolve_idp_by_email_domain(email)).unwrap();
    assert_eq!((route.org_id, route.idp_slug.as_str()), (acme, "corp"));
    for other in ["a@sub.acme.example", "a@acme.example.evil", "acme.example"] {
        assert_eq!(ok!(orgs.resolve_idp_by_email_domain(other)), None);
    }
    refused!(orgs.claim_domain(rival, "acme.example", &[3; 32]), Conflict);

    ok!(orgs.set_member(acme, alice, OrganizationRole::Member));
    ok!(orgs.set_member(acme, alice, OrganizationRole::Admin));
    let role = ok!(orgs.member_role(acme, alice));
    assert_eq!(role, Some(OrganizationRole::Admin));
    assert_eq!(ok!(orgs.list_members(acme)).len(), 1);

    // A disabled organization routes nobody and gives nobody a role.
    let disabled = ok!(orgs.update(acme, "Acme Inc", OrganizationStatus::Disabled));
    assert_eq!(ok!(orgs.get(acme)), Some(disabled));
    assert_eq!(ok!(orgs.resolve_idp_by_email_domain(email)), None);
    assert_eq!(ok!(orgs.member_role(acme, alice)), None);
    ok!(orgs.update(acme, "Acme Inc", OrganizationStatus::Active));

    ok!(orgs.revoke_member(acme, alice));
    assert_eq!(ok!(orgs.member_role(acme, alice)), None);
    assert_eq!(ok!(orgs.list_members(acme)).len(), 0);
    refused!(orgs.revoke_member(acme, alice), NotFound);
    ok!(orgs.set_member(acme, alice, OrganizationRole::Owner));

    ok!(orgs.release_domain(acme, "acme.example"));
    assert_eq!(ok!(orgs.list_domains(acme)).len(), 0);
    ok!(orgs.claim_domain(rival, "acme.example", &[3; 32]));
    ok!(tx.commit());

    let mut tx = ok!(begin_realm_tx(&app, &realm));
    let mut orgs = PgOrganizationStore::new(&mut tx);
    refused!(orgs.create("acme", "Acme"), Conflict);
    for (slug, name) in [("Not A Slug", "Name"), ("new", " ")] {
        let mut tx = ok!(begin_realm_tx(&app, &realm));
        let mut orgs = PgOrganizationStore::new(&mut tx);
        refused!(orgs.create(slug, name), InvalidInput);
    }
    for domain in ["localhost", "x_y.example", "-x.example", "a..example"] {
        let mut tx = ok!(begin_realm_tx(&app, &realm));
        let mut orgs = PgOrganizationStore::new(&mut tx);
        refused!(orgs.claim_domain(acme, domain, &[4; 32]), InvalidInput);
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn scim_users_deactivate_and_groups_sync() {
    let (app, realm) = (pool(DbRole::App).await, realm().await);
    let [a, b, c] = users(&app, &realm).await;
    let mut tx = ok!(begin_realm_tx(&app, &realm));
    let mut scim = PgScimStore::new(&mut tx, PROVIDER);
    let user = ok!(scim.get_user(a)).unwrap();
    assert_eq!(
        ok!(scim.list_users(None, Some(&user.external_id), 0, 9)),
        [user]
    );
    assert_eq!(ok!(scim.list_users(None, None, 1, 9)).len(), 2);

    assert!(!ok!(scim.set_user_active(a, false)).active);
    assert!(!ok!(scim.set_user_active(a, false)).active);
    let version = "SELECT session_version FROM subjects WHERE sub = $1";
    let version: i64 = ok!(sqlx::query_scalar(version).bind(a).fetch_one(&mut *tx));
    assert_eq!(version, 2, "sessions end once");
    // Another provider's client neither sees nor changes the user.
    let mut foreign = PgScimStore::new(&mut tx, "b2b_oidc:other");
    assert_eq!(ok!(foreign.get_user(a)), None);
    refused!(foreign.set_user_active(a, true), NotFound);

    let mut scim = PgScimStore::new(&mut tx, PROVIDER);
    assert!(ok!(scim.set_user_active(a, true)).active);
    let group = ok!(scim.create_group("Engineering", Some("ext-1")));
    refused!(scim.create_group("Engineering", None), Conflict);
    assert_eq!(ok!(scim.sync_group_members(group.id, &[a, b, b])), (2, 0));
    assert_eq!(ok!(scim.sync_group_members(group.id, &[b, c])), (1, 1));
    assert_eq!(ok!(scim.group_members(group.id)), [b, c]);
    assert_eq!(ok!(scim.add_group_members(group.id, &[a, b])), 1);
    assert_eq!(ok!(scim.remove_group_members(group.id, &[b, b])), 1);
    assert_eq!(ok!(scim.group_members(group.id)), [a, c]);

    let renamed = ok!(scim.update_group(group.id, "Platform", None));
    assert_eq!(ok!(scim.list_groups(0, 10)), [renamed]);
    ok!(scim.deactivate_group(group.id));
    assert_eq!(ok!(scim.list_groups(0, 10)).len(), 0);
    assert!(!ok!(scim.get_group(group.id)).unwrap().active);
    refused!(scim.add_group_members(group.id, &[a]), NotFound);
    let revived = ok!(scim.create_group("Platform", None));
    assert_eq!(revived.id, group.id);
    assert_eq!(ok!(scim.group_members(group.id)).len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_bucket_blocks_over_the_limit_and_starts_again() {
    let (app, realm) = (pool(DbRole::App).await, realm().await);
    let store = PgRateLimitStore::new(app);
    let hit = || async { ok!(store.check_and_increment(&realm, "ip", LIMIT)) };
    let first = |d: RateLimitDecision| (d.allowed, d.remaining, d.retry_after_secs) == (true, 4, 0);
    assert!(first(hit().await));
    let results = race(12, |_| {
        let (store, realm) = (store.clone(), realm.clone());
        async move { ok!(store.check_and_increment(&realm, "ip", LIMIT)) }
    });
    let (allowed, blocked): (Vec<_>, Vec<_>) = results.await.into_iter().partition(|d| d.allowed);
    assert_eq!(allowed.len(), 4);
    let retry =
        |d: &RateLimitDecision| d.remaining == 0 && (290..=300).contains(&d.retry_after_secs);
    assert!(blocked.iter().all(retry), "{blocked:?}");
    assert!(ok!(store.check_and_increment(&realm, "other", LIMIT)).allowed);

    // Neither the end of the window alone nor anything but the end of the block reopens it.
    let shift = async |column: &str| {
        let sql = format!(
            "UPDATE auth_rate_limit_buckets SET {column} = now() - interval '61 s' \
             WHERE realm_id = $1 AND bucket_key = 'ip'"
        );
        ok!(as_owner(&realm, &sql));
    };
    shift("window_start").await;
    assert!(!hit().await.allowed);
    shift("blocked_until").await;
    assert!(first(hit().await));
    // A window that ends without a block starts the count again.
    hit().await;
    shift("window_start").await;
    assert!(first(hit().await));

    let none = RateLimitPolicy { limit: 0, ..LIMIT };
    refused!(store.check_and_increment(&realm, "ip", none), InvalidInput);
}

/// One row in each of `TABLES`, written through the stores.
async fn seed(app: &PgPool, realm: &str) -> (Uuid, Uuid, Uuid) {
    let [user] = users(app, realm).await;
    let ns = EphemeralNamespace::Consent;
    let ephemeral = PgEphemeralStore::new(app.clone());
    assert!(ok!(ephemeral.put(realm, ns, "k", &json!({}), MINUTE)));
    ok!(rotate(&signing_keys(app), realm, "k1", None));
    let limits = PgRateLimitStore::new(app.clone());
    ok!(limits.check_and_increment(realm, "k", LIMIT));
    let mut tx = ok!(begin_realm_tx(app, realm));
    let mut orgs = PgOrganizationStore::new(&mut tx);
    let org = ok!(orgs.create("acme", "Acme")).id;
    ok!(orgs.claim_domain(org, "acme.example", &[1; 32]));
    ok!(orgs.set_member(org, user, OrganizationRole::Owner));
    let mut scim = PgScimStore::new(&mut tx, PROVIDER);
    let group = ok!(scim.create_group("Everyone", None)).id;
    ok!(scim.add_group_members(group, &[user]));
    ok!(tx.commit());
    (user, org, group)
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn realms_do_not_reach_each_other() {
    let app = pool(DbRole::App).await;
    let (here, there) = (realm().await, realm().await);
    let (user, org, group) = seed(&app, &here).await;
    let (foreign_user, foreign_org, foreign_group) = seed(&app, &there).await;

    for table in TABLES.split(' ') {
        let count = format!("SELECT count(*), count(*) FILTER (WHERE realm_id <> $1) FROM {table}");
        let count = || sqlx::query_as::<_, (i64, i64)>(AssertSqlSafe(count.clone())).bind(&here);
        let mut tx = ok!(begin_realm_tx(&app, &here));
        assert_eq!(ok!(count().fetch_one(&mut *tx)), (1, 0), "{table}");
        // A row cannot be moved to the other realm, and only two tables allow DELETE.
        for sql in [
            format!("UPDATE {table} SET realm_id = '{there}'"),
            format!("TRUNCATE {table}"),
        ] {
            ok!(sqlx::query("SAVEPOINT s").execute(&mut *tx));
            let result = sqlx::query(AssertSqlSafe(sql)).execute(&mut *tx).await;
            assert_eq!(sqlstate(result), DENIED, "{table}");
            ok!(sqlx::query("ROLLBACK TO s").execute(&mut *tx));
        }
        let deletable = "SELECT has_table_privilege(current_user, $1, 'DELETE')";
        let deletable: bool = ok!(sqlx::query_scalar(deletable).bind(table).fetch_one(&app));
        let expected = ["ephemeral_state_entries", "organization_domains"].contains(&table);
        assert_eq!(deletable, expected, "{table}");
        drop(tx);
        // No realm context: no rows. Another server role: no privilege.
        assert_eq!(ok!(count().fetch_one(&app)), (0, 0), "{table}");
        for role in [DbRole::RealmAdmin, DbRole::LegalHold] {
            let mut tx = ok!(begin_realm_tx(&pool(role).await, &here));
            let read = count().fetch_one(&mut *tx).await;
            assert_eq!(sqlstate(read), DENIED, "{table} {role:?}");
        }
    }

    // Through the stores: a foreign parent or subject is not found, from either side.
    for (org, user) in [(foreign_org, user), (org, foreign_user)] {
        let mut tx = ok!(begin_realm_tx(&app, &here));
        let mut orgs = PgOrganizationStore::new(&mut tx);
        refused!(
            orgs.set_member(org, user, OrganizationRole::Owner),
            NotFound
        );
    }
    for (group, user) in [(foreign_group, user), (group, foreign_user)] {
        let mut tx = ok!(begin_realm_tx(&app, &here));
        let mut scim = PgScimStore::new(&mut tx, PROVIDER);
        refused!(scim.add_group_members(group, &[user]), NotFound);
    }
    let mut tx = ok!(begin_realm_tx(&app, &here));
    let mut scim = PgScimStore::new(&mut tx, PROVIDER);
    assert_eq!(ok!(scim.get_user(foreign_user)), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn an_entry_that_expires_while_its_lock_is_waited_for_is_gone() {
    let (app, owner, realm) = (pool(DbRole::App).await, owner().await, realm().await);
    let (store, ns) = (PgEphemeralStore::new(app), EphemeralNamespace::DeviceCode);
    let brief = Duration::from_millis(1500);
    for key in ["taken", "changed"] {
        assert!(ok!(store.put(&realm, ns, key, &json!(1), brief)));
    }
    // Somebody holds both and changes nothing, so that no condition is judged again.
    let mut holder = ok!(owner.begin());
    let hold = "SELECT FROM ephemeral_state_entries WHERE realm_id = $1 FOR UPDATE";
    let locked = ok!(sqlx::query(hold).bind(&realm).execute(&mut *holder));
    assert_eq!(locked.rows_affected(), 2);
    let taken = tokio::spawn({
        let (store, realm) = (store.clone(), realm.clone());
        async move { ok!(store.consume_once(&realm, ns, "taken")) }
    });
    let changed = tokio::spawn({
        let (store, realm) = (store.clone(), realm.clone());
        let change = |_| (EphemeralStep::Replace(json!(2)), ());
        async move { ok!(store.update(&realm, ns, "changed", change)) }
    });
    tokio::time::sleep(brief + Duration::from_millis(300)).await;
    assert!(!taken.is_finished() && !changed.is_finished());
    ok!(holder.rollback());
    assert_eq!(ok!(taken), None);
    assert_eq!(ok!(changed), None);
    let untouched = "SELECT FROM ephemeral_state_entries \
         WHERE realm_id = $1 AND consumed_at IS NULL AND payload = '1'";
    assert_eq!(ok!(as_owner(&realm, untouched)), 2);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_rotation_happens_with_the_transaction_it_is_part_of() {
    let (app, realm) = (pool(DbRole::App).await, realm().await);
    let store = signing_keys(&app);
    ok!(rotate(&store, &realm, "k1", None));
    let public_jwk = jwk("k2");
    for commit in [false, true] {
        let mut tx = ok!(begin_realm_tx(&app, &realm));
        let key = new_key("k2", &public_jwk);
        ok!(store.rotate_active_key_in(&mut tx, &realm, key, Some("k1"), MINUTE));
        if commit {
            ok!(tx.commit());
        } else {
            ok!(tx.rollback());
        }
        let active = active_kid(&store, &realm).await;
        assert_eq!(active, if commit { "k2" } else { "k1" });
    }
    let end_grace = "UPDATE realm_signing_keys SET rotated_at = now() - interval '2 hours', \
         grace_until = now() - interval '1 hour' WHERE realm_id = $1 AND kid = 'k1'";
    assert_eq!(ok!(as_owner(&realm, end_grace)), 1);
    let mut tx = ok!(begin_realm_tx(&app, &realm));
    assert_eq!(ok!(store.due_keys_in(&mut tx)), ["k1"]);
    assert!(ok!(store.retire_key_in(&mut tx, "k1")));
    assert!(!ok!(store.retire_key_in(&mut tx, "k1")));
    ok!(tx.rollback());
    let keys = ok!(store.list_keys(&realm));
    let keys: Vec<_> = keys.iter().map(|key| (&*key.kid, key.state)).collect();
    let (verify_only, active) = (SigningKeyState::VerifyOnly, SigningKeyState::Active);
    assert_eq!(keys, [("k1", verify_only), ("k2", active)]);
}
