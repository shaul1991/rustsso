//! SEC-21 / SEC-22 / SEC-23 against a live PostgreSQL 16.
//!
//! `DATABASE_URL` must name a role that owns the schema and may create roles (a superuser in
//! CI). The services themselves connect as the non-superuser roles `rustsso_app` and, for
//! SCIM, `rustsso_realm_admin`.
//!
//! Without `DATABASE_URL` at build time these tests are reported as ignored. In CI that is a
//! failure: see `live_tests_are_not_skipped_in_ci`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_crypto::hash::sha256;
use sso_crypto::{SecretBytes, SigningAlgorithm, SigningKey, VerifyingKey};
use sso_domain::{
    Actor, ActorChain, ActorKind, Audience, AuthMethod, CountryCode, Principal, RealmId, Scope,
    VerificationClaimKind,
};
use sso_federation::{
    AppState, ConsentService, DeprovisionTrigger, Error, FederatedIdp, FederatedKeyResolver,
    FederationBroker, IdpTrustContext, ImpossibleTravelDetector, ImpossibleTravelService, KeyPin,
    KeyedHasher, KrIdentity, KrIdentityService, KrIdentityVerifier, KrVerificationRejected,
    LoginLocation, MonotonicClock, PairwiseSubGenerator, PhoneNumber, RegionDecision, RegionDenial,
    RegionalComplianceService, RegionalPolicy, SamlSignatureInvalid, SamlSignatureVerifier,
    ScimService, SignedAssertion, SmsLimitScope, SmsLimits, SmsRateLimiter, SmsRequest,
    TravelDecision, router, scim_token_sha256_hex,
};
use sso_storage::{DbRole, begin_realm_tx, begin_tenant_tx, provision_login_role, run_migrations};
use time::format_description::well_known::Rfc3339;
use time::{Date, OffsetDateTime};
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use uuid::Uuid;

// Realms of this test binary, so that it never changes the rows other crates' tests rely on.
const REALM: &str = "fed-ecosystem";
const SMS_REALMS: [(&str, i32); 6] = [
    ("fed-sms-phone", 1000),
    ("fed-sms-hour", 1000),
    ("fed-sms-ip", 1000),
    ("fed-sms-daily", 10),
    ("fed-sms-zero", 0),
    ("fed-sms-off", 1000),
];

const ISSUER: &str = "https://login.partner.example";
const IDP_CLIENT_ID: &str = "rustsso-at-partner";
const NONCE: &str = "n-0S6_WzA2Mj";
const SP_ENTITY_ID: &str = "https://sso.example.com/realms/fed-ecosystem";
const ACS_URL: &str = "https://sso.example.com/realms/fed-ecosystem/federation/callback";
const SAML_REQUEST_ID: &str = "_req-1";

struct Passwords {
    app: String,
    realm_admin: String,
}

static BOOTSTRAP: OnceCell<Passwords> = OnceCell::const_new();

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must point at a PostgreSQL 16 database")
}

async fn owner_pool() -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url())
        .await
        .expect("connect as the DATABASE_URL role")
}

/// Migrates, seeds this binary's realms and enables login for the roles it uses, once.
async fn bootstrap() -> &'static Passwords {
    BOOTSTRAP
        .get_or_init(|| async {
            let owner = owner_pool().await;
            run_migrations(&owner).await.expect("apply migrations");
            let mut realms = vec![(REALM, 0)];
            realms.extend(SMS_REALMS);
            for (realm, sms_daily_cap) in realms {
                sqlx::query(
                    "INSERT INTO realms \
                         (realm_id, kind, mfa_policy, session_idle_sec, sms_daily_cap) \
                     VALUES ($1, 'ecosystem', 'optional_step_up', 3600, $2) \
                     ON CONFLICT (realm_id) DO UPDATE SET sms_daily_cap = EXCLUDED.sms_daily_cap",
                )
                .bind(realm)
                .bind(sms_daily_cap)
                .execute(&owner)
                .await
                .expect("seed realms");
            }

            let password = || Uuid::new_v4().simple().to_string();
            let passwords = Passwords {
                app: password(),
                realm_admin: password(),
            };
            for (role, password) in [
                (DbRole::App, &passwords.app),
                (DbRole::RealmAdmin, &passwords.realm_admin),
            ] {
                provision_login_role(&owner, role, password).await.unwrap();
            }
            owner.close().await;
            passwords
        })
        .await
}

async fn role_pool(role: DbRole, max_connections: u32) -> PgPool {
    let passwords = bootstrap().await;
    let password = match role {
        DbRole::App => &passwords.app,
        DbRole::RealmAdmin => &passwords.realm_admin,
        DbRole::LegalHold => unreachable!("not used by this crate"),
    };
    let options = PgConnectOptions::from_str(&database_url())
        .expect("parse DATABASE_URL")
        .username(role.name())
        .password(password);
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options)
        .await
        .unwrap_or_else(|err| panic!("connect as {}: {err}", role.name()));
    let bypasses_rls: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !bypasses_rls,
        "the services must not run as a role that bypasses RLS"
    );
    pool
}

async fn app_pool() -> PgPool {
    role_pool(DbRole::App, 8).await
}

fn key(seed: u8) -> KeyedHasher {
    KeyedHasher::new(&SecretBytes::new(vec![seed; 32])).unwrap()
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn scopes(names: &[&str]) -> BTreeSet<Scope> {
    names
        .iter()
        .map(|name| Scope::new(*name).unwrap())
        .collect()
}

/// `sub` calling for itself, on the session it was seeded with (`session_version` 1).
fn principal(sub: Uuid) -> Principal {
    Principal {
        sub,
        act: None,
        realm: RealmId::new(REALM).unwrap(),
        tenant_id: None,
        aud: Audience::new("api:account").unwrap(),
        scopes: BTreeSet::new(),
        auth_method: AuthMethod::Passkey,
        imp_ro: false,
    }
}

fn country(code: &str) -> CountryCode {
    CountryCode::new(code).unwrap()
}

async fn seed_subject(app: &PgPool, home_region: &str, declared_country: &str) -> Uuid {
    let sub = Uuid::new_v4();
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query(
        "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
         VALUES ($1, $2, 'active', $3, $4)",
    )
    .bind(sub)
    .bind(REALM)
    .bind(home_region)
    .bind(declared_country)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    sub
}

/// Registers a client and returns its id.
async fn seed_client(app: &PgPool, tier: &str, allowed_scopes: &[&str]) -> String {
    let client_id = unique("app");
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query(
        "INSERT INTO clients \
             (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes, \
              pairwise_sector, auth_methods, config_sha256) \
         VALUES ($1, $2, $3, $4, '{https://app.example/cb}', $5, $6, '{passkey}', $7)",
    )
    .bind(&client_id)
    .bind(REALM)
    .bind(tier)
    .bind(format!("api:{client_id}"))
    .bind(allowed_scopes)
    .bind(format!("{client_id}.example"))
    .bind("0".repeat(64))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    client_id
}

async fn seed_refresh_family(app: &PgPool, sub: Uuid, client_id: &str) -> Uuid {
    let family_id = Uuid::new_v4();
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query(
        "INSERT INTO refresh_token_families \
             (family_id, realm_id, sub, client_id, current_token_hash, expires_at) \
         VALUES ($1, $2, $3, $4, $5, now() + interval '1 day')",
    )
    .bind(family_id)
    .bind(REALM)
    .bind(sub)
    .bind(client_id)
    .bind(&sha256(family_id.as_bytes())[..])
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    family_id
}

/// `(revoked, revoke_reason)` of a family.
async fn family_state(app: &PgPool, family_id: Uuid) -> (bool, Option<String>) {
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query_as("SELECT revoked, revoke_reason FROM refresh_token_families WHERE family_id = $1")
        .bind(family_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
}

/// `(status, session_version)` of a subject.
async fn subject_state(app: &PgPool, sub: Uuid) -> (String, i64) {
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query_as("SELECT status, session_version FROM subjects WHERE sub = $1")
        .bind(sub)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
}

/// A machine identity owned by `owner`, valid for a day.
async fn seed_nhi(app: &PgPool, owner: Uuid) -> Uuid {
    let nhi_id = Uuid::new_v4();
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query(
        "INSERT INTO nhi_principals (nhi_id, realm_id, kind, name, owner_sub, \
             allowed_scopes, allowed_audiences, expires_at) \
         VALUES ($1, $2, 'ai_agent', $3, $4, '{orders:read}', '{api:orders}', \
                 now() + interval '1 day')",
    )
    .bind(nhi_id)
    .bind(REALM)
    .bind(unique("agent"))
    .bind(owner)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    nhi_id
}

async fn nhi_revoked(app: &PgPool, nhi_id: Uuid) -> bool {
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM nhi_principals WHERE nhi_id = $1")
        .bind(nhi_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
}

async fn seed_tenant(app: &PgPool, home_region: &str) -> Uuid {
    let tenant_id = Uuid::new_v4();
    let mut tx = begin_tenant_tx(app, REALM, tenant_id).await.unwrap();
    sqlx::query(
        "INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status) \
         VALUES ($1, $2, 'b2b_partner', $3, 'active')",
    )
    .bind(tenant_id)
    .bind(REALM)
    .bind(home_region)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    tenant_id
}

async fn seed_membership(app: &PgPool, tenant_id: Uuid, sub: Uuid) {
    let mut tx = begin_tenant_tx(app, REALM, tenant_id).await.unwrap();
    sqlx::query(
        "INSERT INTO tenant_memberships \
             (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions, \
              granted_by_sub) \
         VALUES ($1, $2, $3, $4, 'partner-portal', 'member', '{orders:read}', $4)",
    )
    .bind(Uuid::new_v4())
    .bind(REALM)
    .bind(tenant_id)
    .bind(sub)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// Live memberships of the subject in the tenant.
async fn live_memberships(app: &PgPool, tenant_id: Uuid, sub: Uuid) -> i64 {
    let mut tx = begin_tenant_tx(app, REALM, tenant_id).await.unwrap();
    sqlx::query_scalar(
        "SELECT count(*) FROM tenant_memberships WHERE sub = $1 AND revoked_at IS NULL",
    )
    .bind(sub)
    .fetch_one(&mut *tx)
    .await
    .unwrap()
}

/// Registers an identity provider for the tenant and returns its `fed_id`.
async fn seed_idp(
    app: &PgPool,
    tenant_id: Uuid,
    protocol: &str,
    scim_enabled: bool,
    config: Value,
) -> String {
    let fed_id = unique("idp");
    let mut tx = begin_tenant_tx(app, REALM, tenant_id).await.unwrap();
    sqlx::query(
        "INSERT INTO federated_idps \
             (fed_id, realm_id, tenant_id, protocol, issuer_url, config_json, scim_enabled, \
              config_sha256) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&fed_id)
    .bind(REALM)
    .bind(tenant_id)
    .bind(protocol)
    .bind(ISSUER)
    .bind(config)
    .bind(scim_enabled)
    .bind("0".repeat(64))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    fed_id
}

/// The OIDC configuration of a provider that signs with the shared partner key.
fn oidc_config(domains: &[&str]) -> Value {
    oidc_config_pinned_to(domains, partner_key())
}

fn oidc_config_pinned_to(domains: &[&str], key: &SigningKey) -> Value {
    json!({
        "client_id": IDP_CLIENT_ID,
        "allowed_domains": domains,
        "jit_country": "KR",
        "key_pins": [KeyPin::of_oidc_key(key.verifying_key()).unwrap().to_hex()],
    })
}

/// The signing key of the partner identity provider most tests use.
fn partner_key() -> &'static SigningKey {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    KEY.get_or_init(|| SigningKey::generate(SigningAlgorithm::EdDsa).unwrap())
}

/// A key source that offers every key it has to whoever asks: the pins of the registered
/// provider are what must keep them apart.
struct AnyKey(Vec<VerifyingKey>);

impl FederatedKeyResolver for AnyKey {
    fn oidc_keys(&self, _idp: &IdpTrustContext) -> Vec<VerifyingKey> {
        self.0.clone()
    }
}

/// A broker whose key source knows the shared partner key.
fn broker_for(app: PgPool) -> FederationBroker {
    FederationBroker::new(app, key(1)).with_oidc_key_resolver(Arc::new(AnyKey(vec![
        partner_key().verifying_key().clone(),
    ])))
}

/// An audit event as the tests read it.
#[derive(Debug)]
struct Event {
    outcome: String,
    subject: Option<Uuid>,
    ip_country: Option<String>,
    metadata: Value,
}

/// Events of `event_type` in `realm` after `after`, in the realm scope or one tenant's.
async fn events(
    app: &PgPool,
    realm: &str,
    tenant_id: Option<Uuid>,
    event_type: &str,
    after: i64,
) -> Vec<Event> {
    let mut tx = match tenant_id {
        Some(tenant_id) => begin_tenant_tx(app, realm, tenant_id).await.unwrap(),
        None => begin_realm_tx(app, realm).await.unwrap(),
    };
    let rows: Vec<(String, Option<Uuid>, Option<String>, Value)> = sqlx::query_as(
        "SELECT outcome, subject_sub, ip_country, metadata FROM audit_events \
         WHERE event_type = $1 AND event_id > $2 ORDER BY event_id",
    )
    .bind(event_type)
    .bind(after)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(outcome, subject, ip_country, metadata)| Event {
            outcome,
            subject,
            ip_country,
            metadata,
        })
        .collect()
}

async fn events_about(app: &PgPool, sub: Uuid, event_type: &str) -> Vec<Event> {
    let mut all = events(app, REALM, None, event_type, 0).await;
    all.retain(|event| event.subject == Some(sub));
    all
}

/// The highest audit event id so far, read as the schema owner.
async fn audit_high_water_mark() -> i64 {
    let owner = owner_pool().await;
    let mark = sqlx::query_scalar("SELECT COALESCE(max(event_id), 0) FROM audit_events")
        .fetch_one(&owner)
        .await
        .unwrap();
    owner.close().await;
    mark
}

#[test]
fn live_tests_are_not_skipped_in_ci() {
    if std::env::var_os("CI").is_some() {
        assert!(
            cfg!(live_pg) && std::env::var_os("DATABASE_URL").is_some(),
            "CI must run the live PostgreSQL tests: DATABASE_URL was not set at build and run time"
        );
    }
}

// ---------------------------------------------------------------------------------------
// SEC-21: third-party consent and pairwise subjects
// ---------------------------------------------------------------------------------------

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn third_party_scopes_without_consent_are_refused() {
    let app = app_pool().await;
    let consent = ConsentService::new(app.clone());
    let sub = seed_subject(&app, "KR", "KR").await;
    let third_party = seed_client(
        &app,
        "third_party_untrusted",
        &["openid", "profile", "payments:read"],
    )
    .await;
    let first_party = seed_client(&app, "first_party", &["openid", "profile"]).await;

    // Nothing consented: every scope is refused, and the refusal is audited.
    let refused = consent
        .require_consent(REALM, sub, &third_party, &scopes(&["openid", "profile"]))
        .await
        .unwrap_err();
    assert_eq!(refused.status_and_code().0, StatusCode::FORBIDDEN);
    let Error::ConsentRequired { missing } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(missing, ["openid", "profile"]);
    let audited = events_about(&app, sub, "consent.required").await;
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0].outcome, "deny");
    assert_eq!(audited[0].metadata["client_id"], third_party);

    consent
        .grant(
            &principal(sub),
            1,
            &third_party,
            &scopes(&["openid", "profile"]),
            &country("KR"),
            "v1",
        )
        .await
        .unwrap();
    consent
        .require_consent(REALM, sub, &third_party, &scopes(&["openid"]))
        .await
        .unwrap();
    consent
        .require_consent(REALM, sub, &third_party, &scopes(&["openid", "profile"]))
        .await
        .unwrap();

    // A scope beyond the consent is refused even next to consented ones.
    let refused = consent
        .require_consent(
            REALM,
            sub,
            &third_party,
            &scopes(&["openid", "payments:read"]),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, Error::ConsentRequired { missing } if missing == &["payments:read"]),
        "{refused:?}"
    );

    // Consent is per client and per subject.
    let other_client = seed_client(&app, "third_party_untrusted", &["openid"]).await;
    let other_sub = seed_subject(&app, "KR", "KR").await;
    for (who, client) in [(sub, &other_client), (other_sub, &third_party)] {
        assert!(matches!(
            consent
                .require_consent(REALM, who, client, &scopes(&["openid"]))
                .await,
            Err(Error::ConsentRequired { .. })
        ));
    }

    // A client cannot be consented to more than it is registered for.
    assert!(matches!(
        consent
            .grant(
                &principal(sub),
                1,
                &third_party,
                &scopes(&["admin"]),
                &country("KR"),
                "v1"
            )
            .await,
        Err(Error::ScopeNotAllowed)
    ));
    // First-party clients need no consent; unknown clients and subjects get nothing.
    consent
        .require_consent(REALM, sub, &first_party, &scopes(&["openid", "profile"]))
        .await
        .unwrap();
    assert!(matches!(
        consent
            .require_consent(REALM, sub, "no-such-client", &scopes(&["openid"]))
            .await,
        Err(Error::ClientNotFound)
    ));
    assert!(matches!(
        consent
            .require_consent(REALM, Uuid::new_v4(), &third_party, &scopes(&["openid"]))
            .await,
        Err(Error::SubjectNotFound)
    ));
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn revoking_consent_revokes_the_clients_refresh_families() {
    let app = app_pool().await;
    let consent = ConsentService::new(app.clone());
    let sub = seed_subject(&app, "KR", "KR").await;
    let client_a = seed_client(&app, "third_party_untrusted", &["openid", "profile"]).await;
    let client_b = seed_client(&app, "third_party_untrusted", &["openid"]).await;
    for client in [&client_a, &client_b] {
        consent
            .grant(
                &principal(sub),
                1,
                client,
                &scopes(&["openid"]),
                &country("KR"),
                "v1",
            )
            .await
            .unwrap();
    }
    let families_a = [
        seed_refresh_family(&app, sub, &client_a).await,
        seed_refresh_family(&app, sub, &client_a).await,
    ];
    let family_b = seed_refresh_family(&app, sub, &client_b).await;

    let revocation = consent.revoke(&principal(sub), 1, &client_a).await.unwrap();
    assert_eq!(revocation.consents_revoked, 1);
    assert_eq!(revocation.refresh_families_revoked, 2);

    for family in families_a {
        assert_eq!(
            family_state(&app, family).await,
            (true, Some("consent_revoked".into()))
        );
    }
    assert_eq!(family_state(&app, family_b).await, (false, None));
    // The client is cut off at once; the other client is untouched.
    assert!(matches!(
        consent
            .require_consent(REALM, sub, &client_a, &scopes(&["openid"]))
            .await,
        Err(Error::ConsentRequired { .. })
    ));
    consent
        .require_consent(REALM, sub, &client_b, &scopes(&["openid"]))
        .await
        .unwrap();

    let (revoked_after_grant,): (bool,) = {
        let mut tx = begin_realm_tx(&app, REALM).await.unwrap();
        sqlx::query_as(
            "SELECT bool_and(revoked_at >= granted_at) FROM consent_records \
             WHERE sub = $1 AND client_id = $2",
        )
        .bind(sub)
        .bind(&client_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    };
    assert!(revoked_after_grant);
    let audited = events_about(&app, sub, "consent.revoked").await;
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0].metadata["refresh_families_revoked"], 2);

    // Nothing left to revoke: a no-op without another audit event.
    let again = consent.revoke(&principal(sub), 1, &client_a).await.unwrap();
    assert_eq!(
        (again.consents_revoked, again.refresh_families_revoked),
        (0, 0)
    );
    assert_eq!(events_about(&app, sub, "consent.revoked").await.len(), 1);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_revocation_waits_for_an_issuance_in_flight_and_then_revokes_it() {
    let app = app_pool().await;
    let consent = ConsentService::new(app.clone());
    let sub = seed_subject(&app, "KR", "KR").await;
    let client = seed_client(&app, "third_party_untrusted", &["openid"]).await;
    consent
        .grant(
            &principal(sub),
            1,
            &client,
            &scopes(&["openid"]),
            &country("KR"),
            "v1",
        )
        .await
        .unwrap();

    // A token issuance: consent checked and the family written in one transaction.
    let mut issuing = begin_realm_tx(&app, REALM).await.unwrap();
    ConsentService::require_consent_tx(&mut issuing, sub, &client, &scopes(&["openid"]))
        .await
        .unwrap();

    let revoking = {
        let (consent, client) = (consent.clone(), client.clone());
        tokio::spawn(async move { consent.revoke(&principal(sub), 1, &client).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !revoking.is_finished(),
        "the revocation did not wait for the subject lock"
    );

    let family_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO refresh_token_families \
             (family_id, realm_id, sub, client_id, current_token_hash, expires_at) \
         VALUES ($1, $2, $3, $4, $5, now() + interval '1 day')",
    )
    .bind(family_id)
    .bind(REALM)
    .bind(sub)
    .bind(&client)
    .bind(&sha256(family_id.as_bytes())[..])
    .execute(&mut *issuing)
    .await
    .unwrap();
    issuing.commit().await.unwrap();

    let revocation = revoking.await.unwrap().unwrap();
    assert_eq!(revocation.refresh_families_revoked, 1);
    assert!(family_state(&app, family_id).await.0);
}

async fn set_subject(app: &PgPool, sub: Uuid, status: &str, session_version: i64) {
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query(
        "UPDATE subjects SET status = $2, session_version = $3, \
             deleted_at = CASE WHEN $2 = 'deleted' THEN now() END \
         WHERE sub = $1",
    )
    .bind(sub)
    .bind(status)
    .bind(session_version)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// `(live consents, live refresh families)` of the subject for the client.
async fn consent_state(app: &PgPool, sub: Uuid, client_id: &str) -> (i64, i64) {
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM consent_records \
                 WHERE sub = $1 AND client_id = $2 AND revoked_at IS NULL), \
                (SELECT count(*) FROM refresh_token_families \
                 WHERE sub = $1 AND client_id = $2 AND NOT revoked)",
    )
    .bind(sub)
    .bind(client_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap()
}

// SEC-21: consent is the subject's own, on a live session. Nobody grants or withdraws it for
// the subject, and neither does a subject that is suspended, deleted or signed out.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn only_the_subject_on_its_current_session_grants_or_revokes_consent() {
    let app = app_pool().await;
    let consent = ConsentService::new(app.clone());
    let sub = seed_subject(&app, "KR", "KR").await;
    let client = seed_client(&app, "third_party_untrusted", &["openid"]).await;
    let openid = scopes(&["openid"]);
    let kr = country("KR");
    consent
        .grant(&principal(sub), 1, &client, &openid, &kr, "v1")
        .await
        .unwrap();
    seed_refresh_family(&app, sub, &client).await;

    // Delegated and impersonating callers: 403, both ways.
    let admin = Actor {
        sub: Uuid::new_v4(),
        kind: ActorKind::AdminImpersonation,
    };
    let agent = Actor {
        sub: Uuid::new_v4(),
        kind: ActorKind::AiAgent,
    };
    let delegated = [
        Principal {
            act: Some(ActorChain::new(vec![admin]).unwrap()),
            ..principal(sub)
        },
        Principal {
            act: Some(ActorChain::new(vec![agent, admin]).unwrap()),
            ..principal(sub)
        },
        Principal {
            imp_ro: true,
            ..principal(sub)
        },
        Principal {
            act: Some(ActorChain::new(vec![admin]).unwrap()),
            imp_ro: true,
            ..principal(sub)
        },
    ];
    for caller in &delegated {
        let granted = consent
            .grant(caller, 1, &client, &openid, &kr, "v2")
            .await
            .unwrap_err();
        assert!(
            matches!(granted, Error::DelegatedCallerForbidden),
            "{granted:?}"
        );
        assert_eq!(granted.status_and_code().0, StatusCode::FORBIDDEN);
        let revoked = consent.revoke(caller, 1, &client).await.unwrap_err();
        assert!(
            matches!(revoked, Error::DelegatedCallerForbidden),
            "{revoked:?}"
        );
        assert_eq!(revoked.status_and_code().0, StatusCode::FORBIDDEN);
    }
    assert_eq!(consent_state(&app, sub, &client).await, (1, 1));
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_stale_session_or_an_inactive_subject_neither_grants_nor_revokes_consent() {
    let app = app_pool().await;
    let consent = ConsentService::new(app.clone());
    let sub = seed_subject(&app, "KR", "KR").await;
    let client = seed_client(&app, "third_party_untrusted", &["openid"]).await;
    let openid = scopes(&["openid"]);
    let kr = country("KR");
    consent
        .grant(&principal(sub), 1, &client, &openid, &kr, "v1")
        .await
        .unwrap();
    seed_refresh_family(&app, sub, &client).await;

    // A session that is not the subject's current one: older, or not issued yet.
    set_subject(&app, sub, "active", 3).await;
    for stale in [1, 2, 4] {
        let granted = consent
            .grant(&principal(sub), stale, &client, &openid, &kr, "v2")
            .await
            .unwrap_err();
        assert!(matches!(granted, Error::SessionSuperseded), "{granted:?}");
        assert_eq!(granted.status_and_code().0, StatusCode::UNAUTHORIZED);
        let revoked = consent
            .revoke(&principal(sub), stale, &client)
            .await
            .unwrap_err();
        assert!(matches!(revoked, Error::SessionSuperseded), "{revoked:?}");
    }
    assert_eq!(consent_state(&app, sub, &client).await, (1, 1));

    // A subject that is not active, even on the right session version.
    for status in ["suspended", "deleted"] {
        set_subject(&app, sub, status, 3).await;
        assert!(matches!(
            consent
                .grant(&principal(sub), 3, &client, &openid, &kr, "v2")
                .await,
            Err(Error::SubjectNotFound)
        ));
        assert!(matches!(
            consent.revoke(&principal(sub), 3, &client).await,
            Err(Error::SubjectNotFound)
        ));
        assert_eq!(consent_state(&app, sub, &client).await, (1, 1), "{status}");
    }
    // Another realm's principal names a subject that realm does not have.
    let elsewhere = Principal {
        realm: RealmId::new(SMS_REALMS[0].0).unwrap(),
        ..principal(sub)
    };
    assert!(matches!(
        consent.revoke(&elsewhere, 3, &client).await,
        Err(Error::SubjectNotFound)
    ));
    // None of the refusals wrote anything.
    assert_eq!(events_about(&app, sub, "consent.granted").await.len(), 1);
    assert!(events_about(&app, sub, "consent.revoked").await.is_empty());

    // The subject itself, active again on its current session.
    set_subject(&app, sub, "active", 3).await;
    consent
        .grant(&principal(sub), 3, &client, &openid, &kr, "v2")
        .await
        .unwrap();
    let revocation = consent.revoke(&principal(sub), 3, &client).await.unwrap();
    assert_eq!(
        (
            revocation.consents_revoked,
            revocation.refresh_families_revoked
        ),
        (2, 1)
    );
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn two_third_party_clients_see_different_subs_for_one_subject() {
    let app = app_pool().await;
    let sub = seed_subject(&app, "KR", "KR").await;
    let clients = [
        seed_client(&app, "third_party_untrusted", &["openid"]).await,
        seed_client(&app, "third_party_untrusted", &["openid"]).await,
    ];
    let generator = PairwiseSubGenerator::new(
        RealmId::new(REALM).unwrap(),
        &SecretBytes::new(vec![0x3c; 32]),
    )
    .unwrap();

    let mut pairwise = Vec::new();
    for client in &clients {
        let mut tx = begin_realm_tx(&app, REALM).await.unwrap();
        let sector: String =
            sqlx::query_scalar("SELECT pairwise_sector FROM clients WHERE client_id = $1")
                .bind(client)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        pairwise.push(generator.pairwise_sub(&sector, sub).unwrap());
    }
    assert_ne!(pairwise[0], pairwise[1]);
    for value in &pairwise {
        assert!(!value.contains(&sub.to_string()) && !value.contains(&sub.simple().to_string()));
    }
}

// ---------------------------------------------------------------------------------------
// SEC-22: B2B federation
// ---------------------------------------------------------------------------------------

/// A partner identity provider: its signing key and the claims it asserts.
struct Partner {
    key: &'static SigningKey,
}

impl Partner {
    /// The partner whose key `oidc_config` pins.
    fn new() -> Self {
        Self { key: partner_key() }
    }

    /// Somebody with a key no provider pins.
    fn stranger() -> Self {
        Self {
            key: Box::leak(Box::new(
                SigningKey::generate(SigningAlgorithm::EdDsa).unwrap(),
            )),
        }
    }

    fn id_token(&self, provider_sub: &str, email: &str) -> String {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.key
            .sign(&json!({
                "iss": ISSUER,
                "aud": IDP_CLIENT_ID,
                "sub": provider_sub,
                "email": email,
                "email_verified": true,
                "nonce": NONCE,
                "iat": now,
                "nbf": now - 5,
                "exp": now + 300,
            }))
            .unwrap()
    }

    async fn login(
        &self,
        broker: &FederationBroker,
        idp: &FederatedIdp,
        provider_sub: &str,
        email: &str,
    ) -> Result<sso_federation::FederatedLogin, Error> {
        let token = self.id_token(provider_sub, email);
        broker
            .login_oidc(
                REALM,
                idp.tenant_id,
                &idp.fed_id,
                &token,
                NONCE,
                OffsetDateTime::now_utc(),
            )
            .await
    }
}

/// `(subjects, identities)` created for a provider subject.
async fn identities_of(app: &PgPool, provider_sub: &str) -> Vec<(Uuid, String)> {
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query_as("SELECT sub, provider FROM identities WHERE provider_sub = $1 ORDER BY provider")
        .bind(provider_sub)
        .fetch_all(&mut *tx)
        .await
        .unwrap()
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn an_oidc_login_is_bound_to_its_tenant_and_keyed_by_the_provider_subject() {
    let app = app_pool().await;
    let broker = broker_for(app.clone());
    let partner = Partner::new();
    let tenant = seed_tenant(&app, "JP").await;
    let fed_id = seed_idp(
        &app,
        tenant,
        "oidc",
        false,
        oidc_config(&["partner.example"]),
    )
    .await;

    // Another tenant cannot even see the provider.
    let other_tenant = seed_tenant(&app, "KR").await;
    assert!(matches!(
        broker.load_idp(REALM, other_tenant, &fed_id).await,
        Err(Error::IdpNotFound)
    ));
    let idp = broker.load_idp(REALM, tenant, &fed_id).await.unwrap();
    assert_eq!(idp.tenant_id, tenant);

    let provider_sub = unique("emp");
    let email = format!("{provider_sub}@partner.example");
    let first = partner
        .login(&broker, &idp, &provider_sub, &email)
        .await
        .unwrap();
    assert!(first.newly_provisioned);
    assert_eq!((first.tenant_id, first.session_version), (tenant, 1));
    assert_eq!(
        identities_of(&app, &provider_sub).await,
        [(first.sub, format!("b2b_oidc:{fed_id}"))]
    );
    let (home_region, declared_country): (String, String) = {
        let mut tx = begin_realm_tx(&app, REALM).await.unwrap();
        sqlx::query_as("SELECT home_region, declared_country FROM subjects WHERE sub = $1")
            .bind(first.sub)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
    };
    assert_eq!(
        (home_region.as_str(), declared_country.as_str()),
        ("JP", "KR")
    );

    // The same provider subject is the same account, even after its e-mail address changed.
    let renamed = format!("renamed-{provider_sub}@partner.example");
    let second = partner
        .login(&broker, &idp, &provider_sub, &renamed)
        .await
        .unwrap();
    assert_eq!((second.sub, second.newly_provisioned), (first.sub, false));

    let audited = events(&app, REALM, Some(tenant), "federation.login", 0).await;
    assert_eq!(audited.len(), 2);
    assert!(audited.iter().all(|event| {
        event.outcome == "allow"
            && event.subject == Some(first.sub)
            && event.metadata["fed_id"] == fed_id
            && !event.metadata.to_string().contains("partner.example")
    }));
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn an_email_outside_the_tenants_domains_is_refused() {
    let app = app_pool().await;
    let broker = broker_for(app.clone());
    let partner = Partner::new();
    let tenant = seed_tenant(&app, "KR").await;
    let fed_id = seed_idp(
        &app,
        tenant,
        "oidc",
        false,
        oidc_config(&["partner.example"]),
    )
    .await;
    let idp = broker.load_idp(REALM, tenant, &fed_id).await.unwrap();

    for domain in [
        "outsider.example",
        "evil-partner.example",
        "partner.example.evil.example",
    ] {
        let provider_sub = unique("emp");
        let refused = partner
            .login(&broker, &idp, &provider_sub, &format!("ceo@{domain}"))
            .await
            .unwrap_err();
        assert!(
            matches!(refused, Error::EmailDomainNotAllowed),
            "{domain}: {refused:?}"
        );
        assert!(
            identities_of(&app, &provider_sub).await.is_empty(),
            "{domain}"
        );
    }
    let audited = events(&app, REALM, Some(tenant), "federation.login", 0).await;
    assert_eq!(audited.len(), 3);
    assert!(audited.iter().all(|event| {
        event.outcome == "deny" && event.metadata["error_code"] == "email_domain_not_allowed"
    }));

    // A token the provider did not sign creates nothing either.
    let stranger = Partner::stranger();
    let provider_sub = unique("emp");
    let forged = stranger.id_token(&provider_sub, "ceo@partner.example");
    assert!(matches!(
        broker
            .login_oidc(
                REALM,
                idp.tenant_id,
                &idp.fed_id,
                &forged,
                NONCE,
                OffsetDateTime::now_utc()
            )
            .await,
        Err(Error::IdTokenRejected(_))
    ));
    assert_eq!(identities_of(&app, &provider_sub).await.len(), 0);
}

// SEC-02 / SEC-22: an e-mail address never merges two accounts.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn the_same_email_through_another_provider_is_not_merged() {
    let app = app_pool().await;
    let broker = broker_for(app.clone());
    let partner = Partner::new();
    let config = || oidc_config(&["partner.example"]);
    let tenant_a = seed_tenant(&app, "KR").await;
    let tenant_b = seed_tenant(&app, "KR").await;
    let fed_a = seed_idp(&app, tenant_a, "oidc", false, config()).await;
    let fed_b = seed_idp(&app, tenant_b, "oidc", false, config()).await;
    let idp_a = broker.load_idp(REALM, tenant_a, &fed_a).await.unwrap();
    let idp_b = broker.load_idp(REALM, tenant_b, &fed_b).await.unwrap();

    let victim_sub = unique("victim");
    let email = format!("{victim_sub}@partner.example");
    let victim = partner
        .login(&broker, &idp_a, &victim_sub, &email)
        .await
        .unwrap();

    // Another provider asserts the victim's address, in any letter case.
    let attacker_sub = unique("attacker");
    for asserted in [email.clone(), email.to_ascii_uppercase()] {
        let refused = partner
            .login(&broker, &idp_b, &attacker_sub, &asserted)
            .await
            .unwrap_err();
        assert!(matches!(refused, Error::MergeRefused), "{refused:?}");
        assert_eq!(refused.status_and_code().0, StatusCode::CONFLICT);
        // Neither the error nor its audit event says whose account it is.
        assert!(!format!("{refused} {refused:?}").contains(&victim.sub.to_string()));
    }
    assert_eq!(identities_of(&app, &attacker_sub).await.len(), 0);
    let audited = events(&app, REALM, Some(tenant_b), "federation.login", 0).await;
    assert_eq!(audited.len(), 2);
    assert!(audited.iter().all(|event| {
        event.outcome == "deny"
            && event.subject.is_none()
            && event.metadata["error_code"] == "account_merge_refused"
            && !event.metadata.to_string().contains(&victim.sub.to_string())
    }));

    // The victim's own sign-in is unaffected.
    let again = partner
        .login(&broker, &idp_a, &victim_sub, &email)
        .await
        .unwrap();
    assert_eq!(again.sub, victim.sub);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn concurrent_first_logins_with_one_email_create_one_account() {
    let app = role_pool(DbRole::App, 16).await;
    let broker = broker_for(app.clone());
    let partner = Arc::new(Partner::new());
    let mut idps = Vec::new();
    for _ in 0..2 {
        let tenant = seed_tenant(&app, "KR").await;
        let fed_id = seed_idp(
            &app,
            tenant,
            "oidc",
            false,
            oidc_config(&["partner.example"]),
        )
        .await;
        idps.push(Arc::new(
            broker.load_idp(REALM, tenant, &fed_id).await.unwrap(),
        ));
    }
    let email = format!("{}@partner.example", unique("shared"));
    let provider_subs = [unique("emp"), unique("emp")];

    // Every connection is open before the first login, and all logins start together.
    let mut warm = Vec::new();
    for _ in 0..16 {
        warm.push(app.acquire().await.unwrap());
    }
    drop(warm);
    let start = Arc::new(tokio::sync::Barrier::new(12));
    let mut logins = Vec::new();
    for attempt in 0..12 {
        let which = attempt % 2;
        let (broker, partner, idp) = (
            broker.clone(),
            Arc::clone(&partner),
            Arc::clone(&idps[which]),
        );
        let (provider_sub, email) = (provider_subs[which].clone(), email.clone());
        let start = Arc::clone(&start);
        logins.push(tokio::spawn(async move {
            start.wait().await;
            let login = partner.login(&broker, &idp, &provider_sub, &email).await;
            (which, login)
        }));
    }
    let mut winners = BTreeSet::new();
    let mut accounts = BTreeSet::new();
    let (mut provisioned, mut refused) = (0, 0);
    for login in logins {
        match login.await.unwrap() {
            (which, Ok(login)) => {
                winners.insert(which);
                accounts.insert(login.sub);
                provisioned += usize::from(login.newly_provisioned);
            }
            (_, Err(Error::MergeRefused)) => refused += 1,
            (_, Err(other)) => panic!("{other:?}"),
        }
    }
    // One provider won the address; every login through the other one was refused.
    assert_eq!(
        (winners.len(), accounts.len(), provisioned, refused),
        (1, 1, 1, 6)
    );
}

const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const XML_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

/// A partner's SAML identity provider: an ECDSA P-256 key and the verifier pinned to it.
struct SamlPartner {
    key: &'static EcdsaKeyPair,
}

/// The signing key of the SAML identity provider `saml_config` pins.
fn saml_partner_key() -> &'static EcdsaKeyPair {
    static KEY: OnceLock<EcdsaKeyPair> = OnceLock::new();
    KEY.get_or_init(|| EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
}

/// The signature port, for real: SHA-256 over the assertion bytes the validator points at
/// (less the signature), ECDSA P-256 over the `SignedInfo` bytes. Byte-exact instead of
/// canonicalising, which is exact for the canonical documents built below.
///
/// Its key store does not look at which provider a response was presented for: it verifies
/// with whichever key fits and reports that key's pin, as the port must.
struct PinnedKey {
    keys: Vec<(Vec<u8>, KeyPin)>,
    calls: AtomicUsize,
}

impl SamlSignatureVerifier for PinnedKey {
    fn verify(&self, signed: &SignedAssertion<'_>) -> Result<KeyPin, SamlSignatureInvalid> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if signed.signature_method != ECDSA_SHA256 || signed.digest_method != XML_SHA256 {
            return Err(SamlSignatureInvalid);
        }
        let document = signed.document.as_bytes();
        let mut covered = document[signed.assertion.start..signed.signature.start].to_vec();
        covered.extend_from_slice(&document[signed.signature.end..signed.assertion.end]);
        if STANDARD.encode(sha256(&covered)) != signed.digest_value {
            return Err(SamlSignatureInvalid);
        }
        let value = STANDARD
            .decode(signed.signature_value)
            .map_err(|_| SamlSignatureInvalid)?;
        let signed_info = &document[signed.signed_info.clone()];
        self.keys
            .iter()
            .find(|(public_key, _)| {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
                    .verify(signed_info, &value)
                    .is_ok()
            })
            .map(|(_, pin)| *pin)
            .ok_or(SamlSignatureInvalid)
    }
}

impl SamlPartner {
    /// The partner whose key `saml_config` pins.
    fn new() -> Self {
        Self {
            key: saml_partner_key(),
        }
    }

    /// Another identity provider, with a key of its own.
    fn stranger() -> Self {
        Self {
            key: Box::leak(Box::new(
                EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            )),
        }
    }

    fn pin(&self) -> KeyPin {
        KeyPin::of_saml_ec_key(self.key.public_key().as_ref()).unwrap()
    }

    fn verifier(&self) -> Arc<PinnedKey> {
        Self::verifier_knowing(&[self])
    }

    fn verifier_knowing(partners: &[&Self]) -> Arc<PinnedKey> {
        Arc::new(PinnedKey {
            keys: partners
                .iter()
                .map(|partner| (partner.key.public_key().as_ref().to_vec(), partner.pin()))
                .collect(),
            calls: AtomicUsize::new(0),
        })
    }

    /// An unsigned assertion for the service provider configured by the constants above.
    fn assertion(assertion_id: &str, name_id: &str, email: &str) -> String {
        let now = OffsetDateTime::now_utc();
        let stamp = |seconds: i64| {
            (now + time::Duration::seconds(seconds))
                .format(&Rfc3339)
                .unwrap()
        };
        let (not_before, not_on_or_after) = (stamp(-30), stamp(300));
        format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" Version="2.0"><saml:Issuer>{ISSUER}</saml:Issuer><saml:Subject><saml:NameID>{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{ACS_URL}" InResponseTo="{SAML_REQUEST_ID}" NotOnOrAfter="{not_on_or_after}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_on_or_after}"><saml:AudienceRestriction><saml:Audience>{SP_ENTITY_ID}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"#
        )
    }

    /// `assertion` with an enveloped signature over it after its `Issuer`.
    fn sign(&self, assertion: &str, assertion_id: &str) -> String {
        let digest = STANDARD.encode(sha256(assertion.as_bytes()));
        let signed_info = format!(
            r##"<ds:SignedInfo xmlns:ds="{DSIG_NS}"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{ECDSA_SHA256}"/><ds:Reference URI="#{assertion_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="{XML_SHA256}"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
        );
        let value = self
            .key
            .sign(&SystemRandom::new(), signed_info.as_bytes())
            .unwrap();
        let signature = format!(
            r#"<ds:Signature xmlns:ds="{DSIG_NS}">{signed_info}<ds:SignatureValue>{}</ds:SignatureValue></ds:Signature>"#,
            STANDARD.encode(value)
        );
        let at = assertion.find("</saml:Issuer>").unwrap() + "</saml:Issuer>".len();
        format!("{}{signature}{}", &assertion[..at], &assertion[at..])
    }

    /// A response around `body`, which goes where the assertion belongs.
    fn around(prolog: &str, body: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>{prolog}
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0" Destination="{ACS_URL}" InResponseTo="{SAML_REQUEST_ID}">
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  {body}
</samlp:Response>"#
        )
    }

    fn response(&self, prolog: &str, assertion_id: &str, name_id: &str, email: &str) -> String {
        let assertion = Self::assertion(assertion_id, name_id, email);
        Self::around(prolog, &self.sign(&assertion, assertion_id))
    }
}

fn saml_config(enabled: bool, sp_entity_id: &str, acs_url: &str) -> Value {
    json!({
        "key_pins": [SamlPartner::new().pin().to_hex()],
        "enable_saml": enabled,
        "allowed_domains": ["partner.example"],
        "jit_country": "DE",
        "sp_entity_id": sp_entity_id,
        "acs_url": acs_url,
    })
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn saml_is_opt_in_refuses_xxe_and_wrapping_and_accepts_an_assertion_once() {
    let app = app_pool().await;
    let partner = SamlPartner::new();
    let verifier = partner.verifier();
    let broker = broker_for(app.clone())
        .with_saml_signature_verifier(Arc::clone(&verifier) as Arc<dyn SamlSignatureVerifier>);
    let tenant = seed_tenant(&app, "EU").await;
    let enabled = seed_idp(
        &app,
        tenant,
        "saml2",
        false,
        saml_config(true, SP_ENTITY_ID, ACS_URL),
    )
    .await;
    let login = async |broker: &FederationBroker, response: String| {
        broker
            .login_saml(
                REALM,
                tenant,
                &enabled,
                &response,
                SAML_REQUEST_ID,
                OffsetDateTime::now_utc(),
            )
            .await
    };
    let name_id = unique("emp");
    let email = format!("{name_id}@partner.example");
    let response = |prolog: &str| partner.response(prolog, "_assertion", &name_id, &email);

    for prolog in [
        r#"<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>"#,
        r#"<!DOCTYPE r SYSTEM "https://attacker.example/x.dtd">"#,
    ] {
        assert!(matches!(
            login(&broker, response(prolog)).await,
            Err(Error::SamlXxeRejected)
        ));
    }
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 0);

    // Without the signature port every response is refused.
    let portless = broker_for(app.clone());
    assert!(matches!(
        login(&portless, response("")).await,
        Err(Error::SamlSignatureUnverified)
    ));
    // Signed by somebody else, changed after signing, or not signed at all.
    let admin = unique("admin");
    let admin_email = format!("{admin}@partner.example");
    let forged = SamlPartner::stranger().response("", "_assertion", &admin, &admin_email);
    let tampered = response("").replace(&name_id, &admin);
    let unsigned = SamlPartner::around(
        "",
        &SamlPartner::assertion("_assertion", &admin, &admin_email),
    );
    for refused in [forged, tampered, unsigned] {
        assert!(matches!(
            login(&broker, refused).await,
            Err(Error::SamlSignatureUnverified)
        ));
    }
    // Signature wrapping: the partner's genuine signed assertion next to an unsigned one
    // that names the administrator, in either order.
    let genuine = partner.sign(
        &SamlPartner::assertion("_assertion", &name_id, &email),
        "_assertion",
    );
    let evil = SamlPartner::assertion("_evil", &admin, &admin_email);
    for body in [format!("{evil}{genuine}"), format!("{genuine}{evil}")] {
        assert!(matches!(
            login(&broker, SamlPartner::around("", &body)).await,
            Err(Error::SamlMalformed(_))
        ));
    }
    assert_eq!(identities_of(&app, &name_id).await.len(), 0);
    assert_eq!(identities_of(&app, &admin).await.len(), 0);

    let first = login(&broker, response("")).await.unwrap();
    assert!(first.newly_provisioned);
    assert_eq!(
        identities_of(&app, &name_id).await,
        [(first.sub, format!("b2b_saml:{enabled}"))]
    );
    // The same assertion again is a replay; a fresh assertion signs the same account in.
    assert!(matches!(
        login(&broker, response("")).await,
        Err(Error::SamlReplay)
    ));
    let fresh = partner.response("", "_assertion-2", &name_id, &email);
    let second = login(&broker, fresh).await.unwrap();
    assert_eq!((second.sub, second.newly_provisioned), (first.sub, false));

    let outside = partner.response("", "_assertion-3", &unique("emp"), "ceo@outsider.example");
    assert!(matches!(
        login(&broker, outside).await,
        Err(Error::EmailDomainNotAllowed)
    ));
}

// SEC-22: the validator is the registered identity provider's, or there is none. A provider
// that did not opt in, and a provider of another tenant, do not get a response parsed.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_saml_login_is_validated_only_against_its_tenants_registered_provider() {
    let app = app_pool().await;
    let partner = SamlPartner::new();
    let verifier = partner.verifier();
    let broker = broker_for(app.clone())
        .with_saml_signature_verifier(Arc::clone(&verifier) as Arc<dyn SamlSignatureVerifier>);
    let tenant_a = seed_tenant(&app, "EU").await;
    let tenant_b = seed_tenant(&app, "EU").await;
    let seed = async |tenant: Uuid, protocol: &str, config: Value| {
        seed_idp(&app, tenant, protocol, false, config).await
    };
    let a_enabled = seed(tenant_a, "saml2", saml_config(true, SP_ENTITY_ID, ACS_URL)).await;
    let a_disabled = seed(tenant_a, "saml2", saml_config(false, SP_ENTITY_ID, ACS_URL)).await;
    let a_oidc = seed(tenant_a, "oidc", oidc_config(&["partner.example"])).await;
    let b_disabled = seed(tenant_b, "saml2", saml_config(false, SP_ENTITY_ID, ACS_URL)).await;
    let b_other_acs = seed(
        tenant_b,
        "saml2",
        saml_config(
            true,
            SP_ENTITY_ID,
            "https://sso.example.com/realms/fed-ecosystem/b/acs",
        ),
    )
    .await;
    let b_other_entity = seed(
        tenant_b,
        "saml2",
        saml_config(
            true,
            "https://sso.example.com/realms/fed-ecosystem/b",
            ACS_URL,
        ),
    )
    .await;

    let name_id = unique("emp");
    let email = format!("{name_id}@partner.example");
    let counter = AtomicUsize::new(0);
    // A genuine, never used response for tenant A's service provider each time.
    let login = async |tenant: Uuid, fed_id: &str| {
        let assertion_id = format!("_a-{}", counter.fetch_add(1, Ordering::SeqCst));
        let response = partner.response("", &assertion_id, &name_id, &email);
        broker
            .login_saml(
                REALM,
                tenant,
                fed_id,
                &response,
                SAML_REQUEST_ID,
                OffsetDateTime::now_utc(),
            )
            .await
            .map(|login| login.tenant_id)
    };

    // Not opted in, or not a SAML provider at all.
    for fed_id in [&a_disabled, &a_oidc] {
        let refused = login(tenant_a, fed_id).await.unwrap_err();
        assert!(matches!(refused, Error::SamlDisabled), "{refused:?}");
        assert_eq!(refused.status_and_code().0, StatusCode::FORBIDDEN);
    }
    assert!(matches!(
        login(tenant_b, &b_disabled).await,
        Err(Error::SamlDisabled)
    ));
    // Another tenant's provider does not exist for this tenant, enabled or not.
    for (tenant, fed_id) in [
        (tenant_b, &a_enabled),
        (tenant_b, &a_disabled),
        (tenant_a, &b_other_acs),
        (tenant_a, &b_disabled),
        (Uuid::new_v4(), &a_enabled),
    ] {
        let refused = login(tenant, fed_id).await.unwrap_err();
        assert!(matches!(refused, Error::IdpNotFound), "{refused:?}");
    }
    // Up to here no response was parsed, let alone verified.
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 0);
    let refusals = events(&app, REALM, Some(tenant_a), "federation.login", 0).await;
    assert_eq!(refusals.len(), 2);
    assert!(refusals.iter().all(|event| {
        event.outcome == "deny" && event.metadata["error_code"] == "saml_disabled"
    }));

    // Tenant B's own providers expect tenant B's destination and audience, as registered: a
    // response made for tenant A is not accepted there.
    for (fed_id, what) in [
        (&b_other_acs, "Destination"),
        (&b_other_entity, "AudienceRestriction"),
    ] {
        let refused = login(tenant_b, fed_id).await.unwrap_err();
        assert!(
            matches!(refused, Error::SamlAssertionRejected(reason) if reason == what),
            "{refused:?}"
        );
    }
    assert_eq!(identities_of(&app, &name_id).await.len(), 0);

    assert_eq!(login(tenant_a, &a_enabled).await.unwrap(), tenant_a);
    assert_eq!(
        identities_of(&app, &name_id).await[0].1,
        format!("b2b_saml:{a_enabled}")
    );
}

// SEC-22: an issuer string names nobody. Three registered providers publish the same
// issuer; the key source hands every key to whoever asks; a token is still good only for
// the provider whose own row pins the key that signed it.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn an_id_token_is_verified_only_with_the_keys_pinned_in_its_providers_row() {
    let app = app_pool().await;
    let (partner_a, partner_b) = (Partner::new(), Partner::stranger());
    let every_key = Arc::new(AnyKey(vec![
        partner_b.key.verifying_key().clone(),
        partner_a.key.verifying_key().clone(),
    ]));
    let broker = FederationBroker::new(app.clone(), key(1)).with_oidc_key_resolver(every_key);
    let (tenant_a, tenant_b) = (seed_tenant(&app, "KR").await, seed_tenant(&app, "KR").await);
    let domains = ["partner.example"];
    let pinned_to = |partner: &Partner| oidc_config_pinned_to(&domains, partner.key);
    let fed_a = seed_idp(&app, tenant_a, "oidc", false, pinned_to(&partner_a)).await;
    let fed_a2 = seed_idp(&app, tenant_a, "oidc", false, pinned_to(&partner_b)).await;
    let fed_b = seed_idp(&app, tenant_b, "oidc", false, pinned_to(&partner_b)).await;
    let idp_a = broker.load_idp(REALM, tenant_a, &fed_a).await.unwrap();
    let idp_a2 = broker.load_idp(REALM, tenant_a, &fed_a2).await.unwrap();
    let idp_b = broker.load_idp(REALM, tenant_b, &fed_b).await.unwrap();
    // One issuer, three trust contexts.
    assert_eq!(idp_a.trust.issuer, idp_b.trust.issuer);
    assert_eq!(idp_a.trust.issuer, idp_a2.trust.issuer);
    assert_eq!(
        (
            idp_a.trust.realm_id.as_str(),
            idp_a.trust.tenant_id,
            idp_a.trust.fed_id.as_str()
        ),
        (REALM, tenant_a, fed_a.as_str())
    );
    assert_ne!(idp_a.trust.key_pins, idp_b.trust.key_pins);

    let victim = unique("ceo");
    let email = format!("{victim}@partner.example");
    for (what, signer, idp, tenant) in [
        ("tenant B's key at tenant A", &partner_b, &idp_a, tenant_a),
        ("tenant A's key at tenant B", &partner_a, &idp_b, tenant_b),
        (
            "another provider's key in the same tenant",
            &partner_a,
            &idp_a2,
            tenant_a,
        ),
    ] {
        let before = events(&app, REALM, Some(tenant), "federation.login", 0)
            .await
            .len();
        let refused = signer
            .login(&broker, idp, &victim, &email)
            .await
            .unwrap_err();
        assert!(
            matches!(refused, Error::IdTokenRejected(_)),
            "{what}: {refused:?}"
        );
        assert_eq!(refused.status_and_code().0, StatusCode::UNAUTHORIZED);
        let audited = events(&app, REALM, Some(tenant), "federation.login", 0).await;
        assert_eq!(audited.len(), before + 1, "{what}");
        let last = audited.last().unwrap();
        assert_eq!(
            (
                last.outcome.as_str(),
                &last.metadata["error_code"],
                &last.metadata["fed_id"]
            ),
            ("deny", &json!("id_token_rejected"), &json!(idp.fed_id)),
            "{what}"
        );
    }
    assert_eq!(identities_of(&app, &victim).await.len(), 0);

    // Each provider's own key signs its own users in.
    let at_a = partner_a
        .login(&broker, &idp_a, &victim, &email)
        .await
        .unwrap();
    assert_eq!(at_a.tenant_id, tenant_a);
    for (signer, idp) in [(&partner_b, &idp_b), (&partner_b, &idp_a2)] {
        let who = unique("emp");
        let login = signer
            .login(&broker, idp, &who, &format!("{who}@partner.example"))
            .await
            .unwrap();
        assert_eq!(login.tenant_id, idp.tenant_id);
    }
}

// A provider is trusted with the keys its row pins, so without a key source, or without a
// pin in the row, it is trusted with none.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn without_a_key_source_or_a_pin_no_id_token_is_accepted() {
    let app = app_pool().await;
    let broker = broker_for(app.clone());
    let partner_a = Partner::new();
    let tenant_a = seed_tenant(&app, "KR").await;
    let domains = ["partner.example"];
    let fed_a = seed_idp(&app, tenant_a, "oidc", false, oidc_config(&domains)).await;
    let idp_a = broker.load_idp(REALM, tenant_a, &fed_a).await.unwrap();
    let victim = unique("ceo");
    let email = format!("{victim}@partner.example");

    let sourceless = FederationBroker::new(app.clone(), key(1));
    assert!(matches!(
        partner_a.login(&sourceless, &idp_a, &victim, &email).await,
        Err(Error::IdTokenRejected(_))
    ));
    let mut unpinned = oidc_config(&domains);
    unpinned.as_object_mut().unwrap().remove("key_pins");
    let fed_unpinned = seed_idp(&app, tenant_a, "oidc", false, unpinned).await;
    assert!(matches!(
        broker.load_idp(REALM, tenant_a, &fed_unpinned).await,
        Err(Error::InvalidConfig("key_pins"))
    ));
    let token = partner_a.id_token(&victim, &email);
    assert!(matches!(
        broker
            .login_oidc(
                REALM,
                tenant_a,
                &fed_unpinned,
                &token,
                NONCE,
                OffsetDateTime::now_utc()
            )
            .await,
        Err(Error::InvalidConfig("key_pins"))
    ));
    assert_eq!(identities_of(&app, &victim).await.len(), 0);
}

// The same for SAML: the signature port knows the keys of both partners and would verify
// with either, and the response is still good only where its signing key is pinned.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_saml_response_is_verified_only_with_the_keys_pinned_in_its_providers_row() {
    let app = app_pool().await;
    let (partner_a, partner_b) = (SamlPartner::new(), SamlPartner::stranger());
    let verifier = SamlPartner::verifier_knowing(&[&partner_a, &partner_b]);
    let broker = FederationBroker::new(app.clone(), key(1))
        .with_saml_signature_verifier(Arc::clone(&verifier) as Arc<dyn SamlSignatureVerifier>);
    let (tenant_a, tenant_b) = (seed_tenant(&app, "EU").await, seed_tenant(&app, "EU").await);
    let pinned_to = |partner: &SamlPartner| {
        // Register through the OIDC JWK path, independently of the XML verifier's pin.
        let signing = SigningKey::from_pkcs8_der(
            "partner",
            SigningAlgorithm::Es256,
            partner.key.to_pkcs8v1().unwrap().as_ref(),
        )
        .unwrap();
        let mut config = saml_config(true, SP_ENTITY_ID, ACS_URL);
        config["key_pins"] = json!([KeyPin::of_oidc_key(signing.verifying_key())
            .unwrap()
            .to_hex()]);
        config
    };
    let fed_a = seed_idp(&app, tenant_a, "saml2", false, pinned_to(&partner_a)).await;
    let fed_a2 = seed_idp(&app, tenant_a, "saml2", false, pinned_to(&partner_b)).await;
    let fed_b = seed_idp(&app, tenant_b, "saml2", false, pinned_to(&partner_b)).await;

    let counter = AtomicUsize::new(0);
    let login = async |signer: &SamlPartner, tenant: Uuid, fed_id: &str, name_id: &str| {
        let assertion_id = format!("_pin-{}", counter.fetch_add(1, Ordering::SeqCst));
        let email = format!("{name_id}@partner.example");
        let response = signer.response("", &assertion_id, name_id, &email);
        broker
            .login_saml(
                REALM,
                tenant,
                fed_id,
                &response,
                SAML_REQUEST_ID,
                OffsetDateTime::now_utc(),
            )
            .await
            .map(|login| login.tenant_id)
    };

    let victim = unique("ceo");
    for (what, signer, tenant, fed_id) in [
        ("tenant B's key at tenant A", &partner_b, tenant_a, &fed_a),
        ("tenant A's key at tenant B", &partner_a, tenant_b, &fed_b),
        (
            "another provider's key in the same tenant",
            &partner_a,
            tenant_a,
            &fed_a2,
        ),
    ] {
        let asked = verifier.calls.load(Ordering::SeqCst);
        let refused = login(signer, tenant, fed_id, &victim).await.unwrap_err();
        assert!(
            matches!(refused, Error::SamlSignatureUnverified),
            "{what}: {refused:?}"
        );
        // The signature itself was genuine and the port said so: the pin decided.
        assert_eq!(verifier.calls.load(Ordering::SeqCst), asked + 1, "{what}");
    }
    assert_eq!(identities_of(&app, &victim).await.len(), 0);

    assert_eq!(
        login(&partner_a, tenant_a, &fed_a, &victim).await.unwrap(),
        tenant_a
    );
    assert_eq!(
        login(&partner_b, tenant_b, &fed_b, &unique("emp"))
            .await
            .unwrap(),
        tenant_b
    );
    assert_eq!(
        login(&partner_b, tenant_a, &fed_a2, &unique("emp"))
            .await
            .unwrap(),
        tenant_a
    );
}

// ---------------------------------------------------------------------------------------
// SEC-22: SCIM
// ---------------------------------------------------------------------------------------

/// A tenant with a SCIM-enabled identity provider.
struct ScimTenant {
    tenant_id: Uuid,
    fed_id: String,
    token: String,
}

fn rfc3339_from_now(offset: time::Duration) -> String {
    (OffsetDateTime::now_utc() + offset)
        .format(&Rfc3339)
        .unwrap()
}

/// The stored configuration of an OIDC identity provider whose SCIM token is `token`, valid
/// for another day.
fn scim_config(token: &str) -> Value {
    let mut config = oidc_config(&["partner.example"]);
    config["scim_token_sha256"] = json!(scim_token_sha256_hex(&SecretBytes::from_slice(
        token.as_bytes()
    )));
    config["scim_token_expires_at"] = json!(rfc3339_from_now(time::Duration::days(1)));
    config
}

async fn seed_scim_tenant_with(app: &PgPool, change: impl FnOnce(&mut Value)) -> ScimTenant {
    let tenant_id = seed_tenant(app, "KR").await;
    let token = format!(
        "scim_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let mut config = scim_config(&token);
    change(&mut config);
    let fed_id = seed_idp(app, tenant_id, "oidc", true, config).await;
    ScimTenant {
        tenant_id,
        fed_id,
        token,
    }
}

async fn seed_scim_tenant(app: &PgPool) -> ScimTenant {
    seed_scim_tenant_with(app, |_| {}).await
}

struct Scim {
    app: PgPool,
    service: ScimService,
    router: Router,
}

async fn scim() -> Scim {
    let app = app_pool().await;
    let service = ScimService::new(role_pool(DbRole::RealmAdmin, 8).await);
    let router = router(AppState {
        scim: service.clone(),
    });
    Scim {
        app,
        service,
        router,
    }
}

impl Scim {
    async fn call(
        &self,
        method: Method,
        tenant_id: Uuid,
        user: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!(
                "/realms/{REALM}/tenants/{tenant_id}/scim/v2/Users/{user}"
            ))
            .header("content-type", "application/json");
        if let Some(bearer) = bearer {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
        let response = self
            .router
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn deactivate(&self, tenant: &ScimTenant, bearer: &str, user: Uuid) -> StatusCode {
        let patch = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "active", "value": false }],
        });
        self.call(
            Method::PATCH,
            tenant.tenant_id,
            &user.to_string(),
            Some(bearer),
            Some(patch),
        )
        .await
        .0
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn scim_deactivation_ends_memberships_sessions_and_refresh_tokens_together() {
    let scim = scim().await;
    let app = &scim.app;
    let tenant = seed_scim_tenant(app).await;
    let user = seed_subject(app, "KR", "KR").await;
    seed_membership(app, tenant.tenant_id, user).await;
    let client_a = seed_client(app, "first_party", &["openid"]).await;
    let client_b = seed_client(app, "first_party", &["openid"]).await;
    let families = [
        seed_refresh_family(app, user, &client_a).await,
        seed_refresh_family(app, user, &client_b).await,
    ];
    let bystander = seed_subject(app, "KR", "KR").await;
    seed_membership(app, tenant.tenant_id, bystander).await;
    let bystander_family = seed_refresh_family(app, bystander, &client_a).await;
    let agents = [seed_nhi(app, user).await, seed_nhi(app, user).await];
    let bystander_agent = seed_nhi(app, bystander).await;

    let (status, body) = scim
        .call(
            Method::PATCH,
            tenant.tenant_id,
            &user.to_string(),
            Some(&tenant.token),
            Some(json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{ "op": "replace", "value": { "active": false } }],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (&body["id"], &body["active"]),
        (&json!(user), &json!(false))
    );

    // The tenant was the user's only one: suspended, sessions ended, every family revoked.
    assert_eq!(live_memberships(app, tenant.tenant_id, user).await, 0);
    assert_eq!(subject_state(app, user).await, ("suspended".into(), 2));
    for family in families {
        assert_eq!(
            family_state(app, family).await,
            (true, Some("scim_deprovisioned".into()))
        );
    }
    let audited = events(
        app,
        REALM,
        Some(tenant.tenant_id),
        "scim.user_deprovisioned",
        0,
    )
    .await;
    assert_eq!(audited.len(), 1);
    let event = &audited[0];
    assert_eq!(
        (event.outcome.as_str(), event.subject),
        ("allow", Some(user))
    );
    assert_eq!(event.metadata["memberships_revoked"], 1);
    assert_eq!(event.metadata["refresh_families_revoked"], 2);
    assert_eq!(event.metadata["subject_suspended"], true);
    assert!(!event.metadata.to_string().contains(&tenant.token));

    // SEC-19: the machine identities the suspended user owned are revoked with it, and stay
    // revoked when the account is active again.
    assert_eq!(event.metadata["nhi_revoked"], 2);
    for agent in agents {
        assert!(nhi_revoked(app, agent).await);
    }
    assert!(!nhi_revoked(app, bystander_agent).await);
    {
        let mut tx = begin_realm_tx(app, REALM).await.unwrap();
        sqlx::query("UPDATE subjects SET status = 'active' WHERE sub = $1")
            .bind(user)
            .execute(&mut *tx)
            .await
            .unwrap();
        for agent in agents {
            assert!(nhi_revoked(app, agent).await);
        }
        // Rolled back: the rest of the test goes on with the suspended account.
    }

    // Nobody else was touched.
    assert_eq!(live_memberships(app, tenant.tenant_id, bystander).await, 1);
    assert_eq!(subject_state(app, bystander).await, ("active".into(), 1));
    assert!(!family_state(app, bystander_family).await.0);

    // Repeating it changes nothing and writes no second event.
    assert_eq!(
        scim.deactivate(&tenant, &tenant.token, user).await,
        StatusCode::OK
    );
    assert_eq!(subject_state(app, user).await, ("suspended".into(), 2));
    let audited = events(
        app,
        REALM,
        Some(tenant.tenant_id),
        "scim.user_deprovisioned",
        0,
    )
    .await;
    assert_eq!(audited.len(), 1);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn scim_delete_keeps_an_account_that_still_belongs_to_another_tenant() {
    let scim = scim().await;
    let app = &scim.app;
    let (tenant_a, tenant_b) = (seed_scim_tenant(app).await, seed_scim_tenant(app).await);
    let user = seed_subject(app, "KR", "KR").await;
    seed_membership(app, tenant_a.tenant_id, user).await;
    seed_membership(app, tenant_b.tenant_id, user).await;
    let client = seed_client(app, "first_party", &["openid"]).await;
    let family = seed_refresh_family(app, user, &client).await;

    let (status, body) = scim
        .call(
            Method::DELETE,
            tenant_a.tenant_id,
            &user.to_string(),
            Some(&tenant_a.token),
            None,
        )
        .await;
    assert_eq!((status, &body), (StatusCode::NO_CONTENT, &Value::Null));

    assert_eq!(live_memberships(app, tenant_a.tenant_id, user).await, 0);
    assert_eq!(live_memberships(app, tenant_b.tenant_id, user).await, 1);
    // Still an account, but every session and refresh token from before is gone.
    assert_eq!(subject_state(app, user).await, ("active".into(), 2));
    assert_eq!(
        family_state(app, family).await,
        (true, Some("scim_deprovisioned".into()))
    );
    let audited = events(
        app,
        REALM,
        Some(tenant_a.tenant_id),
        "scim.user_deprovisioned",
        0,
    )
    .await;
    assert_eq!(audited[0].metadata["subject_suspended"], false);
    assert_eq!(audited[0].metadata["trigger"], "delete");
    // The other tenant's audit log has nothing about it.
    let other = events(
        app,
        REALM,
        Some(tenant_b.tenant_id),
        "scim.user_deprovisioned",
        0,
    )
    .await;
    assert!(other.is_empty());

    // When the last tenant lets the user go too, the account is suspended.
    let receipt = scim
        .service
        .deprovision(
            REALM,
            tenant_b.tenant_id,
            &SecretBytes::from_slice(tenant_b.token.as_bytes()),
            user,
            DeprovisionTrigger::Delete,
        )
        .await
        .unwrap();
    assert!(receipt.subject_suspended && receipt.sessions_ended);
    assert_eq!(subject_state(app, user).await, ("suspended".into(), 3));
}

// SEC-21 / SEC-22: a tenant's SCIM token is worthless anywhere else.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_scim_token_cannot_cross_tenants() {
    let scim = scim().await;
    let app = &scim.app;
    let (tenant_a, tenant_b) = (seed_scim_tenant(app).await, seed_scim_tenant(app).await);
    let user_a = seed_subject(app, "KR", "KR").await;
    seed_membership(app, tenant_a.tenant_id, user_a).await;
    let client = seed_client(app, "first_party", &["openid"]).await;
    let family = seed_refresh_family(app, user_a, &client).await;

    // SCIM turned off for a tenant: its token opens nothing.
    let scim_off = seed_tenant(app, "KR").await;
    seed_idp(app, scim_off, "oidc", false, scim_config("scim-off-token")).await;

    let user = user_a.to_string();
    let forbidden = [
        // Tenant B's token on tenant A's users, by PATCH and by DELETE.
        (tenant_a.tenant_id, tenant_b.token.as_str()),
        // Tenant A's token on tenant B's path, naming tenant A's user.
        (tenant_b.tenant_id, tenant_a.token.as_str()),
        (tenant_a.tenant_id, "not-a-token"),
        (scim_off, "scim-off-token"),
        (Uuid::new_v4(), tenant_a.token.as_str()),
    ];
    for (tenant_id, bearer) in forbidden {
        for method in [Method::PATCH, Method::DELETE] {
            let body = (method == Method::PATCH).then(|| {
                json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                    "Operations": [{ "op": "replace", "path": "active", "value": false }],
                })
            });
            let (status, body) = scim
                .call(method, tenant_id, &user, Some(bearer), body)
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{tenant_id} {body}");
            assert_eq!(body["status"], "403");
            assert!(!body.to_string().contains(bearer));
        }
    }
    let (status, _) = scim
        .call(Method::DELETE, tenant_a.tenant_id, &user, None, None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A path that names no tenant at all is forbidden as well.
    let request = Request::builder()
        .method(Method::DELETE)
        .uri(format!(
            "/realms/{REALM}/tenants/not-a-uuid/scim/v2/Users/{user}"
        ))
        .header("authorization", format!("Bearer {}", tenant_a.token))
        .body(Body::empty())
        .unwrap();
    let response = scim.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let user_b = seed_subject(app, "KR", "KR").await;
    seed_membership(app, tenant_b.tenant_id, user_b).await;
    // Reactivation and other edits are not offered.
    let (status, _) = scim
        .call(
            Method::PATCH,
            tenant_a.tenant_id,
            &user,
            Some(&tenant_a.token),
            Some(json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{ "op": "replace", "path": "active", "value": true }],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // After all of that, nothing changed for anybody.
    for (tenant, who) in [(&tenant_a, user_a), (&tenant_b, user_b)] {
        assert_eq!(live_memberships(app, tenant.tenant_id, who).await, 1);
        assert_eq!(subject_state(app, who).await, ("active".into(), 1));
        let audited = events(
            app,
            REALM,
            Some(tenant.tenant_id),
            "scim.user_deprovisioned",
            0,
        )
        .await;
        assert!(audited.is_empty());
    }
    assert!(!family_state(app, family).await.0);
}

// SEC-22: which subject ids exist outside the caller's tenant is not the caller's to learn.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn scim_answers_403_and_never_404_for_a_user_outside_the_callers_tenant() {
    let scim = scim().await;
    let app = &scim.app;
    let (tenant_a, tenant_b) = (seed_scim_tenant(app).await, seed_scim_tenant(app).await);
    let user_a = seed_subject(app, "KR", "KR").await;
    seed_membership(app, tenant_a.tenant_id, user_a).await;
    let user_b = seed_subject(app, "KR", "KR").await;
    seed_membership(app, tenant_b.tenant_id, user_b).await;
    let user = user_a.to_string();

    // A valid token, but the user belongs to another tenant: forbidden, never "not found",
    // and not touched. The answer is the one a user that does not exist gets, and the one a
    // wrong token gets, so it tells nothing about who exists elsewhere.
    let (_, wrong_token) = scim
        .call(
            Method::DELETE,
            tenant_a.tenant_id,
            &user,
            Some("not-a-token"),
            None,
        )
        .await;
    for target in [
        user_b.to_string(),
        Uuid::new_v4().to_string(),
        "not-a-uuid".into(),
    ] {
        for method in [Method::PATCH, Method::DELETE] {
            let body = (method == Method::PATCH).then(|| {
                json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                    "Operations": [{ "op": "replace", "path": "active", "value": false }],
                })
            });
            let (status, body) = scim
                .call(
                    method,
                    tenant_a.tenant_id,
                    &target,
                    Some(&tenant_a.token),
                    body,
                )
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{target}");
            assert_eq!(body, wrong_token, "{target}");
        }
    }
    let direct = scim
        .service
        .deprovision(
            REALM,
            tenant_a.tenant_id,
            &SecretBytes::from_slice(tenant_a.token.as_bytes()),
            user_b,
            DeprovisionTrigger::Delete,
        )
        .await
        .unwrap_err();
    assert!(matches!(direct, Error::ScimForbidden), "{direct:?}");

    for (tenant, who) in [(&tenant_a, user_a), (&tenant_b, user_b)] {
        assert_eq!(live_memberships(app, tenant.tenant_id, who).await, 1);
        assert_eq!(subject_state(app, who).await, ("active".into(), 1));
    }
    // The caller's own user is still found.
    assert_eq!(
        scim.deactivate(&tenant_a, &tenant_a.token, user_a).await,
        StatusCode::OK
    );
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn scim_deprovisioning_changes_nothing_until_it_holds_the_subject_lock() {
    let scim = scim().await;
    let app = &scim.app;
    let tenant = seed_scim_tenant(app).await;
    let user = seed_subject(app, "KR", "KR").await;
    seed_membership(app, tenant.tenant_id, user).await;
    let client = seed_client(app, "first_party", &["openid"]).await;
    let family = seed_refresh_family(app, user, &client).await;

    // Another writer about this subject is in flight.
    let mut other_writer = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query("SELECT 1 FROM subjects WHERE sub = $1 FOR UPDATE")
        .bind(user)
        .execute(&mut *other_writer)
        .await
        .unwrap();

    let deprovisioning = {
        let service = scim.service.clone();
        let token = SecretBytes::from_slice(tenant.token.as_bytes());
        let tenant_id = tenant.tenant_id;
        tokio::spawn(async move {
            service
                .deprovision(
                    REALM,
                    tenant_id,
                    &token,
                    user,
                    DeprovisionTrigger::Deactivate,
                )
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!deprovisioning.is_finished());
    assert_eq!(live_memberships(app, tenant.tenant_id, user).await, 1);
    assert!(!family_state(app, family).await.0);

    other_writer.commit().await.unwrap();
    let receipt = deprovisioning.await.unwrap().unwrap();
    assert_eq!(
        (
            receipt.memberships_revoked,
            receipt.refresh_families_revoked
        ),
        (1, 1)
    );
    // All of it is visible together.
    assert_eq!(live_memberships(app, tenant.tenant_id, user).await, 0);
    assert_eq!(subject_state(app, user).await, ("suspended".into(), 2));
    assert!(family_state(app, family).await.0);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_deprovisioned_federated_user_cannot_sign_in_again() {
    let scim = scim().await;
    let app = &scim.app;
    let broker = broker_for(app.clone());
    let partner = Partner::new();
    let tenant = seed_scim_tenant(app).await;
    let idp = broker
        .load_idp(REALM, tenant.tenant_id, &tenant.fed_id)
        .await
        .unwrap();

    let provider_sub = unique("emp");
    let email = format!("{provider_sub}@partner.example");
    let login = partner
        .login(&broker, &idp, &provider_sub, &email)
        .await
        .unwrap();

    // Provisioned at first login and never given a role: still this tenant's user.
    assert_eq!(
        scim.deactivate(&tenant, &tenant.token, login.sub).await,
        StatusCode::OK
    );
    assert_eq!(subject_state(app, login.sub).await, ("suspended".into(), 2));

    let refused = partner
        .login(&broker, &idp, &provider_sub, &email)
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::AccountNotActive), "{refused:?}");
    assert_eq!(refused.status_and_code().0, StatusCode::FORBIDDEN);
}

/// Gives `sub` a second federated identity, asserted by the provider `fed_id`.
async fn seed_identity(app: &PgPool, sub: Uuid, fed_id: &str, provider_sub: &str) {
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query(
        "INSERT INTO identities \
             (identity_id, realm_id, sub, provider, provider_sub, email_hash, email_verified) \
         VALUES ($1, $2, $3, $4, $5, $6, TRUE)",
    )
    .bind(Uuid::new_v4())
    .bind(REALM)
    .bind(sub)
    .bind(format!("b2b_oidc:{fed_id}"))
    .bind(provider_sub)
    .bind(&sha256(Uuid::new_v4().as_bytes())[..])
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

// SEC-22: a user of two tenants, removed from one, stays active because of the other. The
// tenant that removed the user must not get the user back through its identity provider.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_user_removed_from_one_tenant_cannot_sign_in_there_but_keeps_the_other() {
    let scim = scim().await;
    let app = &scim.app;
    let broker = broker_for(app.clone());
    let partner = Partner::new();

    // With a role in tenant A, and known to tenant A only through its identity provider.
    for has_role_in_a in [true, false] {
        let (tenant_a, tenant_b) = (seed_scim_tenant(app).await, seed_scim_tenant(app).await);
        let idp_a = broker
            .load_idp(REALM, tenant_a.tenant_id, &tenant_a.fed_id)
            .await
            .unwrap();
        let idp_b = broker
            .load_idp(REALM, tenant_b.tenant_id, &tenant_b.fed_id)
            .await
            .unwrap();
        let (at_a, at_b) = (unique("emp"), unique("emp"));
        let email = format!("{at_a}@partner.example");
        let login_a = async || partner.login(&broker, &idp_a, &at_a, &email).await;
        let login_b = async || partner.login(&broker, &idp_b, &at_b, &email).await;

        let user = login_a().await.unwrap().sub;
        seed_identity(app, user, &tenant_b.fed_id, &at_b).await;
        seed_membership(app, tenant_b.tenant_id, user).await;
        if has_role_in_a {
            seed_membership(app, tenant_a.tenant_id, user).await;
        }
        assert_eq!(login_b().await.unwrap().sub, user);
        let client = seed_client(app, "first_party", &["openid"]).await;
        let family = seed_refresh_family(app, user, &client).await;

        assert_eq!(
            scim.deactivate(&tenant_a, &tenant_a.token, user).await,
            StatusCode::OK
        );
        // Tenant B keeps the account alive; its sessions were ended all the same.
        assert_eq!(subject_state(app, user).await, ("active".into(), 2));
        assert!(family_state(app, family).await.0);
        assert_eq!(live_memberships(app, tenant_a.tenant_id, user).await, 0);
        assert_eq!(live_memberships(app, tenant_b.tenant_id, user).await, 1);

        // Tenant A: 403, every time, audited, and nothing created on the side.
        for _ in 0..2 {
            let refused = login_a().await.unwrap_err();
            assert!(
                matches!(refused, Error::TenantAccessRevoked),
                "{has_role_in_a}: {refused:?}"
            );
            assert_eq!(refused.status_and_code().0, StatusCode::FORBIDDEN);
        }
        let denied: Vec<Event> =
            events(app, REALM, Some(tenant_a.tenant_id), "federation.login", 0)
                .await
                .into_iter()
                .filter(|event| event.subject == Some(user) && event.outcome == "deny")
                .collect();
        assert_eq!(denied.len(), 2);
        assert_eq!(denied[0].metadata["error_code"], "tenant_access_revoked");
        assert_eq!(denied[0].metadata["fed_id"], tenant_a.fed_id);
        assert_eq!(identities_of(app, &at_a).await.len(), 1);

        // Tenant B: unaffected.
        let still = login_b().await.unwrap();
        assert_eq!(
            (still.sub, still.session_version, still.tenant_id),
            (user, 2, tenant_b.tenant_id)
        );

        // Removing the user again changes nothing, and does not reopen tenant A.
        assert_eq!(
            scim.deactivate(&tenant_a, &tenant_a.token, user).await,
            StatusCode::OK
        );
        assert_eq!(subject_state(app, user).await, ("active".into(), 2));
        assert!(matches!(login_a().await, Err(Error::TenantAccessRevoked)));

        // Only a new grant by tenant A does.
        seed_membership(app, tenant_a.tenant_id, user).await;
        assert_eq!(login_a().await.unwrap().sub, user);
    }
}

async fn update_idp_config(conn: &mut sqlx::PgConnection, fed_id: &str, patch: Value) {
    let updated =
        sqlx::query("UPDATE federated_idps SET config_json = config_json || $2 WHERE fed_id = $1")
            .bind(fed_id)
            .bind(patch)
            .execute(conn)
            .await
            .unwrap();
    assert_eq!(updated.rows_affected(), 1);
}

// SEC-22: a token is checked where it is used: revoked, expired, or without an expiry, it
// opens nothing.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_revoked_expired_or_undated_scim_token_is_refused() {
    let scim = scim().await;
    let app = &scim.app;
    let past = rfc3339_from_now(time::Duration::seconds(-1));
    let changes: [(&str, Value); 6] = [
        ("revoked", json!({ "scim_token_revoked_at": past })),
        ("revoked, oddly", json!({ "scim_token_revoked_at": true })),
        ("expired", json!({ "scim_token_expires_at": past })),
        ("no expiry", json!({ "scim_token_expires_at": null })),
        (
            "unreadable expiry",
            json!({ "scim_token_expires_at": "tomorrow" }),
        ),
        (
            "numeric expiry",
            json!({ "scim_token_expires_at": 4_102_444_800_i64 }),
        ),
    ];
    for (what, change) in changes {
        let tenant = seed_scim_tenant_with(app, |config| {
            for (key, value) in change.as_object().unwrap() {
                config[key] = value.clone();
            }
        })
        .await;
        let user = seed_subject(app, "KR", "KR").await;
        seed_membership(app, tenant.tenant_id, user).await;
        assert_eq!(
            scim.deactivate(&tenant, &tenant.token, user).await,
            StatusCode::FORBIDDEN,
            "{what}"
        );
        assert_eq!(live_memberships(app, tenant.tenant_id, user).await, 1);
        assert_eq!(subject_state(app, user).await, ("active".into(), 1));
    }

    // Revoked after it worked once: the very next call is refused.
    let tenant = seed_scim_tenant(app).await;
    let (first, second) = (
        seed_subject(app, "KR", "KR").await,
        seed_subject(app, "KR", "KR").await,
    );
    for user in [first, second] {
        seed_membership(app, tenant.tenant_id, user).await;
    }
    assert_eq!(
        scim.deactivate(&tenant, &tenant.token, first).await,
        StatusCode::OK
    );
    let mut tx = begin_tenant_tx(app, REALM, tenant.tenant_id).await.unwrap();
    let revoked = json!({ "scim_token_revoked_at": rfc3339_from_now(time::Duration::ZERO) });
    update_idp_config(&mut tx, &tenant.fed_id, revoked).await;
    tx.commit().await.unwrap();
    assert_eq!(
        scim.deactivate(&tenant, &tenant.token, second).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(subject_state(app, second).await, ("active".into(), 1));
}

// SEC-22: the token check and the deprovisioning are one serialised transaction. A
// revocation that is in flight when the request arrives is waited for, and then honoured.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_token_revocation_in_flight_is_waited_for_and_then_refuses_the_deprovisioning() {
    let scim = scim().await;
    let app = &scim.app;
    let tenant = seed_scim_tenant(app).await;
    let user = seed_subject(app, "KR", "KR").await;
    seed_membership(app, tenant.tenant_id, user).await;
    let client = seed_client(app, "first_party", &["openid"]).await;
    let family = seed_refresh_family(app, user, &client).await;

    // An administrator revokes the token; the transaction has not committed yet.
    let mut revoking = begin_tenant_tx(app, REALM, tenant.tenant_id).await.unwrap();
    let revoked = json!({ "scim_token_revoked_at": rfc3339_from_now(time::Duration::ZERO) });
    update_idp_config(&mut revoking, &tenant.fed_id, revoked).await;

    let deprovisioning = {
        let service = scim.service.clone();
        let token = SecretBytes::from_slice(tenant.token.as_bytes());
        let tenant_id = tenant.tenant_id;
        tokio::spawn(async move {
            service
                .deprovision(REALM, tenant_id, &token, user, DeprovisionTrigger::Delete)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !deprovisioning.is_finished(),
        "the token was judged without waiting for the revocation in flight"
    );
    revoking.commit().await.unwrap();

    let refused = deprovisioning.await.unwrap().unwrap_err();
    assert!(matches!(refused, Error::ScimForbidden), "{refused:?}");
    assert_eq!(live_memberships(app, tenant.tenant_id, user).await, 1);
    assert_eq!(subject_state(app, user).await, ("active".into(), 1));
    assert!(!family_state(app, family).await.0);
    let audited = events(
        app,
        REALM,
        Some(tenant.tenant_id),
        "scim.user_deprovisioned",
        0,
    )
    .await;
    assert!(audited.is_empty());
}

// The other order: a deprovisioning that already judged the token holds the revocation off
// until it is done, so its changes were all made while the token was still good.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_deprovisioning_in_flight_holds_off_the_revocation_of_its_token() {
    let scim = scim().await;
    let app = &scim.app;
    let tenant = seed_scim_tenant(app).await;
    let user = seed_subject(app, "KR", "KR").await;
    seed_membership(app, tenant.tenant_id, user).await;

    // The deprovisioning gets as far as the subject's row lock and waits there.
    let mut other_writer = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query("SELECT 1 FROM subjects WHERE sub = $1 FOR UPDATE")
        .bind(user)
        .execute(&mut *other_writer)
        .await
        .unwrap();
    let deprovisioning = {
        let service = scim.service.clone();
        let token = SecretBytes::from_slice(tenant.token.as_bytes());
        let tenant_id = tenant.tenant_id;
        tokio::spawn(async move {
            service
                .deprovision(REALM, tenant_id, &token, user, DeprovisionTrigger::Delete)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;

    let revoking = {
        let (app, fed_id, tenant_id) = (app.clone(), tenant.fed_id.clone(), tenant.tenant_id);
        tokio::spawn(async move {
            let mut tx = begin_tenant_tx(&app, REALM, tenant_id).await.unwrap();
            let revoked =
                json!({ "scim_token_revoked_at": rfc3339_from_now(time::Duration::ZERO) });
            update_idp_config(&mut tx, &fed_id, revoked).await;
            tx.commit().await.unwrap();
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !revoking.is_finished(),
        "the token was revoked under a deprovisioning that had accepted it"
    );

    other_writer.commit().await.unwrap();
    deprovisioning.await.unwrap().unwrap();
    revoking.await.unwrap();
    assert_eq!(live_memberships(app, tenant.tenant_id, user).await, 0);
}

// ---------------------------------------------------------------------------------------
// SEC-22 / SEC-23: regional policy and Korean identity verification
// ---------------------------------------------------------------------------------------

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn regional_policy_follows_the_subject_not_the_ip_address() {
    let app = app_pool().await;
    let service = RegionalComplianceService::new(app.clone());
    let kr_only = RegionalPolicy::from_stored(
        &region_policy(&["KR", "US"], &["KR"], "deny"),
        &json!({
            "KR": { "min_age": 14 },
            "US": { "min_age": 13, "terms_version": "us-3" },
        }),
    )
    .unwrap();

    // A Korean user on a trip: allowed from anywhere, with nothing to audit.
    let traveller = seed_subject(&app, "KR", "KR").await;
    for ip in ["DE", "US", "JP", "KR"] {
        let decision = service
            .evaluate(REALM, traveller, None, &kr_only, None, Some(&country(ip)))
            .await
            .unwrap();
        assert_eq!(decision, RegionDecision::Allow, "{ip}");
    }
    assert!(
        events_about(&app, traveller, "region.policy_denied")
            .await
            .is_empty()
    );

    // A US user is denied the KR-only app even from a Korean address.
    let foreigner = seed_subject(&app, "US", "US").await;
    let decision = service
        .evaluate(REALM, foreigner, None, &kr_only, None, Some(&country("KR")))
        .await
        .unwrap();
    assert_eq!(
        decision,
        RegionDecision::Deny(RegionDenial::CountryNotAllowed)
    );
    let audited = events_about(&app, foreigner, "region.policy_denied").await;
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0].ip_country.as_deref(), Some("KR"));
    assert_eq!(audited[0].metadata["reason"], "country_not_allowed");

    // An EU user must have accepted the current GDPR terms.
    let gdpr = RegionalPolicy::from_stored(
        &region_policy(&["KR", "EU"], &["KR", "DE"], "require_transfer_consent"),
        &json!({
            "KR": { "min_age": 14 },
            "EU": { "min_age": 16, "gdpr_terms_version": "2026-01" },
        }),
    )
    .unwrap();
    let european = seed_subject(&app, "EU", "DE").await;
    let evaluate = async || {
        service
            .evaluate(REALM, european, None, &gdpr, None, None)
            .await
            .unwrap()
    };
    let not_accepted = RegionDecision::Deny(RegionDenial::TermsNotAccepted {
        required_version: "2026-01".into(),
    });
    assert_eq!(evaluate().await, not_accepted);
    let accept = async |version: &str| {
        let consent_id = Uuid::new_v4();
        let mut tx = begin_realm_tx(&app, REALM).await.unwrap();
        sqlx::query(
            "INSERT INTO consent_records \
                 (consent_id, realm_id, sub, country_code, consent_kind, version) \
             VALUES ($1, $2, $3, 'DE', 'terms', $4)",
        )
        .bind(consent_id)
        .bind(REALM)
        .bind(european)
        .bind(version)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        consent_id
    };
    accept("2025-06").await;
    assert_eq!(evaluate().await, not_accepted);
    let current = accept("2026-01").await;
    assert_eq!(evaluate().await, RegionDecision::Allow);
    // Withdrawn terms do not count.
    let mut tx = begin_realm_tx(&app, REALM).await.unwrap();
    sqlx::query("UPDATE consent_records SET revoked_at = clock_timestamp() WHERE consent_id = $1")
        .bind(current)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(evaluate().await, not_accepted);
    // The same policy asks no terms of a subject whose home region requires none.
    assert_eq!(
        service
            .evaluate(REALM, traveller, None, &gdpr, None, None)
            .await
            .unwrap(),
        RegionDecision::Allow
    );
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn an_unserved_home_region_and_an_incomplete_stored_policy_never_default_to_allow() {
    let app = app_pool().await;
    let service = RegionalComplianceService::new(app.clone());
    let gdpr = RegionalPolicy::from_stored(
        &region_policy(&["KR", "EU"], &["KR", "DE"], "require_transfer_consent"),
        &json!({
            "KR": { "min_age": 14 },
            "EU": { "min_age": 16, "gdpr_terms_version": "2026-01" },
        }),
    )
    .unwrap();

    // A home region the app does not serve: closed, or open after a transfer consent given
    // to this very client, as the app's policy says.
    let visitor = seed_subject(&app, "US", "KR").await;
    let client = seed_client(&app, "third_party_untrusted", &["openid"]).await;
    let evaluate = async |policy: &RegionalPolicy| {
        service
            .evaluate(REALM, visitor, Some(&client), policy, None, None)
            .await
            .unwrap()
    };
    let kr_closed = RegionalPolicy::from_stored(
        &region_policy(&["KR"], &["KR"], "deny"),
        &json!({ "KR": { "min_age": 14 } }),
    )
    .unwrap();
    assert_eq!(
        evaluate(&gdpr).await,
        RegionDecision::Deny(RegionDenial::TransferConsentRequired)
    );
    let mut tx = begin_realm_tx(&app, REALM).await.unwrap();
    sqlx::query(
        "INSERT INTO consent_records \
             (consent_id, realm_id, sub, client_id, country_code, consent_kind, version) \
         VALUES ($1, $2, $3, $4, 'KR', 'cross_border_transfer', 'v1')",
    )
    .bind(Uuid::new_v4())
    .bind(REALM)
    .bind(visitor)
    .bind(&client)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(evaluate(&gdpr).await, RegionDecision::Allow);
    assert_eq!(
        evaluate(&kr_closed).await,
        RegionDecision::Deny(RegionDenial::RegionNotSupported)
    );

    // What is stored for a client is either a complete policy or an error. `{}`, the column
    // default, is not "no restriction".
    for (region, rules) in [
        (json!({}), json!({})),
        (
            region_policy(&["KR"], &[], "deny"),
            json!({ "KR": { "min_age": 14 } }),
        ),
        (
            region_policy(&["KR"], &["Korea"], "deny"),
            json!({ "KR": { "min_age": 14 } }),
        ),
        (
            region_policy(&["KR", "EU"], &["KR"], "deny"),
            json!({ "KR": { "min_age": 14 } }),
        ),
        (
            region_policy(&["EU"], &["DE"], "deny"),
            json!({ "EU": { "min_age": 16, "gdpr_terms_version": "" } }),
        ),
    ] {
        assert!(
            matches!(
                RegionalPolicy::from_stored(&region, &rules),
                Err(Error::InvalidConfig(_))
            ),
            "{region} {rules}"
        );
    }
}

// REQ-11: a US subject is let in only once it has accepted the US terms the app requires,
// and a US profile that names no terms is not a policy at all.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_us_subject_must_have_accepted_the_required_us_terms() {
    let app = app_pool().await;
    let service = RegionalComplianceService::new(app.clone());
    let us = region_policy(&["US"], &["US"], "deny");
    for incomplete in [
        json!({ "US": { "min_age": 13 } }),
        json!({ "US": { "min_age": 13, "terms_version": "" } }),
        json!({ "US": { "terms_version": "us-3" } }),
    ] {
        assert!(
            matches!(
                RegionalPolicy::from_stored(&us, &incomplete),
                Err(Error::InvalidConfig(_))
            ),
            "{incomplete}"
        );
    }
    // sso-policy checks this exact pair of stored documents against the OPA-checked YAML.
    let stored: Value = serde_json::from_str(include_str!(
        "../../sso-policy/tests/fixtures/miniapp-global-tool-region.json"
    ))
    .unwrap();
    let policy =
        RegionalPolicy::from_stored(&stored["region_policy_json"], &stored["verification_rules"])
            .unwrap();

    let american = seed_subject(&app, "US", "US").await;
    let evaluate = async || {
        service
            .evaluate(REALM, american, None, &policy, None, None)
            .await
            .unwrap()
    };
    let accept = async |version: &str| {
        let mut tx = begin_realm_tx(&app, REALM).await.unwrap();
        sqlx::query(
            "INSERT INTO consent_records \
                 (consent_id, realm_id, sub, country_code, consent_kind, version) \
             VALUES ($1, $2, $3, 'US', 'terms', $4)",
        )
        .bind(Uuid::new_v4())
        .bind(REALM)
        .bind(american)
        .bind(version)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    };
    let not_accepted = RegionDecision::Deny(RegionDenial::TermsNotAccepted {
        required_version: "us-3".into(),
    });
    assert_eq!(evaluate().await, not_accepted);
    accept("us-2").await;
    assert_eq!(evaluate().await, not_accepted);
    let audited = events_about(&app, american, "region.policy_denied").await;
    assert_eq!(audited.len(), 2);
    assert_eq!(audited[0].metadata["reason"], "terms_not_accepted");
    accept("us-3").await;
    assert_eq!(evaluate().await, RegionDecision::Allow);
}

fn region_policy(regions: &[&str], countries: &[&str], cross_region_access: &str) -> Value {
    json!({
        "supported_regions": regions,
        "allowed_countries": countries,
        "cross_region_access": cross_region_access,
    })
}

/// Accepts proofs of the form `ok:<ci>:<di>`.
struct TestVerifier;

impl KrIdentityVerifier for TestVerifier {
    fn verify(
        &self,
        proof: &SecretBytes,
    ) -> impl Future<Output = Result<KrIdentity, KrVerificationRejected>> + Send {
        let proof = std::str::from_utf8(proof.expose()).unwrap_or_default();
        let mut parts = proof.split(':');
        std::future::ready(match (parts.next(), parts.next(), parts.next()) {
            (Some("ok"), Some(ci), Some(di)) => KrIdentity::new(
                SecretBytes::from_slice(ci.as_bytes()),
                SecretBytes::from_slice(di.as_bytes()),
            ),
            _ => Err(KrVerificationRejected),
        })
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn korean_ci_is_stored_as_a_hash_and_gates_the_kr_profile() {
    let app = app_pool().await;
    let compliance = RegionalComplianceService::new(app.clone());
    let identity = KrIdentityService::new(app.clone(), TestVerifier);
    let requires_ci = RegionalPolicy::from_stored(
        &region_policy(&["KR"], &["KR"], "deny"),
        &json!({ "KR": { "min_age": 14, "require_claims_on_actions": { "payout": ["kr_ci"] } } }),
    )
    .unwrap();
    let ci_required = RegionDecision::Deny(RegionDenial::VerificationRequired {
        claim: VerificationClaimKind::KrCi,
    });
    let ci = unique("CI");
    let di = unique("DI");
    let proof = SecretBytes::from_slice(format!("ok:{ci}:{di}").as_bytes());
    let before = audit_high_water_mark().await;

    // A user without CI: only the action that needs it is closed.
    let user = seed_subject(&app, "KR", "KR").await;
    let evaluate = async |action: Option<&str>| {
        compliance
            .evaluate(REALM, user, None, &requires_ci, action, None)
            .await
            .unwrap()
    };
    assert_eq!(evaluate(Some("payout")).await, ci_required);
    assert_eq!(evaluate(Some("browse")).await, RegionDecision::Allow);
    assert_eq!(evaluate(None).await, RegionDecision::Allow);

    // A proof the provider rejects binds nothing.
    let rejected = identity
        .verify_and_bind(REALM, user, &SecretBytes::from_slice(b"forged"))
        .await;
    assert!(matches!(rejected, Err(Error::KrVerificationFailed)));
    assert_eq!(evaluate(Some("payout")).await, ci_required);

    identity.verify_and_bind(REALM, user, &proof).await.unwrap();
    identity.verify_and_bind(REALM, user, &proof).await.unwrap();
    assert_eq!(evaluate(Some("payout")).await, RegionDecision::Allow);

    let claims: Vec<(String, Vec<u8>, String)> = {
        let mut tx = begin_realm_tx(&app, REALM).await.unwrap();
        sqlx::query_as(
            "SELECT claim_type, claim_hash, country_code FROM verification_claims \
             WHERE sub = $1 ORDER BY claim_type",
        )
        .bind(user)
        .fetch_all(&mut *tx)
        .await
        .unwrap()
    };
    assert_eq!(
        claims,
        [
            (
                "kr_ci".to_owned(),
                sha256(ci.as_bytes()).to_vec(),
                "KR".to_owned()
            ),
            (
                "kr_di".to_owned(),
                sha256(di.as_bytes()).to_vec(),
                "KR".to_owned()
            ),
        ]
    );

    // One person, one account: the same CI cannot be bound to a second subject.
    let duplicate = seed_subject(&app, "KR", "KR").await;
    let refused = identity
        .verify_and_bind(REALM, duplicate, &proof)
        .await
        .unwrap_err();
    assert!(
        matches!(refused, Error::KrIdentityAlreadyBound),
        "{refused:?}"
    );
    assert!(!format!("{refused} {refused:?}").contains(&user.to_string()));

    // Neither value appears in any audit event of this test, nor in the claims table.
    let audited = events(&app, REALM, None, "kr.identity_verification", before).await;
    let mine: Vec<&Event> = audited
        .iter()
        .filter(|event| event.subject == Some(user) || event.subject == Some(duplicate))
        .collect();
    let outcomes: Vec<&str> = mine.iter().map(|event| event.outcome.as_str()).collect();
    assert_eq!(outcomes, ["deny", "allow", "allow", "deny"]);
    let everything = format!("{mine:?} {claims:?}");
    assert!(!everything.contains(&ci) && !everything.contains(&di));
}

async fn accept_terms(app: &PgPool, sub: Uuid, country: &str, version: &str) {
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query(
        "INSERT INTO consent_records \
             (consent_id, realm_id, sub, country_code, consent_kind, version) \
         VALUES ($1, $2, $3, $4, 'terms', $5)",
    )
    .bind(Uuid::new_v4())
    .bind(REALM)
    .bind(sub)
    .bind(country)
    .bind(version)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// An `age_verified` claim of `sub`, verified two days ago and expiring at `expires_at`.
async fn seed_age_claim(
    app: &PgPool,
    sub: Uuid,
    country: &str,
    expires_at: Option<OffsetDateTime>,
) {
    let mut tx = begin_realm_tx(app, REALM).await.unwrap();
    sqlx::query(
        "INSERT INTO verification_claims \
             (claim_id, realm_id, sub, claim_type, claim_hash, country_code, \
              verified_at, expires_at) \
         VALUES ($1, $2, $3, 'age_verified', $4, $5, now() - interval '2 days', $6)",
    )
    .bind(Uuid::new_v4())
    .bind(REALM)
    .bind(sub)
    .bind(Uuid::new_v4().as_bytes().to_vec())
    .bind(country)
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// `(reason, claim_type, min_age)` of the regional refusals about `sub` after `after`, and
/// the events as printed.
async fn region_denials(
    app: &PgPool,
    sub: Uuid,
    after: i64,
) -> (Vec<(String, Value, Value)>, String) {
    let audited = events(app, REALM, None, "region.policy_denied", after).await;
    let mine: Vec<&Event> = audited
        .iter()
        .filter(|event| event.subject == Some(sub))
        .collect();
    assert!(
        mine.iter()
            .all(|event| event.metadata["action"] == "signup")
    );
    let reasons = mine
        .iter()
        .map(|event| {
            let field = |name: &str| event.metadata[name].clone();
            (
                field("reason").as_str().unwrap().to_owned(),
                field("claim_type"),
                field("min_age"),
            )
        })
        .collect();
    (reasons, format!("{mine:?}"))
}

// SEC-23: the minimum age of a region is enforced when an account is created.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_signup_needs_evidence_of_the_minimum_age_of_the_home_region() {
    let app = app_pool().await;
    let compliance = RegionalComplianceService::new(app.clone());
    let policy = RegionalPolicy::from_stored(
        &region_policy(&["KR", "US", "EU"], &["KR", "US", "DE"], "deny"),
        &json!({
            "KR": { "min_age": 14 },
            "US": { "min_age": 13, "terms_version": "us-3" },
            "EU": { "min_age": 16, "gdpr_terms_version": "2026-01" },
        }),
    )
    .unwrap();
    let age_required = RegionDecision::Deny(RegionDenial::VerificationRequired {
        claim: VerificationClaimKind::AgeVerified,
    });
    // The day the service holds a date of birth against: the one that has begun everywhere.
    let now = OffsetDateTime::now_utc();
    let today = (now - time::Duration::hours(12)).date();
    // 29 February has no anniversary in a common year: the day before is older still.
    let years_ago = |years: i32| {
        today
            .replace_year(today.year() - years)
            .or_else(|_| (today - time::Duration::days(1)).replace_year(today.year() - years))
            .unwrap()
    };
    let before = audit_high_water_mark().await;

    for (region, country, min_age, terms) in [
        ("KR", "KR", 14, None),
        ("US", "US", 13, Some("us-3")),
        ("EU", "DE", 16, Some("2026-01")),
    ] {
        let user = seed_subject(&app, region, country).await;
        if let Some(version) = terms {
            accept_terms(&app, user, country, version).await;
        }
        let on = async |action: Option<&str>| {
            compliance
                .evaluate(REALM, user, None, &policy, action, None)
                .await
                .unwrap()
        };
        let signup = async |born: Option<Date>| {
            compliance
                .evaluate_signup(REALM, user, None, &policy, born, None)
                .await
                .unwrap()
        };
        // Every term is accepted, and there is still no evidence of age.
        assert_eq!(on(Some("signup")).await, age_required, "{region}");
        assert_eq!(signup(None).await, age_required, "{region}");
        assert_eq!(on(None).await, RegionDecision::Allow);
        assert_eq!(on(Some("browse")).await, RegionDecision::Allow);

        // A date of birth: the birthday itself is old enough, a day short is not.
        let too_young = RegionDecision::Deny(RegionDenial::BelowMinimumAge { min_age });
        let birthday = years_ago(i32::try_from(min_age).unwrap());
        let a_day_short = birthday + time::Duration::days(1);
        assert_eq!(
            signup(Some(birthday)).await,
            RegionDecision::Allow,
            "{region}"
        );
        assert_eq!(signup(Some(a_day_short)).await, too_young, "{region}");
        assert_eq!(
            signup(Some(today + time::Duration::days(1))).await,
            too_young
        );

        // A stored, unexpired `age_verified` claim is evidence; an expired one is not.
        seed_age_claim(&app, user, country, Some(now - time::Duration::days(1))).await;
        assert_eq!(on(Some("signup")).await, age_required, "{region}");
        seed_age_claim(&app, user, country, None).await;
        assert_eq!(on(Some("signup")).await, RegionDecision::Allow, "{region}");
        assert_eq!(signup(None).await, RegionDecision::Allow);
        // A stated date of birth short of the minimum is refused all the same.
        assert_eq!(signup(Some(a_day_short)).await, too_young);

        // Each refusal is audited with its reason, and never with the date of birth.
        let (reasons, printed) = region_denials(&app, user, before).await;
        let missing = (
            "verification_required".to_owned(),
            json!("age_verified"),
            Value::Null,
        );
        let young = ("below_minimum_age".to_owned(), Value::Null, json!(min_age));
        let expected = [&missing, &missing, &young, &young, &missing, &young];
        assert_eq!(reasons.iter().collect::<Vec<_>>(), expected, "{region}");
        for date in [birthday, a_day_short] {
            assert!(!printed.contains(&date.to_string()));
        }
    }
}

// ---------------------------------------------------------------------------------------
// SEC-23: SMS pumping, impossible travel
// ---------------------------------------------------------------------------------------

/// A clock the test moves by hand.
#[derive(Clone)]
struct TestClock {
    start: Instant,
    offset: Arc<Mutex<Duration>>,
}

impl TestClock {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            offset: Arc::new(Mutex::new(Duration::ZERO)),
        }
    }

    fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap() += by;
    }
}

impl MonotonicClock for TestClock {
    fn now(&self) -> Instant {
        self.start + *self.offset.lock().unwrap()
    }
}

struct Sms {
    app: PgPool,
    realm: &'static str,
    limiter: Arc<SmsRateLimiter<TestClock>>,
    clock: TestClock,
    /// Audit events older than this belong to earlier runs.
    before: i64,
}

/// A limiter for one of [`SMS_REALMS`], with that realm's counters of today cleared.
async fn sms(realm: &'static str, limits: SmsLimits) -> Sms {
    let app = role_pool(DbRole::App, 32).await;
    let owner = owner_pool().await;
    sqlx::query("DELETE FROM sms_rate_buckets WHERE realm_id = $1")
        .bind(realm)
        .execute(&owner)
        .await
        .unwrap();
    owner.close().await;
    let clock = TestClock::new();
    Sms {
        limiter: Arc::new(SmsRateLimiter::with_clock(
            app.clone(),
            key(9),
            limits,
            clock.clone(),
        )),
        app,
        realm,
        clock,
        before: audit_high_water_mark().await,
    }
}

fn open_limits() -> SmsLimits {
    SmsLimits {
        phone_per_minute: 1000,
        phone_per_hour: 1000,
        ip_per_hour: 1000,
        ..SmsLimits::default()
    }
}

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
}

impl Sms {
    async fn send(&self, phone: &str, ip: IpAddr, to: &str) -> Result<i32, Error> {
        send(&self.limiter, self.realm, true, phone, ip, to).await
    }

    async fn refusals(&self) -> Vec<Event> {
        events(
            &self.app,
            self.realm,
            None,
            "sms.rate_limit_exceeded",
            self.before,
        )
        .await
    }

    /// Today's count per destination country.
    async fn counted(&self) -> Vec<(String, i32)> {
        let mut tx = begin_realm_tx(&self.app, self.realm).await.unwrap();
        sqlx::query_as(
            "SELECT country_code, sent_count FROM sms_rate_buckets ORDER BY country_code",
        )
        .fetch_all(&mut *tx)
        .await
        .unwrap()
    }
}

async fn send(
    limiter: &SmsRateLimiter<TestClock>,
    realm: &str,
    sms_otp_enabled: bool,
    phone: &str,
    client_ip: IpAddr,
    to: &str,
) -> Result<i32, Error> {
    let phone = PhoneNumber::new(phone).unwrap();
    let destination_country = country(to);
    let request = SmsRequest {
        realm,
        sms_otp_enabled,
        phone: &phone,
        client_ip,
        destination_country: &destination_country,
    };
    limiter
        .authorize_send(request)
        .await
        .map(|permit| permit.sent_today_to_country)
}

fn limited_by(result: &Result<i32, Error>) -> Option<SmsLimitScope> {
    match result {
        Err(err @ Error::SmsRateLimited { scope }) => {
            assert_eq!(err.status_and_code().0, StatusCode::TOO_MANY_REQUESTS);
            Some(*scope)
        }
        _ => None,
    }
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_phone_number_is_limited_per_minute_and_never_stored() {
    let limits = SmsLimits {
        phone_per_minute: 2,
        ..open_limits()
    };
    let sms = sms("fed-sms-phone", limits).await;
    let victim = "+821012345678";

    assert_eq!(sms.send(victim, ip(1), "KR").await.unwrap(), 1);
    assert_eq!(sms.send(victim, ip(2), "KR").await.unwrap(), 2);
    // The third send within the minute is refused whatever address asks for it.
    for attempt in 3..=6 {
        let refused = sms.send(victim, ip(attempt), "KR").await;
        assert_eq!(limited_by(&refused), Some(SmsLimitScope::PhonePerMinute));
    }
    // Other numbers are unaffected, and refused sends were not counted.
    assert_eq!(sms.send("+821087654321", ip(1), "KR").await.unwrap(), 3);
    assert_eq!(sms.counted().await, [("KR".to_owned(), 3)]);

    // One audit event for the burst, and no trace of the number anywhere.
    let refusals = sms.refusals().await;
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].outcome, "deny");
    assert_eq!(refusals[0].metadata["limit"], "phone_per_minute");
    let stored = format!("{refusals:?} {:?}", sms.counted().await);
    for trace in ["821012345678", "1012345678", "12345678"] {
        assert!(!stored.contains(trace), "{stored}");
    }

    // A minute later the number can be reached again, and the next burst is audited with
    // the refusals that went unrecorded.
    sms.clock.advance(Duration::from_secs(60));
    assert_eq!(sms.send(victim, ip(1), "KR").await.unwrap(), 4);
    assert_eq!(sms.send(victim, ip(1), "KR").await.unwrap(), 5);
    assert!(sms.send(victim, ip(1), "KR").await.is_err());
    let refusals = sms.refusals().await;
    assert_eq!(refusals.len(), 2);
    assert_eq!(refusals[1].metadata["refusals_since_last_event"], 3);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_phone_number_is_limited_per_hour() {
    let limits = SmsLimits {
        phone_per_minute: 1,
        phone_per_hour: 3,
        ..open_limits()
    };
    let sms = sms("fed-sms-hour", limits).await;
    let phone = "+14155550123";
    for _ in 0..3 {
        sms.send(phone, ip(1), "US").await.unwrap();
        sms.clock.advance(Duration::from_secs(61));
    }
    let refused = sms.send(phone, ip(1), "US").await;
    assert_eq!(limited_by(&refused), Some(SmsLimitScope::PhonePerHour));
    sms.clock.advance(Duration::from_secs(3600));
    sms.send(phone, ip(1), "US").await.unwrap();
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_client_address_is_limited_per_hour() {
    let limits = SmsLimits {
        ip_per_hour: 3,
        ..open_limits()
    };
    let sms = sms("fed-sms-ip", limits).await;
    let number = |n: u32| format!("+8210{n:08}");

    // A bot walking through numbers from one address.
    for n in 0..3 {
        sms.send(&number(n), ip(7), "KR").await.unwrap();
    }
    for n in 3..6 {
        let refused = sms.send(&number(n), ip(7), "KR").await;
        assert_eq!(limited_by(&refused), Some(SmsLimitScope::IpPerHour));
    }
    // Another address still gets through, and the refused numbers were not used up.
    sms.send(&number(3), ip(8), "KR").await.unwrap();
    assert_eq!(sms.counted().await, [("KR".to_owned(), 4)]);
    let refusals = sms.refusals().await;
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].metadata["limit"], "ip_per_hour");
    assert!(!format!("{refusals:?}").contains("203.0.113"));
}

/// Many destinations: sends to different countries touch different rows, so only the cap
/// itself can make them take turns.
const COUNTRIES: [&str; 12] = [
    "KR", "JP", "US", "DE", "FR", "GB", "BR", "IN", "ID", "VN", "TH", "AU",
];

// SEC-23: the daily cap holds under concurrency, across countries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn the_realm_daily_cap_admits_exactly_its_number_of_concurrent_sends() {
    let sms = sms("fed-sms-daily", open_limits()).await;
    // Every connection is open before the first send, and all sends start together.
    let mut warm = Vec::new();
    for _ in 0..32 {
        warm.push(sms.app.acquire().await.unwrap());
    }
    drop(warm);
    let start = Arc::new(tokio::sync::Barrier::new(120));
    let mut sends = Vec::new();
    for n in 0..120_u8 {
        let (limiter, start) = (Arc::clone(&sms.limiter), Arc::clone(&start));
        sends.push(tokio::spawn(async move {
            let phone = format!("+8210{:08}", u32::from(n));
            let to = COUNTRIES[usize::from(n) % COUNTRIES.len()];
            start.wait().await;
            send(&limiter, "fed-sms-daily", true, &phone, ip(n), to).await
        }));
    }
    let (mut sent, mut refused) = (0, 0);
    for result in sends {
        match result.await.unwrap() {
            Ok(_) => sent += 1,
            refusal => {
                assert_eq!(
                    limited_by(&refusal),
                    Some(SmsLimitScope::RealmDaily),
                    "{refusal:?}"
                );
                refused += 1;
            }
        }
    }
    assert_eq!((sent, refused), (10, 110));
    let counted = sms.counted().await;
    assert_eq!(counted.iter().map(|(_, count)| count).sum::<i32>(), 10);

    // Still closed afterwards, for every destination; the counters did not move.
    for to in ["KR", "DE"] {
        let refusal = sms.send("+821099990000", ip(200), to).await;
        assert_eq!(limited_by(&refusal), Some(SmsLimitScope::RealmDaily));
    }
    assert_eq!(sms.counted().await, counted);

    // 112 refusals, one audit event: a flood cannot fill the append-only log.
    let refusals = sms.refusals().await;
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].outcome, "deny");
    assert_eq!(refusals[0].metadata["limit"], "realm_daily");
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn sms_is_refused_where_it_is_disabled_or_has_no_cap() {
    // `sms_otp` is off: 403, before anything is counted or looked up.
    let off = sms("fed-sms-off", open_limits()).await;
    let refused = send(&off.limiter, off.realm, false, "+821012345678", ip(1), "KR").await;
    let refused = refused.unwrap_err();
    assert!(matches!(refused, Error::SmsDisabled));
    assert_eq!(refused.status_and_code().0, StatusCode::FORBIDDEN);
    assert_eq!(off.counted().await.len(), 0);
    assert!(off.refusals().await.is_empty());

    // Enabled, but no daily cap was declared: fail closed.
    let zero = sms("fed-sms-zero", open_limits()).await;
    let refusal = zero.send("+821012345678", ip(1), "KR").await;
    assert_eq!(limited_by(&refusal), Some(SmsLimitScope::RealmDaily));
    assert_eq!(zero.counted().await.len(), 0);

    // A realm that does not exist sends nothing either.
    let unknown = send(
        &zero.limiter,
        "fed-no-such-realm",
        true,
        "+821012345678",
        ip(1),
        "KR",
    );
    assert!(matches!(unknown.await, Err(Error::RealmNotFound)));
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn impossible_travel_asks_for_step_up_and_is_audited() {
    let app = app_pool().await;
    let service = ImpossibleTravelService::new(app.clone(), ImpossibleTravelDetector::default());
    let sub = seed_subject(&app, "KR", "KR").await;
    let now = OffsetDateTime::now_utc();
    let seoul = LoginLocation::new(37.5665, 126.9780, now, None).unwrap();
    let at = |hours: i64| {
        LoginLocation::new(50.1109, 8.6821, now + time::Duration::hours(hours), None).unwrap()
    };

    // Frankfurt twelve hours later is a flight.
    let plausible = service
        .assess_and_record(REALM, sub, &seoul, &at(12), Some(&country("DE")))
        .await
        .unwrap();
    assert_eq!(plausible, TravelDecision::Allow);
    assert!(
        events_about(&app, sub, "login.impossible_travel")
            .await
            .is_empty()
    );

    // Frankfurt one hour later is not: step-up, not a block, and the subject stays active.
    let decision = service
        .assess_and_record(REALM, sub, &seoul, &at(1), Some(&country("DE")))
        .await
        .unwrap();
    assert!(
        matches!(decision, TravelDecision::RequireStepUpMfa { .. }),
        "{decision:?}"
    );
    assert_eq!(subject_state(&app, sub).await, ("active".into(), 1));

    let audited = events_about(&app, sub, "login.impossible_travel").await;
    assert_eq!(audited.len(), 1);
    let event = &audited[0];
    assert_eq!(event.ip_country.as_deref(), Some("DE"));
    assert_eq!(event.metadata["decision"], "require_step_up_mfa");
    assert_eq!(event.metadata["elapsed_minutes"], 60.0);
    // Coordinates are not kept.
    let metadata = event.metadata.to_string();
    for coordinate in ["37.5", "126.9", "50.1", "8.68"] {
        assert!(!metadata.contains(coordinate), "{metadata}");
    }
}
