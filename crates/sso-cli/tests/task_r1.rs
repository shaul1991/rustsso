//! R1: `serve` hands the provider the public keys of machine identities and the durable `jti`
//! replay store, when it is told where the keys are, and only then.
//!
//! The router is the one `serve` builds (`build_services` / `build_services_with` and
//! `build_app_router`) on a live PostgreSQL 16 named by `DATABASE_URL`, a role that owns the
//! schema and may create roles.
#![cfg(unix)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_cli::serve::{
    HostPorts, NHI_KEYS_FILE, NhiKeyRegistry, Pools, ServeError, ServeKeys, ServeSettings,
    VerifiedConfig, build_app_router, build_services, build_services_with,
};
use sso_crypto::{JwksKeyRing, SecretBytes, SigningAlgorithm, SigningKey};
use sso_domain::RealmId;
use sso_oidc::{NhiKeyResolver as _, PgJtiReplayStore, RealmKeys};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use url::form_urlencoded;
use uuid::Uuid;

const ECO: &str = "ecosystem";
const BASE_URL: &str = "https://auth.r1.invalid";
const TOKEN_PATH: &str = "/realms/ecosystem/oauth2/token";

static LOGINS: OnceCell<[PgConnectOptions; 2]> = OnceCell::const_new();

struct Db {
    owner: PgPool,
    app: PgPool,
    admin: PgPool,
    /// Audience of an API of `ecosystem` the identities of a test may call.
    target: String,
}

impl Db {
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL").expect("R1 needs a disposable PostgreSQL 16");
        let connect = |options: PgConnectOptions| async move {
            let pool = PgPoolOptions::new().max_connections(4);
            pool.connect_with(options).await.unwrap()
        };
        let owner = connect(url.parse().unwrap()).await;
        let [app, admin] = LOGINS
            .get_or_init(|| async {
                run_migrations(&owner).await.unwrap();
                PgJtiReplayStore::install(&owner).await.unwrap();
                sqlx::query(
                    "INSERT INTO realms
                        (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery)
                     VALUES ('admin', 'workforce_admin', 'required_passkey', 900, false),
                            ('ecosystem', 'ecosystem', 'optional_step_up', 1800, true)
                     ON CONFLICT (realm_id) DO NOTHING",
                )
                .execute(&owner)
                .await
                .unwrap();
                let login = async |role: DbRole| {
                    let password = Uuid::new_v4().simple().to_string();
                    provision_login_role(&owner, role, &password).await.unwrap();
                    let options = url.parse::<PgConnectOptions>().unwrap();
                    options.username(role.name()).password(&password)
                };
                [login(DbRole::App).await, login(DbRole::RealmAdmin).await]
            })
            .await;
        let client = format!("r1-{}", Uuid::new_v4().simple());
        let target = format!("api:{client}");
        sqlx::query(
            "INSERT INTO clients
                (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes,
                 allowed_exchange_auds, region_policy_json, auth_methods, access_ttl_sec,
                 config_sha256)
             VALUES ($1, 'ecosystem', 'first_party', $2, '{https://app.example.org/callback}',
                     '{openid,orders:read}', '{}', $3, '{passkey}', 900, repeat('0', 64))",
        )
        .bind(&client)
        .bind(&target)
        .bind(json!({"supported_regions": ["KR"], "cross_region_access": "deny"}))
        .execute(&owner)
        .await
        .unwrap();
        Self {
            app: connect(app.clone()).await,
            admin: connect(admin.clone()).await,
            owner,
            target,
        }
    }

    /// A machine identity of `ecosystem` with an owner of its own and a key of `algorithm`.
    async fn agent(&self, algorithm: SigningAlgorithm) -> Agent {
        let agent = Agent {
            id: Uuid::now_v7(),
            owner: Uuid::now_v7(),
            key: SigningKey::generate(algorithm).unwrap(),
        };
        sqlx::query(
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country, locale)
             VALUES ($1, 'ecosystem', 'active', 'KR', 'KR', 'ko-KR')",
        )
        .bind(agent.owner)
        .execute(&self.owner)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO nhi_principals
                (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes, allowed_audiences,
                 expires_at)
             VALUES ($1, 'ecosystem', 'ai_agent', $2, $3, '{orders:read}', $4,
                     now() + interval '1 day')",
        )
        .bind(agent.id)
        .bind(format!("agent-{}", agent.id))
        .bind(agent.owner)
        .bind(vec![self.target.clone()])
        .execute(&self.owner)
        .await
        .unwrap();
        agent
    }

    /// What `serve` does at start, with `ports`: a new provider, a new router.
    async fn serve(&self, ports: Option<HostPorts>) -> Router {
        let settings = ServeSettings {
            config_dir: examples(),
            secrets_dir: PathBuf::new(),
            base_url: BASE_URL.to_owned(),
            rp_id: "auth.r1.invalid".to_owned(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            recovery_cooldown_hours: 24,
        };
        let now = OffsetDateTime::now_utc();
        let config = VerifiedConfig::load(&settings.config_dir, now.unix_timestamp()).unwrap();
        let secret = || {
            SecretBytes::new(
                [Uuid::new_v4(), Uuid::new_v4()]
                    .map(Uuid::into_bytes)
                    .concat(),
            )
        };
        let realm_keys = |realm: &str| {
            let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
            let kid = key.kid().to_owned();
            let mut signing = JwksKeyRing::new();
            signing.stage(key).unwrap();
            signing.activate(&kid, now, Duration::minutes(15)).unwrap();
            let keys = RealmKeys {
                signing,
                mac_key: secret(),
                logout_signing: None,
            };
            (RealmId::new(realm).unwrap(), keys)
        };
        let keys = ServeKeys {
            realms: vec![realm_keys("admin"), realm_keys(ECO)],
            re_enrollment: secret(),
            subject_digest: secret(),
        };
        let pools = Pools {
            app: self.app.clone(),
            realm_admin: self.admin.clone(),
        };
        let built = match ports {
            // The entry point every caller before R1 uses, unchanged.
            None => build_services(&settings, config, pools, keys, None).await,
            Some(ports) => build_services_with(&settings, config, pools, keys, None, ports).await,
        };
        build_app_router(built.unwrap())
    }
}

struct Agent {
    id: Uuid,
    owner: Uuid,
    key: SigningKey,
}

impl Agent {
    fn claims(&self) -> Value {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        json!({
            "iss": self.id, "sub": self.id, "jti": Uuid::new_v4(), "iat": now, "exp": now + 60,
            "aud": format!("{BASE_URL}{TOKEN_PATH}"),
        })
    }

    fn assertion(&self) -> String {
        self.key.sign(&self.claims()).unwrap()
    }

    fn jwk(&self) -> Value {
        serde_json::to_value(self.key.verifying_key().to_jwk().unwrap()).unwrap()
    }

    fn entry(&self) -> Value {
        json!({"realm": ECO, "nhi_id": self.id, "keys": [self.jwk()]})
    }
}

fn examples() -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config");
    dir.canonicalize().unwrap()
}

fn realms() -> BTreeSet<String> {
    BTreeSet::from(["admin".to_owned(), ECO.to_owned()])
}

/// A key directory holding `registry`, readable by its owner only.
fn key_dir(registry: &Value) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(NHI_KEYS_FILE);
    fs::write(&file, registry.to_string()).unwrap();
    fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
    dir
}

fn load(dir: &Path) -> Result<NhiKeyRegistry, ServeError> {
    NhiKeyRegistry::load(&dir.canonicalize().unwrap(), &realms())
}

/// The ports of a server started with `dir` as its machine identity key directory.
fn ports(dir: &TempDir) -> HostPorts {
    HostPorts::default().with_nhi_keys(load(dir.path()).unwrap())
}

async fn get(router: &Router, path: &str) -> StatusCode {
    let request = Request::get(path).body(Body::empty()).unwrap();
    router.clone().oneshot(request).await.unwrap().status()
}

/// `client_credentials` with `assertion`, for `audience`.
async fn token(router: &Router, assertion: &str, audience: &str) -> (StatusCode, Value) {
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("audience", audience)
        .append_pair("client_assertion", assertion)
        .append_pair(
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        )
        .finish();
    let request = Request::post(TOKEN_PATH)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[track_caller]
fn assert_refused(answer: &(StatusCode, Value), what: &str) {
    assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{what}: {}", answer.1);
    assert_eq!(answer.1["error"], "invalid_client", "{what}");
    assert!(answer.1.get("access_token").is_none(), "{what}");
}

#[track_caller]
fn assert_issued(answer: &(StatusCode, Value), what: &str) {
    assert_eq!(answer.0, StatusCode::OK, "{what}: {}", answer.1);
    assert!(answer.1["access_token"].is_string(), "{what}");
}

fn part(assertion: &str, index: usize) -> Value {
    let part = assertion.split('.').nth(index).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

#[tokio::test]
async fn machine_identities_are_off_unless_serve_is_given_their_keys() {
    let db = Db::new().await;
    let agent = db.agent(SigningAlgorithm::EdDsa).await;
    let dir = key_dir(&json!([agent.entry()]));
    assert!(format!("{:?}", HostPorts::default()).contains("nhi_keys: None"));

    let default = db.serve(None).await;
    assert_eq!(get(&default, "/healthz").await, StatusCode::OK);
    assert_eq!(get(&default, "/readyz").await, StatusCode::OK);
    let assertion = agent.assertion();
    assert_refused(
        &token(&default, &assertion, &db.target).await,
        "default serve",
    );
    let explicit = db.serve(Some(HostPorts::default())).await;
    assert_refused(&token(&explicit, &assertion, &db.target).await, "no ports");

    // Being refused there claimed nothing: the same assertion is still unspent.
    let enabled = db.serve(Some(ports(&dir))).await;
    assert_eq!(get(&enabled, "/readyz").await, StatusCode::OK);
    assert_issued(
        &token(&enabled, &assertion, &db.target).await,
        "enabled serve",
    );
}

#[tokio::test]
async fn a_registered_key_gets_a_short_lived_token_and_nothing_else_does() {
    let db = Db::new().await;
    let ed = db.agent(SigningAlgorithm::EdDsa).await;
    let ec = db.agent(SigningAlgorithm::Es256).await;
    // Known to the database, but nobody gave `serve` a key for it.
    let unlisted = db.agent(SigningAlgorithm::EdDsa).await;
    let dir = key_dir(&json!([ed.entry(), ec.entry()]));
    let router = db.serve(Some(ports(&dir))).await;

    for agent in [&ed, &ec] {
        let (status, body) = token(&router, &agent.assertion(), &db.target).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["token_type"], "Bearer");
        assert!(
            (1..=300).contains(&body["expires_in"].as_i64().unwrap()),
            "{body}"
        );
        assert!(body.get("refresh_token").is_none());
        let claims = part(body["access_token"].as_str().unwrap(), 1);
        assert_eq!(claims["sub"], json!(agent.id));
        assert_eq!(claims["aud"], json!(db.target));
        assert_eq!(claims["nhi_kind"], "ai_agent");
    }

    assert_refused(
        &token(&router, &unlisted.assertion(), &db.target).await,
        "an identity without a registered key",
    );
    // Somebody else's key under the registered identity's name and `kid`.
    let stranger = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
    let der = stranger.expose_pkcs8_der();
    let impostor = SigningKey::from_pkcs8_der(ed.key.kid(), SigningAlgorithm::EdDsa, der).unwrap();
    let forged = impostor.sign(&ed.claims()).unwrap();
    assert_eq!(part(&forged, 0)["kid"], ed.key.kid());
    assert_refused(
        &token(&router, &forged, &db.target).await,
        "an unregistered key",
    );
    // The registered key under a `kid` the registry does not have for it.
    let der = ed.key.expose_pkcs8_der();
    let renamed = SigningKey::from_pkcs8_der("another-kid", SigningAlgorithm::EdDsa, der).unwrap();
    let wrong_kid = renamed.sign(&ed.claims()).unwrap();
    assert_refused(&token(&router, &wrong_kid, &db.target).await, "a wrong kid");
    // One identity's key does not speak for another.
    let borrowed = ed.key.sign(&ec.claims()).unwrap();
    assert_refused(
        &token(&router, &borrowed, &db.target).await,
        "another identity's key",
    );

    // A valid assertion whose payload or signature was changed on the way.
    let good = ed.assertion();
    let parts: Vec<&str> = good.split('.').collect();
    let mut claims = part(&good, 1);
    claims["jti"] = json!(Uuid::new_v4());
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let tampered = format!("{}.{payload}.{}", parts[0], parts[2]);
    assert_refused(
        &token(&router, &tampered, &db.target).await,
        "a changed payload",
    );
    let mut signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    signature[0] ^= 1;
    let signature = URL_SAFE_NO_PAD.encode(signature);
    let tampered = format!("{}.{}.{signature}", parts[0], parts[1]);
    assert_refused(
        &token(&router, &tampered, &db.target).await,
        "a changed signature",
    );
    // None of the refusals spent it.
    assert_issued(
        &token(&router, &good, &db.target).await,
        "the untouched assertion",
    );
}

#[tokio::test]
async fn a_spent_assertion_stays_spent_across_a_restart() {
    let db = Db::new().await;
    let agent = db.agent(SigningAlgorithm::EdDsa).await;
    let dir = key_dir(&json!([agent.entry()]));
    let assertion = agent.assertion();

    let first = db.serve(Some(ports(&dir))).await;
    assert_issued(
        &token(&first, &assertion, &db.target).await,
        "first presentation",
    );
    assert_refused(
        &token(&first, &assertion, &db.target).await,
        "replay, same process",
    );
    drop(first);

    // Everything `serve` holds in memory is gone; the key file is read again.
    let restarted = db.serve(Some(ports(&dir))).await;
    assert_refused(
        &token(&restarted, &assertion, &db.target).await,
        "replay after restart",
    );
    assert_issued(
        &token(&restarted, &agent.assertion(), &db.target).await,
        "a new assertion after restart",
    );
    let replays: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
         WHERE realm_id = 'ecosystem' AND subject_sub = $1 AND event_type = 'nhi.assertion.replayed'",
    )
    .bind(agent.id)
    .fetch_one(&db.owner)
    .await
    .unwrap();
    assert_eq!(replays, 2);
}

#[tokio::test]
async fn a_revoked_identity_or_one_whose_owner_is_inactive_is_refused_for_good() {
    let db = Db::new().await;
    let revoked = db.agent(SigningAlgorithm::EdDsa).await;
    let orphan = db.agent(SigningAlgorithm::EdDsa).await;
    let dir = key_dir(&json!([revoked.entry(), orphan.entry()]));
    let router = db.serve(Some(ports(&dir))).await;
    for agent in [&revoked, &orphan] {
        assert_issued(
            &token(&router, &agent.assertion(), &db.target).await,
            "while usable",
        );
    }

    sqlx::query("UPDATE nhi_principals SET revoked_at = now() WHERE nhi_id = $1")
        .bind(revoked.id)
        .execute(&db.owner)
        .await
        .unwrap();
    assert_refused(
        &token(&router, &revoked.assertion(), &db.target).await,
        "revoked",
    );

    let owner_status = async |status: &str| {
        sqlx::query("UPDATE subjects SET status = $2 WHERE sub = $1")
            .bind(orphan.owner)
            .bind(status)
            .execute(&db.owner)
            .await
            .unwrap();
    };
    owner_status("suspended").await;
    assert_refused(
        &token(&router, &orphan.assertion(), &db.target).await,
        "owner suspended",
    );
    // The refusal revoked the orphan, and its owner coming back does not undo that.
    owner_status("active").await;
    let revoked_at: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT revoked_at FROM nhi_principals WHERE nhi_id = $1")
            .bind(orphan.id)
            .fetch_one(&db.owner)
            .await
            .unwrap();
    assert!(revoked_at.is_some());
    let restarted = db.serve(Some(ports(&dir))).await;
    for router in [&router, &restarted] {
        for agent in [&revoked, &orphan] {
            assert_refused(
                &token(router, &agent.assertion(), &db.target).await,
                "for good",
            );
        }
    }
}

fn agent() -> Agent {
    Agent {
        id: Uuid::now_v7(),
        owner: Uuid::now_v7(),
        key: SigningKey::generate(SigningAlgorithm::EdDsa).unwrap(),
    }
}

#[test]
fn the_key_file_is_read_under_the_rules_of_every_other_key_file() {
    let agent = agent();
    let dir = key_dir(&json!([agent.entry()]));
    let file = dir.path().join(NHI_KEYS_FILE);
    let registry = load(dir.path()).unwrap();
    assert_eq!(
        registry.keys(ECO, agent.id),
        [agent.key.verifying_key().clone()]
    );
    assert_eq!(registry.keys("admin", agent.id).len(), 0);
    assert_eq!(registry.keys(ECO, Uuid::now_v7()).len(), 0);
    // Nothing of a key or of who holds one is printed.
    let printed = format!(
        "{registry:?} {:?}",
        HostPorts::default().with_nhi_keys(registry.clone())
    );
    for hidden in [agent.id.to_string(), agent.key.kid().to_owned()] {
        assert!(!printed.contains(&hidden), "{printed}");
    }
    assert!(
        !printed.contains(agent.jwk()["x"].as_str().unwrap()),
        "{printed}"
    );

    let refused = |dir: &Path, expected: &str| match load(dir) {
        Err(ServeError::Secret { file, reason }) if file == NHI_KEYS_FILE => {
            assert!(reason.contains(expected), "{reason}");
        }
        other => panic!("{expected}: {other:?}"),
    };
    // Nothing but read and write, and for the owner only: an executable registry is none.
    for mode in [0o644, 0o640, 0o604, 0o610, 0o601, 0o700, 0o500] {
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        refused(dir.path(), "group or others");
    }
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(load(dir.path()).is_ok());

    // The same bytes behind a link are not the same file, nor is a linked directory.
    let real = dir.path().join("real.json");
    fs::rename(&file, &real).unwrap();
    symlink(&real, &file).unwrap();
    refused(dir.path(), "symbolic link");
    fs::remove_file(&file).unwrap();
    refused(dir.path(), "cannot be read");
    fs::rename(&real, &file).unwrap();
    let canonical = dir.path().canonicalize().unwrap();
    let alias = canonical.join("alias");
    symlink(&canonical, &alias).unwrap();
    assert!(matches!(
        NhiKeyRegistry::load(&alias, &realms()),
        Err(ServeError::Secret { .. })
    ));
    // Nor one that is reached through a link further up, however the file itself looks.
    let nested = canonical.join("real/keys");
    fs::create_dir_all(&nested).unwrap();
    fs::copy(&file, nested.join(NHI_KEYS_FILE)).unwrap();
    symlink(canonical.join("real"), canonical.join("link")).unwrap();
    assert!(NhiKeyRegistry::load(&nested, &realms()).is_ok());
    assert_eq!(
        fs::canonicalize(canonical.join("link/keys")).unwrap(),
        nested
    );
    for through in [canonical.join("link/keys"), alias.join("real/keys")] {
        match NhiKeyRegistry::load(&through, &realms()) {
            Err(ServeError::Secret { reason, .. }) => {
                assert!(reason.contains("symbolic link"), "{reason}");
            }
            other => panic!("{}: {other:?}", through.display()),
        }
    }
    // A path with `..` in it is not walked at all, even where it leads back.
    fs::create_dir(canonical.join("sub")).unwrap();
    assert!(matches!(
        NhiKeyRegistry::load(&canonical.join("sub/.."), &realms()),
        Err(ServeError::InvalidSetting(..))
    ));
    assert!(NhiKeyRegistry::load(&canonical, &realms()).is_ok());
}

#[test]
fn a_registry_that_is_not_exactly_public_keys_of_served_realms_refuses_to_load() {
    let (a, b) = (agent(), agent());
    let entry =
        |realm: &str, id: &str, keys: Value| json!({"realm": realm, "nhi_id": id, "keys": keys});
    let id = a.id.to_string();
    let private = {
        let mut jwk = a.jwk();
        jwk["d"] = json!(URL_SAFE_NO_PAD.encode([7; 32]));
        jwk
    };
    let mut extra = a.entry();
    extra["note"] = json!("unexpected");
    let five = Value::Array(std::iter::repeat_with(|| agent().jwk()).take(5).collect());
    for (expected, registry) in [
        ("JSON", json!({"ecosystem": {}})),
        ("JSON", json!([extra])),
        ("JSON", json!([{"realm": ECO, "nhi_id": id}])),
        ("realm", json!([entry("elsewhere", &id, json!([a.jwk()]))])),
        (
            "canonical",
            json!([entry(ECO, &a.id.simple().to_string(), json!([a.jwk()]))]),
        ),
        (
            "canonical",
            json!([entry(ECO, &id.to_uppercase(), json!([a.jwk()]))]),
        ),
        (
            "canonical",
            json!([entry(ECO, "agent-triage", json!([a.jwk()]))]),
        ),
        ("one to four", json!([entry(ECO, &id, json!([]))])),
        ("one to four", json!([entry(ECO, &id, five)])),
        ("public", json!([entry(ECO, &id, json!([private]))])),
        ("public", json!([entry(ECO, &id, json!(["not a key"]))])),
        (
            "public",
            json!([entry(
                ECO,
                &id,
                json!([{"kty": "RSA", "n": "AQAB", "e": "AQAB"}])
            )]),
        ),
        (
            "share a kid",
            json!([entry(ECO, &id, json!([a.jwk(), a.jwk()]))]),
        ),
        ("twice", json!([a.entry(), b.entry(), a.entry()])),
    ] {
        let dir = key_dir(&registry);
        match load(dir.path()) {
            Err(ServeError::Secret { file, reason }) => {
                assert_eq!(file, NHI_KEYS_FILE);
                assert!(reason.contains(expected), "{expected}: {reason}");
            }
            other => panic!("{expected}: {other:?}"),
        }
    }
    let dir = key_dir(&Value::String("not a list".to_owned()));
    fs::write(dir.path().join(NHI_KEYS_FILE), "not json").unwrap();
    assert!(load(dir.path()).is_err());

    // Several identities, several keys each, and an empty registry are all fine.
    let both = json!([entry(ECO, &id, json!([a.jwk(), b.jwk()])), b.entry()]);
    let registry = load(key_dir(&both).path()).unwrap();
    assert_eq!(registry.keys(ECO, a.id).len(), 2);
    assert_eq!(registry.keys(ECO, b.id).len(), 1);
    assert!(load(key_dir(&json!([])).path()).is_ok());
}
