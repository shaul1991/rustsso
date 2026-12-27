//! The forward-auth gateway, the rate limiter, the first-operator bootstrap and invitations,
//! on the PostgreSQL 16 that `DATABASE_URL` names, as a role that may create roles.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request};
use axum::middleware::from_fn_with_state;
use axum::{Router, routing::any};
use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use sso_cli::bootstrap::{AdminBootstrap, BootstrapError, BootstrapService, InviteService};
use sso_cli::serve::{forward_auth::*, rate_limit::*};
use sso_crypto::{MasterKek, PiiBinding, PiiKeyRecord, SecretBytes};
use sso_storage::{DbRole, begin_realm_tx, provision_login_role, run_migrations};
use sso_webauthn::{ReEnrollmentKey, WebAuthnConfig, WebAuthnService};
use time::Duration;
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use uuid::Uuid;

const PORTAL: &str = "https://account.edge.test";
static LOGIN: OnceCell<String> = OnceCell::const_new();

/// The owner of the schema, and `rustsso_app`.
async fn pools() -> [PgPool; 2] {
    let url = std::env::var("DATABASE_URL").expect("this needs a disposable PostgreSQL 16");
    let options: PgConnectOptions = url.parse().unwrap();
    let owner = PgPoolOptions::new().connect_lazy_with(options.clone());
    let init = || async {
        run_migrations(&owner).await.unwrap();
        let password = Uuid::new_v4().to_string();
        let login = provision_login_role(&owner, DbRole::App, &password);
        login.await.unwrap();
        password
    };
    let password = LOGIN.get_or_init(init).await;
    let app = options.username(DbRole::App.name()).password(password);
    [owner, PgPoolOptions::new().connect_lazy_with(app)]
}

/// Runs the statements of `sql` in the context of `realm`.
async fn run(owner: &PgPool, realm: &str, sql: String) {
    let mut tx = begin_realm_tx(owner, realm).await.unwrap();
    let sql = sqlx::raw_sql(AssertSqlSafe(sql));
    sql.execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

/// The one value `sql` selects in the context of `realm`, as text.
async fn text(owner: &PgPool, realm: &str, sql: String) -> String {
    let mut tx = begin_realm_tx(owner, realm).await.unwrap();
    let sql = sqlx::query_scalar(AssertSqlSafe(sql));
    sql.fetch_one(&mut *tx).await.unwrap()
}

const LOG: &str = "SELECT string_agg(e::text, ' ') FROM audit_events e WHERE realm_id =";

async fn new_realm(owner: &PgPool) -> String {
    let realm = format!("edge-{}", Uuid::new_v4().simple());
    let sql = format!(
        "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec) \
         VALUES ('{realm}', 'ecosystem', 'optional_step_up', 1800)"
    );
    run(owner, &realm, sql).await;
    realm
}

/// A subject of `realm` with a session in `state`: the subject and the cookie.
async fn sign_in(owner: &PgPool, realm: &str, state: &str, mfa: bool) -> (Uuid, String) {
    let sub = Uuid::now_v7();
    let token = format!("{realm}.{0}{0:.11}", Uuid::new_v4().simple().to_string());
    let sql = format!(
        "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
         VALUES ('{sub}', '{realm}', 'active', 'KR', 'KR'); \
         INSERT INTO user_portal_sessions (realm_id, subject_id, token_hash, csrf_token_hash, \
             state, session_version, mfa_verified_at, uv_verified_at, expires_at) \
         SELECT '{realm}', '{sub}', h, h, '{state}', 1, CASE WHEN {mfa} THEN now() END, now(), \
             now() + interval '1 hour' FROM sha256('{token}') h"
    );
    run(owner, realm, sql).await;
    (sub, format!("theme=dark; rustsso_user={token}"))
}

/// Puts `email` into the vault as the address of `sub`.
async fn store_email(owner: &PgPool, realm: &str, sub: Uuid, email: &str) {
    let kek = MasterKek::from_bytes(&[7; 32]).unwrap();
    let binding = PiiBinding::new(realm, sub).unwrap();
    let key = PiiKeyRecord::generate(&kek, &binding).unwrap();
    let profile = json!({ "email": email }).to_string();
    let sealed = key.encrypt(&kek, &binding, profile.as_bytes()).unwrap();
    let hex = |bytes: &[u8]| format!("{bytes:02x?}").replace(['[', ']', ',', ' '], "");
    let [dek, payload] = [key.wrapped_dek(), &sealed.encrypted_payload].map(hex);
    let nonce = hex(&sealed.nonce);
    let sql = format!(
        "INSERT INTO pii_encryption_keys (sub, realm_id, wrapped_dek) \
         VALUES ('{sub}', '{realm}', '\\x{dek}'); \
         INSERT INTO pii_vault (sub, realm_id, encrypted_payload, nonce) \
         VALUES ('{sub}', '{realm}', '\\x{payload}', '\\x{nonce}')"
    );
    run(owner, realm, sql).await;
}

/// What the gateway says to a browser that asks for `url`: the status and the headers.
async fn ask(gateway: &Router, url: &str, cookie: &str, change: (&str, &str)) -> (u16, HeaderMap) {
    let (scheme, rest) = url.split_once("://").unwrap();
    let (host, uri) = rest.split_at(rest.find('/').unwrap());
    let mut request = Request::get(FORWARD_AUTH_PATH).header("remote-user", "root");
    for (name, value) in [
        ("cookie", cookie),
        ("accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
        ("x-forwarded-method", "GET"),
        ("x-forwarded-proto", scheme),
        ("x-forwarded-host", host),
        ("x-forwarded-uri", uri),
        ("x-original-method", "GET"),
        ("x-original-url", url),
    ] {
        let value = if name == change.0 { change.1 } else { value };
        request = request.header(name, value);
    }
    let request = request.body(Body::empty()).unwrap();
    let response = gateway.clone().oneshot(request).await.unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    (response.status().as_u16(), response.headers().clone())
}

fn gateway(app: PgPool, realms: [&str; 2], tenant: Uuid, target_headers: TargetHeaders) -> Router {
    let group = json!([{ "tenant_id": tenant, "app_id": "wiki", "role_key": "editor" }]);
    let policy = json!({ "rules": [
        { "host": "app.edge.test", "path_prefix": "/public", "access": "bypass" },
        { "host": "app.edge.test", "path_prefix": "/closed", "access": "deny" },
        { "host": "app.edge.test", "path_prefix": "/vault", "access": "two_factor" },
        { "host": "app.edge.test", "path_prefix": "/wiki", "access": "one_factor", "groups": group },
        { "host": "app.edge.test", "path_prefix": "/other", "access": "one_factor", "realm": realms[1] },
        { "host": "*.app.edge.test", "access": "deny" },
        { "host": "*.edge.test", "access": "one_factor" },
    ]});
    let hosts = ["app.edge.test", "account.edge.test"];
    let config = ForwardAuthConfig {
        portal_origin: PORTAL.to_owned(),
        realms: realms.map(str::to_owned).into(),
        default_realm: realms[0].to_owned(),
        allowed_redirect_hosts: hosts.map(str::to_owned).into(),
        target_headers,
        policy: serde_json::from_value(policy).unwrap(),
        pii_kek: MasterKek::from_bytes(&[7; 32]).ok(),
    };
    build_forward_auth_router(ForwardAuthState::new(config, app).unwrap())
}

#[tokio::test]
async fn forward_auth_allows_what_the_rules_and_the_live_session_allow() {
    let [owner, app] = pools().await;
    let (realm, other) = (new_realm(&owner).await, new_realm(&owner).await);
    let tenant = Uuid::new_v4();
    let gateway = gateway(app, [&realm, &other], tenant, TargetHeaders::Forwarded);
    let (sub, one) = sign_in(&owner, &realm, "active", false).await;
    let (_, two) = sign_in(&owner, &realm, "active", true).await;
    let (_, pending) = sign_in(&owner, &realm, "mfa_pending", false).await;

    // A stored address that tries to add a header, besides the one the client sent.
    for (email, header) in [
        ("me@edge.test\r\n", Some("me@edge.test")),
        ("me@edge.test\r\nRemote-User: root", None),
        ("me@edge.test,root@edge.test", None),
    ] {
        let (sub, cookie) = sign_in(&owner, &realm, "active", false).await;
        store_email(&owner, &realm, sub, email).await;
        let (status, headers) = ask(&gateway, "https://app.edge.test/", &cookie, ("", "")).await;
        let remote = |name: &str| headers.get(name).map(|value| value.to_str().unwrap());
        assert_eq!((status, remote("remote-email")), (200, header));
        let names = ["user", "realm", "auth-method", "mfa-verified"];
        let values = names.map(|name| remote(&format!("remote-{name}")).unwrap());
        assert_eq!(
            values,
            [&sub.to_string(), realm.as_str(), "passkey", "false"]
        );
    }

    let planted = format!("{one}; {two}");
    for (path, cookie, expected) in [
        ("/public/a", "", 200),
        ("/publicity", "", 302),
        ("/closed/", &two, 403),
        ("/closed;v=1/a%20b", &two, 403),
        ("/%63losed?a=/../b", &two, 403),
        ("/vault", &one, 403),
        ("/vault", &two, 200),
        ("/wiki", &one, 403),
        ("/other", &one, 403),
        ("/x", &pending, 302),
        ("/x", &planted, 302),
    ] {
        let url = format!("https://app.edge.test{path}");
        let (status, headers) = ask(&gateway, &url, cookie, ("", "")).await;
        assert_eq!(status, expected, "{path} {cookie}");
        let named = path == "/vault" && status == 200;
        assert_eq!(headers.contains_key("remote-user"), named);
    }

    // What two servers could read differently is no way around a rule.
    let odd = "//closed /a//b /public/../closed /a/. /a/%2e%2E/b /public/..%2fclosed /a%5Cb /a\\b \
               /..;x/closed /;x/b /a%252e /a%0d%0ab /a%00 /a% /a%zz /a%+1 /%ff /a#b";
    for path in odd.split(' ') {
        let url = format!("https://app.edge.test{path}");
        assert_eq!(ask(&gateway, &url, &two, ("", "")).await.0, 400, "{path}");
    }

    let member = format!(
        "SELECT set_config('app.tenant_id', '{tenant}', true); \
         INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status) \
         VALUES ('{tenant}', '{realm}', 'internal_unit', 'KR', 'active'); \
         INSERT INTO tenant_memberships (membership_id, realm_id, tenant_id, sub, app_id, \
             role_key, permissions, granted_by_sub) \
         VALUES ('{sub}', '{realm}', '{tenant}', '{sub}', 'wiki', 'editor', '{{}}', '{sub}')"
    );
    run(&owner, &realm, member).await;
    for (cookie, expected) in [(&one, 200), (&two, 403)] {
        let wiki = ask(&gateway, "https://app.edge.test/wiki", cookie, ("", "")).await;
        assert_eq!(wiki.0, expected);
    }

    for change in [
        "user_portal_sessions SET state = 'revoked', revoked_at = now() WHERE subject_id",
        "user_portal_sessions SET last_seen_at = now() - interval '31 minutes' WHERE subject_id",
        "user_portal_sessions SET created_at = now() - interval '2 hours', \
             expires_at = now() - interval '1 second' WHERE subject_id",
        "subjects SET session_version = 2 WHERE sub",
        "subjects SET status = 'suspended' WHERE sub",
    ] {
        let (sub, cookie) = sign_in(&owner, &realm, "active", true).await;
        let api = ("accept", "application/json");
        let before = ask(&gateway, "https://app.edge.test/", &cookie, api).await;
        run(&owner, &realm, format!("UPDATE {change} = '{sub}'")).await;
        let after = ask(&gateway, "https://app.edge.test/", &cookie, api).await;
        assert_eq!((before.0, after.0), (200, 401), "{change}");
    }
}

#[tokio::test]
async fn forward_auth_redirects_only_pages_and_only_back_to_allowed_hosts() {
    let [owner, app] = pools().await;
    let realm = new_realm(&owner).await;
    let (_, pending) = sign_in(&owner, &realm, "mfa_pending", false).await;
    let build = |from| gateway(app.clone(), [&realm, &realm], Uuid::nil(), from);
    let (caddy, nginx) = (
        build(TargetHeaders::Forwarded),
        build(TargetHeaders::OriginalUrl),
    );
    let (page, own) = (
        "https://app.edge.test/a?b=1&c=2",
        "https://account.edge.test/x",
    );
    let next = "https%3A%2F%2Fapp.edge.test%2Fa%3Fb%3D1%26c%3D2";
    let login = format!("{PORTAL}/login?realm={realm}&next={next}");
    let mfa = format!("{PORTAL}/mfa?realm={realm}&next=%2Fx");
    for (gateway, url, cookie, status, location) in [
        (&caddy, page, "", 302, login.as_str()),
        (&caddy, own, &pending, 302, &mfa),
        (&nginx, page, "", 401, &login),
    ] {
        let (answered, headers) = ask(gateway, url, cookie, ("", "")).await;
        assert_eq!(answered, status);
        assert_eq!(headers["location"], location);
    }
    for (url, change, status) in [
        ("https://evil.edge.test/", ("", ""), 401),
        ("https://app.edge.test:8443/", ("", ""), 401),
        ("http://app.edge.test/", ("", ""), 401),
        ("https://App.edge.test.:443/closed", ("", ""), 403),
        ("https://x.app.edge.test/", ("", ""), 403),
        ("https://xedge.test/", ("", ""), 403),
        ("https://evil.test@app.edge.test/", ("", ""), 400),
        ("https://evil.test\\@app.edge.test/", ("", ""), 400),
        ("https://app.edge.test?/x", ("", ""), 400),
        ("https:///app.edge.test/", ("", ""), 400),
        ("javascript://app.edge.test/", ("", ""), 400),
        (page, ("accept", "*/*"), 401),
        (page, ("accept", "application/json, text/html;q=0.5"), 401),
        (page, ("x-forwarded-method", "POST"), 401),
    ] {
        let (answered, headers) = ask(&caddy, url, "", change).await;
        assert_eq!(answered, status, "{url} {change:?}");
        assert!(!headers.contains_key("location"), "{url} {change:?}");
    }
}

struct Down;

impl RateLimitStore for Down {
    fn hit<'a>(&'a self, _: &'a str, _: RateLimit) -> HitFuture<'a> {
        Box::pin(std::future::ready(Err(RateLimitUnavailable)))
    }
}

#[tokio::test]
async fn the_rate_limiter_answers_429_and_ignores_a_forged_forwarded_for() {
    let app = |store: Arc<dyn RateLimitStore>| {
        let limit = |max| json!({ "max_requests": max, "window_secs": 60 });
        let limits = json!({ "per_ip": limit(2), "per_account": limit(3) });
        let config =
            json!({ "trusted_proxies": ["10.0.0.0/8"], "limits": { "oauth_token": limits } });
        let limiter = RateLimiter::new(
            serde_json::from_value(config).unwrap(),
            store,
            NameDigest::new(&SecretBytes::new(vec![7; 32])),
        )
        .unwrap();
        let layer = from_fn_with_state(limiter, enforce);
        Router::new().fallback(any(|| async { "ok" })).layer(layer)
    };
    let limited = app(Arc::new(MemoryRateLimitStore::default()));
    let down = app(Arc::new(Down));
    for (app, peer, forwarded, account, status) in [
        // A client that is no proxy makes up a new address each time, and is one client still.
        (&limited, "203.0.113.9", "1.1.1.1", "", 200),
        (&limited, "203.0.113.9", "1.1.1.2", "", 200),
        (&limited, "203.0.113.9", "1.1.1.3", "", 429),
        // Behind the proxy each client has a limit, and an account one from everywhere.
        (&limited, "10.0.0.1", "198.51.100.1", "agent-1", 200),
        (&limited, "10.0.0.1", "198.51.100.2", "agent-1", 200),
        (&limited, "10.0.0.1", "198.51.100.3", "agent-1", 200),
        (&limited, "10.0.0.1", "198.51.100.4", "agent-1", 429),
        (&limited, "10.0.0.1", "198.51.100.5", "agent-2", 200),
        // Fail closed: no peer address, and no store.
        (&limited, "", "", "", 503),
        (&down, "203.0.113.9", "", "", 503),
    ] {
        let request = Request::post("/realms/eco/oauth2/token");
        let request = request.header("x-forwarded-for", forwarded);
        let mut request = request.body(Body::empty()).unwrap();
        let extensions = request.extensions_mut();
        extensions.insert(RateLimitAccount(account.to_owned()));
        if let Ok(peer) = peer.parse() {
            extensions.insert(ConnectInfo(SocketAddr::new(peer, 1)));
        }
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status, "{peer} {forwarded} {account}");
        if status == 429 {
            let head = response.headers().clone();
            assert_eq!(head["cache-control"], "no-store");
            let retry = head["retry-after"].to_str().unwrap();
            assert!((1..=60).contains(&retry.parse::<u8>().unwrap()));
            let body = to_bytes(response.into_body(), 999).await.unwrap();
            let expected = format!(r#"{{"error":"rate_limited","retry_after_secs":{retry}}}"#);
            assert_eq!(body, expected);
        }
    }
}

#[tokio::test]
async fn a_bootstrap_token_enrols_the_first_operator_once() {
    let [owner, app] = pools().await;
    let request = AdminBootstrap {
        realm: format!("ops-{}", Uuid::new_v4().simple()),
        home_region: "KR".to_owned(),
        declared_country: "KR".to_owned(),
    };
    let realm = request.realm.as_str();
    let installer = BootstrapService::new(owner.clone());
    let server = BootstrapService::new(app.clone());
    // The server's own role cannot do it, and leaves nothing half done.
    let denied = server.create_admin_bootstrap(&request).await;
    assert!(matches!(denied, Err(BootstrapError::Storage(_))));
    let people = AdminBootstrap {
        realm: new_realm(&owner).await,
        ..request.clone()
    };
    let wrong = installer.create_admin_bootstrap(&people).await;
    assert!(matches!(wrong, Err(BootstrapError::NotAnAdminRealm)));

    let first = installer.create_admin_bootstrap(&request).await.unwrap();
    let left = first.expires_at - time::OffsetDateTime::now_utc();
    assert!(first.realm_created && left > Duration::minutes(9) && left <= Duration::minutes(10));
    let old = first.token.expose().to_owned();
    assert!(old.len() == 43 && !format!("{first:?}").contains(&old));
    let again = installer.create_admin_bootstrap(&request).await.unwrap();
    assert!(again.operator == first.operator && !again.realm_created);
    let (operator, token) = (again.operator, again.token.expose().to_owned());
    let mut printed = Vec::new();
    again.print(&mut printed).unwrap();
    let printed = String::from_utf8(printed).unwrap();
    assert_eq!(printed.matches(&token).count(), 1);

    let stored = format!(
        "SELECT concat_ws(' ', kind, mfa_policy, code_hash = sha256('{token}')) \
         FROM realms NATURAL JOIN realm_signup_invites WHERE id = '{operator}'"
    );
    let stored = text(&owner, realm, stored).await;
    assert_eq!(stored, "workforce_admin required_passkey t");
    let granted = "SELECT permissions::text FROM tenant_memberships WHERE sub";
    let granted = text(&owner, realm, format!("{granted} = '{operator}'")).await;
    assert_eq!(granted, "{admin:*}");

    for (realm, wrong) in [(realm, &old), (&people.realm, &token)] {
        let refused = server.redeem(realm, wrong).await;
        assert!(matches!(refused, Err(BootstrapError::InvalidToken)));
    }
    // It opens a passkey ceremony of the operator, and a dismissed prompt does not spend it.
    let [rp_id, rp_origin, rp_name] = ["edge.test", PORTAL, "edge"].map(str::to_owned);
    let rp = WebAuthnConfig {
        rp_id,
        rp_origin,
        rp_name,
    };
    let key = ReEnrollmentKey::new(&SecretBytes::new(vec![7; 32])).unwrap();
    let passkeys = WebAuthnService::new(app.clone(), &rp, key).unwrap();
    let (sub, may) = server.check(realm, &token).await.unwrap();
    assert_eq!(sub, operator);
    let start = passkeys.start_registration(realm, sub, &may, "op", "op");
    start.await.unwrap();
    let (one, two) = tokio::join!(server.redeem(realm, &token), server.redeem(realm, &token));
    assert_ne!(one.is_ok(), two.is_ok());
    let log = text(&owner, realm, format!("{LOG} '{realm}'")).await;
    assert!(log.contains("admin.bootstrap.issue") && log.contains("admin.bootstrap.redeem"));
    assert!(!log.contains(&token) && !log.contains(&old));

    // Expired, and of an operator who has a passkey by now.
    for change in [
        "UPDATE realm_signup_invites SET expires_at = now() WHERE id =",
        "INSERT INTO webauthn_credentials (credential_id, realm_id, sub, passkey_json) \
         SELECT sha256(sub::text::bytea), realm_id, sub, '{}' FROM subjects WHERE sub =",
    ] {
        let issued = installer.create_admin_bootstrap(&request).await.unwrap();
        assert!(server.check(realm, issued.token.expose()).await.is_ok());
        run(&owner, realm, format!("{change} '{operator}'")).await;
        let refused = server.redeem(realm, issued.token.expose()).await;
        assert!(matches!(refused, Err(BootstrapError::InvalidToken)));
    }
    let refused = installer.create_admin_bootstrap(&request).await;
    assert!(matches!(refused, Err(BootstrapError::AlreadyBootstrapped)));

    // The operators' realm takes no invitation, and the token does not show as one.
    let invites = InviteService::new(app, None);
    let page = invites.list_invites(realm).await.unwrap();
    let refused = invites.create_invite(realm, None, 1, Duration::DAY).await;
    assert!(page.is_empty() && matches!(refused, Err(BootstrapError::RealmNotInvitable)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bootstrap_token_that_expires_while_its_lock_is_waited_for_is_refused() {
    let [owner, app] = pools().await;
    let request = AdminBootstrap {
        realm: format!("ops-{}", Uuid::new_v4().simple()),
        home_region: "KR".to_owned(),
        declared_country: "KR".to_owned(),
    };
    let (realm, server) = (request.realm.clone(), BootstrapService::new(app));
    let installer = BootstrapService::new(owner.clone());
    let issued = installer.create_admin_bootstrap(&request).await.unwrap();
    let (operator, token) = (issued.operator, issued.token.expose().to_owned());
    let soon = "UPDATE realm_signup_invites SET expires_at = clock_timestamp() + interval '1.5 s'";
    run(&owner, &realm, format!("{soon} WHERE id = '{operator}'")).await;

    // Somebody holds the row past that and changes nothing.
    let mut holder = begin_realm_tx(&owner, &realm).await.unwrap();
    let hold = "SELECT FROM realm_signup_invites WHERE id = $1 FOR UPDATE";
    let hold = sqlx::query(hold).bind(operator).execute(&mut *holder);
    assert_eq!(hold.await.unwrap().rows_affected(), 1);
    let redeemed = tokio::spawn({
        let realm = realm.clone();
        async move { server.redeem(&realm, &token).await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(1800)).await;
    assert!(!redeemed.is_finished());
    holder.rollback().await.unwrap();
    let refused = redeemed.await.unwrap();
    assert!(matches!(refused, Err(BootstrapError::InvalidToken)));
    let spent = format!("SELECT use_count::text FROM realm_signup_invites WHERE id = '{operator}'");
    assert_eq!(text(&owner, &realm, spent).await, "0");
    let log = text(&owner, &realm, format!("{LOG} '{realm}'")).await;
    assert!(!log.contains("admin.bootstrap.redeem"));
}

#[tokio::test]
async fn invitations_are_created_listed_and_revoked_in_their_realm() {
    let [owner, app] = pools().await;
    let (realm, other) = (new_realm(&owner).await, new_realm(&owner).await);
    let (actor, day) = (Uuid::now_v7(), Duration::DAY);
    let invites = InviteService::new(app, Some(actor));
    for (email, uses, ttl) in [
        (Some("no address"), 1, day),
        (Some("bootstrap:operator@edge.test"), 1, day),
        (None, 0, day),
        (None, 1, Duration::ZERO),
        (None, 1, Duration::days(91)),
    ] {
        let refused = invites.create_invite(&realm, email, uses, ttl).await;
        assert!(matches!(refused, Err(BootstrapError::InvalidInput(_))));
    }
    let bound = invites.create_invite(&realm, Some(" New@Edge.Test "), 1, day);
    let bound = bound.await.unwrap().invite;
    assert_eq!(bound.allowed_email.as_deref(), Some("new@edge.test"));
    let open = invites.create_invite(&realm, None, 25, day).await.unwrap();
    let (code, id) = (open.code.expose().to_owned(), open.invite.id);
    assert!(!format!("{open:?}").contains(&code));
    let stored = "SELECT id::text FROM realm_signup_invites WHERE code_hash = sha256";
    let stored = text(&owner, &realm, format!("{stored}('{code}')")).await;
    assert_eq!(stored, id.to_string());

    // Newest first and without a code; another realm sees and ends none of them.
    let listed = invites.list_invites(&realm).await.unwrap();
    assert_eq!(listed, [open.invite, bound]);
    assert!(!json!(listed).to_string().contains("code"));
    let foreign = invites.list_invites(&other).await.unwrap();
    let refused = invites.revoke_invite(&other, id).await;
    assert!(foreign.is_empty() && matches!(refused, Err(BootstrapError::InviteNotFound)));
    let revoked = invites.revoke_invite(&realm, id).await.unwrap();
    assert!(revoked.revoked_at.is_some());
    assert_eq!(invites.revoke_invite(&realm, id).await.unwrap(), revoked);

    let log = text(&owner, &realm, format!("{LOG} '{realm}'")).await;
    assert!(log.contains("realm.invite.create") && log.contains("realm.invite.revoke"));
    assert!(log.contains(&actor.to_string()) && !log.contains(&code) && !log.contains("edge.test"));
}
