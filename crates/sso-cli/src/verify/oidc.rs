//! `REQ-02`, `REQ-04`, `REQ-06` and `REQ-09`: what the OpenID Provider issues, to whom, and
//! what a resource server behind the gateway then lets it do.

use std::collections::BTreeSet;
use std::time::Duration as StdDuration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sso_crypto::{CryptoError, SigningAlgorithm, SigningKey};
use sso_domain::{Permission, RealmId};
use sso_oidc::{
    ActKind, GrantKind, ImpersonationCaller, ImpersonationIntent, IncidentRef, LOGOUT_TOKEN_TYP,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::doubles::Double;
use super::fixture::{
    ADMIN, App, BASE_URL, ECOSYSTEM, Fixture, Machine, copy_of, param, pkce, post, session, text,
};
use super::gateway::{Gate, domain_client};
use super::{Failed, Probe, Step};

const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// The protected header of a compact JWT.
fn jwt_header(token: &str) -> Option<Value> {
    let header = URL_SAFE_NO_PAD.decode(token.split('.').next()?).ok()?;
    serde_json::from_slice(&header).ok()
}

fn kid_of(token: &str) -> Option<String> {
    jwt_header(token)?["kid"].as_str().map(str::to_owned)
}

fn refused(answer: &(StatusCode, Value), status: StatusCode, error: &str) -> bool {
    answer.0 == status && answer.1["error"] == error
}

async fn get_json(fx: &Fixture, path: &str) -> Result<(StatusCode, Value), Failed> {
    let request = Request::get(path)
        .body(Body::empty())
        .step("a request is built")?;
    let (status, _, body) = fx.send(request).await?;
    Ok((status, body))
}

/// The `kid`s `realm` publishes right now.
async fn published_kids(fx: &Fixture, realm: &str) -> Result<BTreeSet<String>, Failed> {
    let (status, jwks) = get_json(fx, &format!("/realms/{realm}/.well-known/jwks.json")).await?;
    let keys = jwks["keys"].as_array().step("the JWKS lists keys")?;
    if status != StatusCode::OK {
        return Err(Failed("the JWKS is served"));
    }
    Ok(keys
        .iter()
        .filter_map(|key| key["kid"].as_str().map(str::to_owned))
        .collect())
}

async fn refresh(fx: &Fixture, app: &App, token: &str) -> Result<(StatusCode, Value), Failed> {
    let form = [
        ("grant_type", "refresh_token"),
        ("client_id", app.id.as_str()),
        ("refresh_token", token),
    ];
    fx.token(ECOSYSTEM, &form).await
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
pub(super) async fn req_02(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    // Discovery and JWKS, per realm.
    let mut discovered = true;
    for realm in [ADMIN, ECOSYSTEM] {
        let issuer = format!("{BASE_URL}/realms/{realm}");
        let path = format!("/realms/{realm}/.well-known/openid-configuration");
        let (status, document) = get_json(fx, &path).await?;
        discovered &= status == StatusCode::OK
            && document["issuer"] == issuer
            && document["jwks_uri"] == format!("{issuer}/.well-known/jwks.json")
            && document["code_challenge_methods_supported"] == json!(["S256"])
            && document["response_types_supported"] == json!(["code"]);
    }
    probe.ensure(
        discovered,
        "each realm serves its own discovery document, with S256 as the only PKCE method",
    )?;
    let (admin_kids, ecosystem_kids) = (
        published_kids(fx, ADMIN).await?,
        published_kids(fx, ECOSYSTEM).await?,
    );
    probe.ensure(
        admin_kids.len() == 1 && ecosystem_kids.len() == 1 && admin_kids != ecosystem_kids,
        "each realm publishes its own signing key in its JWKS",
    )?;
    let (status, jwks) =
        get_json(fx, &format!("/realms/{ECOSYSTEM}/.well-known/jwks.json")).await?;
    let private = ["d", "p", "q", "dp", "dq", "qi", "k"];
    probe.ensure(
        status == StatusCode::OK
            && jwks["keys"].as_array().is_some_and(|keys| {
                keys.iter()
                    .all(|key| private.iter().all(|member| key.get(member).is_none()))
            }),
        "the JWKS holds public keys only",
    )?;
    let (status, _) = get_json(fx, "/realms/nowhere/.well-known/openid-configuration").await?;
    probe.ensure(
        status == StatusCode::NOT_FOUND,
        "a realm that is not served has no discovery document",
    )?;

    // PKCE: S256 or nothing.
    let scopes = ["openid", "orders:read"];
    let shop = fx.client(ECOSYSTEM, &scopes, &[]).await?;
    let other = fx.client(ECOSYSTEM, &scopes, &[]).await?;
    let sub = fx.subject(ECOSYSTEM).await?;
    let (verifier, challenge) = pkce();
    let mut no_code = true;
    for attempt in [
        None,
        Some(("plain", verifier)),
        Some(("plain", challenge.as_str())),
    ] {
        let (status, query) = fx
            .authorize(
                ECOSYSTEM,
                &shop,
                Some(session(ECOSYSTEM, sub, 1)?),
                "openid",
                attempt,
            )
            .await?;
        no_code &= param(&query, "code").is_none() && status != StatusCode::OK;
    }
    probe.ensure(
        no_code,
        "an authorization request without PKCE or with the plain method gets no code",
    )?;
    let (status, query) = fx
        .authorize(
            ECOSYSTEM,
            &shop,
            Some(session(ECOSYSTEM, sub, 1)?),
            "openid orders:read",
            Some(("S256", &challenge)),
        )
        .await?;
    let code = param(&query, "code").step("PKCE S256 gets an authorization code")?;
    probe.ensure(
        status == StatusCode::SEE_OTHER,
        "PKCE S256 gets an authorization code",
    )?;
    let wrong = fx
        .code_exchange(
            ECOSYSTEM,
            &shop,
            code,
            "not-the-verifier-not-the-verifier-not-the-verifier",
        )
        .await?;
    probe.ensure(
        refused(&wrong, StatusCode::BAD_REQUEST, "invalid_grant"),
        "a code is not redeemed with the wrong PKCE verifier",
    )?;
    let (status, query) = fx
        .authorize(
            ECOSYSTEM,
            &shop,
            Some(session(ECOSYSTEM, sub, 1)?),
            "openid orders:read",
            Some(("S256", &challenge)),
        )
        .await?;
    let code = param(&query, "code").step("PKCE S256 gets an authorization code")?;
    let (redeemed, tokens) = fx.code_exchange(ECOSYSTEM, &shop, code, verifier).await?;
    probe.ensure(
        status == StatusCode::SEE_OTHER && redeemed == StatusCode::OK,
        "the code is redeemed with the right PKCE verifier",
    )?;
    let replay = fx.code_exchange(ECOSYSTEM, &shop, code, verifier).await?;
    probe.ensure(
        refused(&replay, StatusCode::BAD_REQUEST, "invalid_grant"),
        "an authorization code is redeemed once",
    )?;

    // Audience isolation.
    let access = text(&tokens, "access_token")?;
    let now = OffsetDateTime::now_utc();
    let verify =
        |realm: &str, audience: &str| fx.oidc().verify_access_token(realm, audience, access, now);
    probe.ensure(
        verify(ECOSYSTEM, &shop.audience).is_ok_and(|claims| claims.sub == sub),
        "the access token verifies for the audience of the client it was issued to",
    )?;
    probe.ensure(
        matches!(
            verify(ECOSYSTEM, &other.audience),
            Err(CryptoError::InvalidAudience)
        ),
        "the access token is refused for the audience of another client",
    )?;
    probe.ensure(
        verify(ADMIN, &shop.audience).is_err(),
        "the access token is refused by the other realm",
    )?;
    probe.ensure(
        fx.oidc()
            .verify_id_token(ECOSYSTEM, &shop.id, text(&tokens, "id_token")?, now)
            .is_ok()
            && fx
                .oidc()
                .verify_id_token(ECOSYSTEM, &shop.id, access, now)
                .is_err(),
        "an ID token is issued to the client, and an access token is not taken for one",
    )?;

    // Refresh rotation and reuse detection, on a session of its own: replaying the code
    // above ended everything that code had issued.
    probe.ensure(
        !fx.is_live(ECOSYSTEM, &shop.audience, access).await,
        "replaying an authorization code ends the tokens it had issued",
    )?;
    let tokens = fx
        .sign_in(ECOSYSTEM, &shop, sub, "openid orders:read")
        .await?;
    let first = text(&tokens, "refresh_token")?;
    let (status, second) = refresh(fx, &shop, first).await?;
    let rotated = text(&second, "refresh_token")?;
    probe.ensure(
        status == StatusCode::OK && rotated != first,
        "a refresh returns a new refresh token",
    )?;
    let reuse = refresh(fx, &shop, first).await?;
    probe.ensure(
        refused(&reuse, StatusCode::BAD_REQUEST, "invalid_grant"),
        "a refresh token that was already used is refused",
    )?;
    let after = refresh(fx, &shop, rotated).await?;
    probe.ensure(
        refused(&after, StatusCode::BAD_REQUEST, "invalid_grant"),
        "reuse revokes the whole refresh token family",
    )?;
    probe.ensure(
        !fx.is_live(ECOSYSTEM, &shop.audience, text(&second, "access_token")?)
            .await,
        "access tokens of a revoked family stop being accepted",
    )?;

    rotation(fx, probe).await
}

/// Stage, activate, retire: on the admin realm, so that the ecosystem keys the other
/// requirements sign with stay as they are.
async fn rotation(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    const CHECK: &str = "a new signing key is staged";
    let app = fx.client(ADMIN, &["openid"], &[]).await?;
    let sub = fx.subject(ADMIN).await?;
    let ring = fx.oidc().key_ring(ADMIN).step(CHECK)?;
    let old_kid = published_kids(fx, ADMIN)
        .await?
        .into_iter()
        .next()
        .step(CHECK)?;
    let issue = async || -> Result<String, Failed> {
        let tokens = fx.sign_in(ADMIN, &app, sub, "openid").await?;
        Ok(text(&tokens, "access_token")?.to_owned())
    };
    let verifies = |token: &str| {
        fx.oidc()
            .verify_access_token(ADMIN, &app.audience, token, OffsetDateTime::now_utc())
            .is_ok()
    };
    let before = issue().await?;

    // Phase 1: published, not signing.
    let next = SigningKey::generate(SigningAlgorithm::EdDsa).step(CHECK)?;
    let (next_kid, next_public) = (next.kid().to_owned(), next.verifying_key().clone());
    let logout_copy = copy_of(&next).step(CHECK)?;
    ring.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .stage(next)
        .step(CHECK)?;
    fx.oidc()
        .stage_logout_signing_key(ADMIN, logout_copy)
        .step(CHECK)?;
    fx.publish_key(ADMIN, next_public);
    let staged = issue().await?;
    probe.ensure(
        published_kids(fx, ADMIN).await? == BTreeSet::from([old_kid.clone(), next_kid.clone()])
            && kid_of(&staged).as_deref() == Some(old_kid.as_str()),
        "a staged key is published in the JWKS before anything is signed with it",
    )?;

    // Phase 2: signing, the old key still verifying.
    let now = OffsetDateTime::now_utc();
    ring.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .activate(&next_kid, now, Duration::seconds(300))
        .step("the staged key is activated")?;
    let after = issue().await?;
    probe.ensure(
        kid_of(&after).as_deref() == Some(next_kid.as_str()) && verifies(&after),
        "after activation new tokens are signed with the new key",
    )?;
    probe.ensure(
        verifies(&before)
            && verifies(&staged)
            && published_kids(fx, ADMIN).await?.contains(&old_kid),
        "tokens signed with the previous key keep verifying while it is retiring",
    )?;

    // Phase 3: gone, but not before the last token it signed has expired.
    let early = ring
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retire(&old_kid, now);
    probe.ensure(
        matches!(early, Err(CryptoError::RetireTooEarly)) && verifies(&before),
        "the previous key cannot be retired while a token it signed may still be valid",
    )?;
    ring.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retire(&old_kid, now + Duration::hours(1))
        .step("the previous key is retired")?;
    probe.ensure(
        published_kids(fx, ADMIN).await? == BTreeSet::from([next_kid])
            && !verifies(&before)
            && verifies(&after),
        "a retired key leaves the JWKS and verifies nothing",
    )
}

fn operator(sub: Uuid, permissions: &[&str]) -> Result<ImpersonationCaller, Failed> {
    const CHECK: &str = "an operator is described";
    Ok(ImpersonationCaller {
        realm: RealmId::new(ADMIN).step(CHECK)?,
        sub,
        session_version: 1,
        auth_time: OffsetDateTime::now_utc() - Duration::seconds(5),
        amr: vec!["hwk".to_owned(), "uv".to_owned()],
        act: None,
        imp_ro: false,
        permissions: permissions
            .iter()
            .map(|permission| Permission::new(*permission))
            .collect::<Result<_, _>>()
            .step(CHECK)?,
    })
}

/// An operator's request to see one ecosystem subject's view of one client, and a
/// colleague's approval of exactly that request.
struct Desk<'a> {
    fx: &'a Fixture,
    operator: Uuid,
    approver: Uuid,
    target: Uuid,
    app: &'a App,
}

impl Desk<'_> {
    /// `POST /impersonation/start` for `ttl` seconds as `caller`, on a fresh approval of the
    /// request with that lifetime.
    async fn start(
        &self,
        caller: ImpersonationCaller,
        ttl: i64,
    ) -> Result<(StatusCode, Value), Failed> {
        const CHECK: &str = "an impersonation approval is filed";
        let incident = IncidentRef::parse("HELP-4821").step(CHECK)?;
        let diff = ImpersonationIntent {
            operator_realm: ADMIN,
            operator_sub: caller.sub,
            target_realm: ECOSYSTEM,
            target_sub: self.target,
            client_id: &self.app.id,
            incident: &incident,
            ttl_secs: ttl,
            scope: None,
        }
        .diff_sha256();
        let request_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO hitl_approval_requests (request_id, realm_id, action_kind, \
                 requested_by, target_summary, diff_sha256, status, approved_by_subs, \
                 created_at, expires_at) \
             VALUES ($1, $2, 'impersonate', $3, '{}'::jsonb, $4, 'approved', $5, now(), \
                     now() + interval '10 minutes')",
        )
        .bind(request_id)
        .bind(ADMIN)
        .bind(caller.sub.to_string())
        .bind(diff)
        .bind(vec![self.approver])
        .execute(&self.fx.owner)
        .await
        .step(CHECK)?;
        let (target, ttl, approval) = (
            self.target.to_string(),
            ttl.to_string(),
            request_id.to_string(),
        );
        let form = [
            ("target_realm", ECOSYSTEM),
            ("target_sub", target.as_str()),
            ("client_id", self.app.id.as_str()),
            ("ticket", "HELP-4821"),
            ("reason", "customer cannot see their order"),
            ("ttl", ttl.as_str()),
            ("approval_id", approval.as_str()),
        ];
        let mut request = post(&format!("/realms/{ADMIN}/impersonation/start"), &form)?;
        let doubles = &self.fx.doubles;
        doubles.as_host(Double::ImpersonationCaller, &mut request, caller);
        let (status, _, body) = self.fx.send(request).await?;
        Ok((status, body))
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
pub(super) async fn req_04(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    let scopes = [
        "openid",
        "orders:read",
        "orders:write",
        "profile:view",
        "payout:read",
    ];
    let app = fx.client(ECOSYSTEM, &scopes, &[]).await?;
    let desk = Desk {
        fx,
        operator: fx.subject(ADMIN).await?,
        approver: fx.subject(ADMIN).await?,
        target: fx.subject(ECOSYSTEM).await?,
        app: &app,
    };
    let caller = || operator(desk.operator, &["impersonation:start"]);

    // Who may start, and for how long.
    let mut refused_all = true;
    for ttl in [901, 3600] {
        let answer = desk.start(caller()?, ttl).await?;
        refused_all &= refused(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    probe.ensure(
        refused_all,
        "an impersonation longer than 15 minutes is refused, not shortened",
    )?;
    let (status, _) = desk
        .start(operator(desk.operator, &["impersonation:revoke"])?, 600)
        .await?;
    probe.ensure(
        status == StatusCode::FORBIDDEN,
        "an operator without the start permission cannot impersonate",
    )?;
    let outsider = ImpersonationCaller {
        realm: RealmId::new(ECOSYSTEM).step("a realm id is valid")?,
        ..operator(fx.subject(ECOSYSTEM).await?, &["impersonation:start"])?
    };
    let (status, _) = desk.start(outsider, 600).await?;
    probe.ensure(
        status == StatusCode::FORBIDDEN,
        "only an operator of the admin realm can impersonate",
    )?;
    let (status, _) = desk
        .start(operator(desk.approver, &["impersonation:start"])?, 600)
        .await?;
    probe.ensure(
        status != StatusCode::OK,
        "an operator cannot start on an approval they gave themselves",
    )?;

    // The token: the subject, read-only, short, naming the operator.
    let (status, answer) = desk.start(caller()?, 600).await?;
    probe.ensure(
        status == StatusCode::OK
            && answer["imp_ro"] == true
            && answer.get("refresh_token").is_none()
            && answer.get("id_token").is_none(),
        "an approved impersonation starts with an access token only: no refresh, no ID token",
    )?;
    let token = text(&answer, "access_token")?;
    let imp_id = text(&answer, "imp_id")?;
    let issued = fx
        .oidc()
        .verify_access_token_online(ECOSYSTEM, &app.audience, token, OffsetDateTime::now_utc())
        .await
        .step("the impersonation token is live")?;
    probe.ensure(
        issued.sub == desk.target
            && issued.imp_ro
            && issued.gty == GrantKind::Impersonation
            && issued.act.as_ref().is_some_and(|act| {
                act.sub == desk.operator
                    && act.kind == ActKind::AdminImpersonation
                    && act.realm == ADMIN
            }),
        "the token carries imp_ro and names the operator in act",
    )?;
    probe.ensure(
        issued.exp - issued.iat <= 600,
        "the token lives no longer than requested, and never more than 15 minutes",
    )?;
    let granted: BTreeSet<&str> = issued.scope.split(' ').collect();
    probe.ensure(
        granted == BTreeSet::from(["orders:read", "profile:view"]),
        "the token carries read-only scopes only: no write, no payout, no openid",
    )?;

    // Behind the gateway: reads pass, writes and sensitive actions do not.
    let gate = Gate::new(fx, domain_client(&app, &scopes, None)?, None)?;
    let (read, _) = gate.bearer(Method::GET, "/act/orders:read", token).await?;
    probe.ensure(
        read == StatusCode::OK && gate.hits() == 1,
        "the impersonating operator can read what the subject can",
    )?;
    let (write, _) = gate.bearer(Method::POST, "/act/orders:read", token).await?;
    let (payout, _) = gate.bearer(Method::GET, "/act/payout:read", token).await?;
    let (role, _) = gate.bearer(Method::POST, "/act/role:grant", token).await?;
    probe.ensure(
        [write, payout, role] == [StatusCode::FORBIDDEN; 3] && gate.hits() == 1,
        "every write and every sensitive action under impersonation gets 403 at the gateway",
    )?;
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT realm_id) FROM audit_events \
         WHERE event_type = 'impersonation.started' AND actor_sub = $1",
    )
    .bind(desk.operator.to_string())
    .fetch_one(&fx.owner)
    .await
    .step("the audit trail is read")?;
    probe.ensure(
        audited == 2,
        "the start is audited in both realms, naming the operator",
    )?;

    // Stop.
    let mut request = post(
        &format!("/realms/{ADMIN}/impersonation/stop"),
        &[("imp_id", imp_id)],
    )?;
    fx.doubles
        .as_host(Double::ImpersonationCaller, &mut request, caller()?);
    let (status, _, _) = fx.send(request).await?;
    probe.ensure(
        status == StatusCode::OK && !fx.is_live(ECOSYSTEM, &app.audience, token).await,
        "stopping the impersonation ends its token at once",
    )
}

/// A fresh client assertion of `machine` for the token endpoint of the ecosystem realm.
fn assertion(machine: &Machine, lifetime: i64, jti: &str) -> Result<String, Failed> {
    let now = OffsetDateTime::now_utc();
    machine
        .key
        .sign(&json!({
            "iss": machine.id,
            "sub": machine.id,
            "aud": format!("{BASE_URL}/realms/{ECOSYSTEM}/oauth2/token"),
            "iat": now.unix_timestamp(),
            "exp": (now + Duration::seconds(lifetime)).unix_timestamp(),
            "jti": jti,
        }))
        .step("a client assertion is signed")
}

async fn client_credentials(
    fx: &Fixture,
    assertion: &str,
    audience: &str,
) -> Result<(StatusCode, Value), Failed> {
    let form = [
        ("grant_type", "client_credentials"),
        ("client_assertion_type", JWT_BEARER),
        ("client_assertion", assertion),
        ("audience", audience),
    ];
    fx.token(ECOSYSTEM, &form).await
}

async fn machine_token(fx: &Fixture, machine: &Machine, audience: &str) -> Result<String, Failed> {
    let assertion = assertion(machine, 60, &Uuid::now_v7().to_string())?;
    let (status, tokens) = client_credentials(fx, &assertion, audience).await?;
    if status != StatusCode::OK {
        return Err(Failed("a machine identity gets a token"));
    }
    Ok(text(&tokens, "access_token")?.to_owned())
}

async fn exchange(
    fx: &Fixture,
    client: &App,
    subject_token: &str,
    actor_token: Option<&str>,
    audience: &str,
    scope: Option<&str>,
) -> Result<(StatusCode, Value), Failed> {
    let mut form = vec![
        ("grant_type", EXCHANGE),
        ("client_id", client.id.as_str()),
        ("subject_token", subject_token),
        ("subject_token_type", ACCESS_TOKEN),
        ("audience", audience),
    ];
    if let Some(actor_token) = actor_token {
        form.push(("actor_token", actor_token));
        form.push(("actor_token_type", ACCESS_TOKEN));
    }
    form.extend(scope.map(|scope| ("scope", scope)));
    fx.token(ECOSYSTEM, &form).await
}

/// Five clients, each allowed to exchange for the next one's audience.
async fn chain_of_clients(fx: &Fixture, scopes: &[&str]) -> Result<Vec<App>, Failed> {
    let mut apps: Vec<App> = Vec::new();
    for _ in 0..5 {
        let next: Vec<&str> = apps
            .last()
            .map(|app| app.audience.as_str())
            .into_iter()
            .collect();
        let app = fx.client(ECOSYSTEM, scopes, &next).await?;
        apps.push(app);
    }
    apps.reverse();
    Ok(apps)
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
pub(super) async fn req_06(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    let scopes = ["openid", "orders:read", "orders:write"];
    let apps = chain_of_clients(fx, &scopes).await?;
    let stranger = fx.client(ECOSYSTEM, &scopes, &[]).await?;
    let (sub, owner) = (fx.subject(ECOSYSTEM).await?, fx.subject(ECOSYSTEM).await?);
    let tokens = fx
        .sign_in(ECOSYSTEM, &apps[0], sub, "openid orders:read")
        .await?;
    let user_token = text(&tokens, "access_token")?;

    // Narrower, for an allowed audience.
    let (status, exchanged) = exchange(
        fx,
        &apps[0],
        user_token,
        None,
        &apps[1].audience,
        Some("orders:read"),
    )
    .await?;
    let narrowed = text(&exchanged, "access_token")?;
    let issued = fx
        .oidc()
        .verify_access_token_online(
            ECOSYSTEM,
            &apps[1].audience,
            narrowed,
            OffsetDateTime::now_utc(),
        )
        .await
        .step("the exchanged token is live")?;
    probe.ensure(
        status == StatusCode::OK
            && issued.sub == sub
            && issued.scope == "orders:read"
            && issued.gty == GrantKind::TokenExchange
            && exchanged.get("refresh_token").is_none(),
        "a token is exchanged for an allowed audience with a subset of its scope, and no refresh token",
    )?;
    probe.ensure(
        !fx.is_live(ECOSYSTEM, &apps[0].audience, narrowed).await,
        "the exchanged token is good for its new audience only",
    )?;

    // Never wider.
    let wider = exchange(
        fx,
        &apps[0],
        user_token,
        None,
        &apps[1].audience,
        Some("orders:read orders:write"),
    )
    .await?;
    probe.ensure(
        refused(&wider, StatusCode::BAD_REQUEST, "invalid_scope"),
        "an exchange that asks for more scope than the subject token has is refused",
    )?;
    let (status, _) = exchange(
        fx,
        &apps[0],
        user_token,
        None,
        &stranger.audience,
        Some("orders:read"),
    )
    .await?;
    probe.ensure(
        status != StatusCode::OK,
        "an exchange for an audience the client is not allowed to reach is refused",
    )?;

    // The act chain: every actor recorded, three at most.
    let audiences: Vec<&str> = apps.iter().map(|app| app.audience.as_str()).collect();
    let mut token = user_token.to_owned();
    let mut chain_ok = true;
    let mut agents = Vec::new();
    for hop in 0..3 {
        let agent = fx
            .machine(ECOSYSTEM, "ai_agent", owner, &["orders:read"], &audiences)
            .await?;
        let target = &apps[hop + 1].audience;
        let actor = machine_token(fx, &agent, target).await?;
        let (status, exchanged) =
            exchange(fx, &apps[hop], &token, Some(&actor), target, None).await?;
        chain_ok &= status == StatusCode::OK;
        text(&exchanged, "access_token")?.clone_into(&mut token);
        agents.push(agent.id);
    }
    let issued = fx
        .oidc()
        .verify_access_token_online(
            ECOSYSTEM,
            &apps[3].audience,
            &token,
            OffsetDateTime::now_utc(),
        )
        .await
        .step("the delegated token is live")?;
    let actors: Option<Vec<Uuid>> = issued
        .act
        .as_ref()
        .and_then(|act| act.actors(8))
        .map(|actors| actors.iter().map(|actor| actor.sub).collect());
    agents.reverse();
    probe.ensure(
        chain_ok && issued.sub == sub && actors.as_ref() == Some(&agents),
        "each exchange with an actor records it in act, current actor outermost",
    )?;
    let fourth = fx
        .machine(ECOSYSTEM, "ai_agent", owner, &["orders:read"], &audiences)
        .await?;
    let actor = machine_token(fx, &fourth, &apps[4].audience).await?;
    let too_deep = exchange(fx, &apps[3], &token, Some(&actor), &apps[4].audience, None).await?;
    probe.ensure(
        refused(&too_deep, StatusCode::BAD_REQUEST, "invalid_request"),
        "a fourth actor is refused: the act chain is at most three deep",
    )?;

    // Single Logout.
    let (shop, forum) = (&apps[0], &stranger);
    for app in [shop, forum] {
        sqlx::query("UPDATE clients SET backchannel_logout_uri = $2 WHERE client_id = $1")
            .bind(&app.id)
            .bind(format!("https://{}.example.com/backchannel-logout", app.id))
            .execute(&fx.owner)
            .await
            .step("a back-channel logout URI is registered")?;
    }
    fx.sign_in(ECOSYSTEM, forum, sub, "openid").await?;
    let mut request = post(&format!("/realms/{ECOSYSTEM}/oauth2/logout"), &[])?;
    fx.as_signed_in(&mut request, session(ECOSYSTEM, sub, 1)?);
    let (status, _, answer) = fx.send(request).await?;
    probe.ensure(
        status == StatusCode::OK && answer["backchannel_logout_queued"] == 2,
        "logout queues a Back-Channel Logout for every client the subject signed in to",
    )?;
    probe.ensure(
        fx.session_version(sub).await? == 2,
        "logout moves the subject to the next session version",
    )?;
    probe.ensure(
        !fx.is_live(ECOSYSTEM, &shop.audience, user_token).await
            && !fx.is_live(ECOSYSTEM, &apps[1].audience, narrowed).await
            && !fx.is_live(ECOSYSTEM, &apps[3].audience, &token).await,
        "after logout the session's tokens and everything exchanged from them are dead",
    )?;
    let after = refresh_after_logout(fx, shop, text(&tokens, "refresh_token")?).await?;
    probe.ensure(after, "after logout the refresh token is refused")?;

    let mut deliveries = Vec::new();
    for _ in 0..200 {
        deliveries = fx.outbox.delivered_to(&shop.id);
        if !deliveries.is_empty() && !fx.outbox.delivered_to(&forum.id).is_empty() {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(25)).await;
    }
    let delivery = deliveries
        .first()
        .step("each relying party is sent a Logout Token")?;
    let logout_token = delivery.logout_token.expose();
    let now = OffsetDateTime::now_utc();
    probe.ensure(
        !fx.outbox.delivered_to(&forum.id).is_empty()
            && delivery.uri == format!("https://{}.example.com/backchannel-logout", shop.id),
        "each relying party is sent a Logout Token at its registered URI",
    )?;
    probe.ensure(
        jwt_header(logout_token).is_some_and(|header| header["typ"] == LOGOUT_TOKEN_TYP)
            && LOGOUT_TOKEN_TYP == "logout+jwt",
        "the Logout Token is typed logout+jwt",
    )?;
    probe.ensure(
        fx.oidc()
            .verify_logout_token(ECOSYSTEM, &shop.id, logout_token, now)
            .is_ok()
            && fx
                .oidc()
                .verify_logout_token(ECOSYSTEM, &forum.id, logout_token, now)
                .is_err(),
        "the Logout Token verifies against the realm's JWKS for its relying party only",
    )?;
    probe.ensure(
        fx.oidc()
            .verify_access_token(ECOSYSTEM, &shop.id, logout_token, now)
            .is_err()
            && !format!("{delivery:?}").contains(logout_token),
        "a Logout Token is not an access token, and is masked when printed",
    )
}

async fn refresh_after_logout(fx: &Fixture, app: &App, token: &str) -> Result<bool, Failed> {
    let answer = refresh(fx, app, token).await?;
    Ok(refused(&answer, StatusCode::BAD_REQUEST, "invalid_grant"))
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
pub(super) async fn req_09(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    let scopes = ["openid", "orders:read", "payout:execute"];
    let api = fx.client(ECOSYSTEM, &scopes, &[]).await?;
    let front = fx.client(ECOSYSTEM, &scopes, &[&api.audience]).await?;
    let (owner, user) = (fx.subject(ECOSYSTEM).await?, fx.subject(ECOSYSTEM).await?);
    let audiences = [api.audience.as_str()];
    let service = fx
        .machine(ECOSYSTEM, "m2m_client", owner, &["orders:read"], &audiences)
        .await?;

    // private_key_jwt.
    let jti = Uuid::now_v7().to_string();
    let signed = assertion(&service, 60, &jti)?;
    let (status, tokens) = client_credentials(fx, &signed, &api.audience).await?;
    let token = text(&tokens, "access_token")?;
    let issued = fx
        .oidc()
        .verify_access_token_online(ECOSYSTEM, &api.audience, token, OffsetDateTime::now_utc())
        .await
        .step("the machine token is live")?;
    probe.ensure(
        status == StatusCode::OK
            && issued.sub == service.id
            && issued.gty == GrantKind::ClientCredentials
            && issued.scope == "orders:read"
            && tokens.get("refresh_token").is_none(),
        "a machine identity gets a token with private_key_jwt, and never a refresh token",
    )?;
    probe.ensure(
        issued.exp - issued.iat <= 3600,
        "a machine token is short-lived",
    )?;

    // Replay, forgery, staleness.
    let replay = client_credentials(fx, &signed, &api.audience).await?;
    probe.ensure(
        refused(&replay, StatusCode::UNAUTHORIZED, "invalid_client"),
        "a client assertion is accepted once: its jti cannot be replayed",
    )?;
    let impostor = Machine {
        id: service.id,
        key: sso_crypto::SigningKey::generate(SigningAlgorithm::EdDsa)
            .step("a key is generated")?,
    };
    let forged = assertion(&impostor, 60, &Uuid::now_v7().to_string())?;
    let forged = client_credentials(fx, &forged, &api.audience).await?;
    probe.ensure(
        refused(&forged, StatusCode::UNAUTHORIZED, "invalid_client"),
        "an assertion signed with another key is refused",
    )?;
    let stale = assertion(&service, -120, &Uuid::now_v7().to_string())?;
    let stale = client_credentials(fx, &stale, &api.audience).await?;
    probe.ensure(
        refused(&stale, StatusCode::UNAUTHORIZED, "invalid_client"),
        "an expired assertion is refused",
    )?;
    let elsewhere = assertion(&service, 60, &Uuid::now_v7().to_string())?;
    let (status, _) = client_credentials(fx, &elsewhere, &front.audience).await?;
    probe.ensure(
        status != StatusCode::OK,
        "a machine identity gets no token for an audience it is not registered for",
    )?;

    // Expiry and revocation of the identity itself.
    let expiring = fx
        .machine(ECOSYSTEM, "m2m_client", owner, &["orders:read"], &audiences)
        .await?;
    let expiring_token = machine_token(fx, &expiring, &api.audience).await?;
    sqlx::query(
        "UPDATE nhi_principals SET created_at = now() - interval '2 days', \
             expires_at = clock_timestamp() WHERE nhi_id = $1",
    )
    .bind(expiring.id)
    .execute(&fx.owner)
    .await
    .step("a machine identity expires")?;
    let fresh = assertion(&expiring, 60, &Uuid::now_v7().to_string())?;
    let expired = client_credentials(fx, &fresh, &api.audience).await?;
    probe.ensure(
        refused(&expired, StatusCode::UNAUTHORIZED, "invalid_client")
            && !fx.is_live(ECOSYSTEM, &api.audience, &expiring_token).await,
        "an expired machine identity gets 401, and its tokens stop being accepted",
    )?;
    sqlx::query("UPDATE nhi_principals SET revoked_at = now() WHERE nhi_id = $1")
        .bind(service.id)
        .execute(&fx.owner)
        .await
        .step("a machine identity is revoked")?;
    let fresh = assertion(&service, 60, &Uuid::now_v7().to_string())?;
    let revoked = client_credentials(fx, &fresh, &api.audience).await?;
    probe.ensure(
        refused(&revoked, StatusCode::UNAUTHORIZED, "invalid_client")
            && !fx.is_live(ECOSYSTEM, &api.audience, token).await,
        "a revoked machine identity gets 401, and its tokens stop being accepted",
    )?;

    // An identity whose owner is no longer active is revoked for good.
    let leaver = fx.subject(ECOSYSTEM).await?;
    let orphan = fx
        .machine(
            ECOSYSTEM,
            "m2m_client",
            leaver,
            &["orders:read"],
            &audiences,
        )
        .await?;
    let orphan_token = machine_token(fx, &orphan, &api.audience).await?;
    let set_owner = async |status: &str| {
        sqlx::query("UPDATE subjects SET status = $2 WHERE sub = $1")
            .bind(leaver)
            .bind(status)
            .execute(&fx.owner)
            .await
            .step("the owner of a machine identity changes status")
    };
    set_owner("suspended").await?;
    let fresh = assertion(&orphan, 60, &Uuid::now_v7().to_string())?;
    let orphaned = client_credentials(fx, &fresh, &api.audience).await?;
    let revoked_at: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM nhi_principals WHERE nhi_id = $1")
            .bind(orphan.id)
            .fetch_one(&fx.owner)
            .await
            .step("the orphaned machine identity is read")?;
    set_owner("active").await?;
    let fresh = assertion(&orphan, 60, &Uuid::now_v7().to_string())?;
    let after_return = client_credentials(fx, &fresh, &api.audience).await?;
    probe.ensure(
        refused(&orphaned, StatusCode::UNAUTHORIZED, "invalid_client")
            && revoked_at
            && refused(&after_return, StatusCode::UNAUTHORIZED, "invalid_client")
            && !fx.is_live(ECOSYSTEM, &api.audience, &orphan_token).await,
        "an orphaned machine identity is revoked for good: its owner coming back restores neither its tokens nor new ones",
    )?;

    // An AI agent acting for a user, at the gateway.
    let agent = fx
        .machine(ECOSYSTEM, "ai_agent", owner, &scopes[1..], &audiences)
        .await?;
    let user_tokens = fx
        .sign_in(ECOSYSTEM, &front, user, "openid orders:read payout:execute")
        .await?;
    let actor = machine_token(fx, &agent, &api.audience).await?;
    let (status, delegated) = exchange(
        fx,
        &front,
        text(&user_tokens, "access_token")?,
        Some(&actor),
        &api.audience,
        None,
    )
    .await?;
    let delegated = text(&delegated, "access_token")?;
    let claims = fx
        .oidc()
        .verify_access_token_online(
            ECOSYSTEM,
            &api.audience,
            delegated,
            OffsetDateTime::now_utc(),
        )
        .await
        .step("the delegated token is live")?;
    probe.ensure(
        status == StatusCode::OK
            && claims.sub == user
            && claims
                .act
                .as_ref()
                .is_some_and(|act| act.sub == agent.id && act.kind == ActKind::AiAgent),
        "an AI agent acting for a user is named in act as ai_agent",
    )?;
    let gate = Gate::new(fx, domain_client(&api, &scopes, None)?, None)?;
    let (read, _) = gate
        .bearer(Method::GET, "/act/orders:read", delegated)
        .await?;
    probe.ensure(
        read == StatusCode::OK && gate.hits() == 1,
        "the agent can do what is not sensitive on the user's behalf",
    )?;
    let mut outside = true;
    for action in ["accounts:read", "orders:list", "profile:view"] {
        let (status, _) = gate
            .bearer(Method::GET, &format!("/act/{action}"), delegated)
            .await?;
        outside &= status == StatusCode::FORBIDDEN;
    }
    probe.ensure(
        outside
            && gate.hits() == 1
            && !claims
                .scope
                .split(' ')
                .any(|scope| scope == "accounts:read"),
        "an action outside the delegated scope gets 403 at the gateway, with no PDP behind it",
    )?;
    let mut blocked = true;
    for action in ["payout:execute", "orders:delete", "role:grant"] {
        let (status, _) = gate
            .bearer(Method::POST, &format!("/act/{action}"), delegated)
            .await?;
        blocked &= status == StatusCode::FORBIDDEN;
    }
    probe.ensure(
        blocked && gate.hits() == 1,
        "a sensitive action by an AI agent gets 403 at the gateway without a human approval",
    )
}
