//! The server as `rustsso serve` assembles it, behind a real listener, asked over HTTP.
//!
//! The twelve requirements call the crates directly. This check is about what holds them
//! together: [`build_services`] and [`build_app_router`] on a pool of a `rustsso_app` login
//! role and one of a `rustsso_realm_admin` login role, the configuration read once, and
//! every answer travelling through a socket and the whole middleware stack.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use serde_json::Value;
use sqlx::PgPool;
use sso_crypto::SecretBytes;
use sso_domain::RealmId;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use super::doubles::Double;
use super::fixture::{Fixture, realm_keys};
use super::{Failed, Probe, Step};
use crate::db;
use crate::serve::observe::NotReady;
use crate::serve::{
    Pools, ServeError, ServeKeys, ServeSettings, VerifiedConfig, build_app_router, build_services,
};

/// Longest one request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest answer read.
const MAX_ANSWER_BYTES: u64 = 1 << 20;

struct Answer {
    status: u16,
    /// Names in lower case.
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

/// The body of a `Transfer-Encoding: chunked` answer.
fn dechunk(mut rest: &str) -> Option<String> {
    let mut body = String::new();
    loop {
        let (size, after) = rest.split_once("\r\n")?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(body);
        }
        body.push_str(after.get(..size)?);
        rest = after.get(size..)?.strip_prefix("\r\n")?;
    }
}

/// One HTTP/1.1 request on a connection of its own.
async fn request(addr: SocketAddr, method: &str, path: &str, body: &str) -> Option<Answer> {
    let exchange = async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut raw = Vec::new();
        stream
            .take(MAX_ANSWER_BYTES)
            .read_to_end(&mut raw)
            .await
            .ok()?;
        String::from_utf8(raw).ok()
    };
    let text = tokio::time::timeout(REQUEST_TIMEOUT, exchange)
        .await
        .ok()??;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let mut lines = head.lines();
    let status = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let chunked = headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && value.contains("chunked"));
    let body = if chunked {
        dechunk(body)?
    } else {
        body.to_owned()
    };
    Some(Answer {
        status,
        headers,
        body,
    })
}

fn random_key() -> Result<SecretBytes, Failed> {
    let mut key = [0u8; 32];
    SystemRandom::new()
        .fill(&mut key)
        .step("a key is generated")?;
    Ok(SecretBytes::from_slice(&key))
}

/// Fresh keys for `realms`, as [`ServeKeys::load`] would have read them from files.
fn keys_for(fx: &Fixture, realms: &BTreeSet<String>) -> Result<ServeKeys, Failed> {
    fx.doubles.stand_in(Double::DeploymentKeys, ());
    let mut loaded = Vec::new();
    for realm in realms {
        let id = RealmId::new(realm.as_str()).step("a realm id is valid")?;
        loaded.push((id, realm_keys()?.0));
    }
    Ok(ServeKeys {
        realms: loaded,
        re_enrollment: random_key()?,
        subject_digest: random_key()?,
    })
}

/// Why no server is built on `app` and `realm_admin`, if it is their roles.
async fn refusal(
    fx: &Fixture,
    settings: &ServeSettings,
    config: &VerifiedConfig,
    app: &PgPool,
    realm_admin: &PgPool,
) -> Result<Option<NotReady>, Failed> {
    let pools = Pools {
        app: app.clone(),
        realm_admin: realm_admin.clone(),
    };
    let keys = keys_for(fx, &config.realms())?;
    match build_services(settings, config.clone(), pools, keys, None).await {
        Err(ServeError::NotReady(reason)) => Ok(Some(reason)),
        _ => Ok(None),
    }
}

#[expect(clippy::too_many_lines, reason = "one scenario, checked step by step")]
pub(super) async fn check(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    const ASKED: &str = "the server answers over HTTP";

    // The configuration: read once, checked, and from here on only the copy in memory.
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let config = VerifiedConfig::load(&fx.config_dir, now);
    probe.ensure(
        config.is_ok(),
        "the reference configuration is read once and passes every guardrail",
    )?;
    let config = config.step("the configuration is loaded")?;
    let realms = config.realms();
    probe.ensure(
        realms.len() >= 2,
        "the configuration declares the admin realm and the ecosystem realm",
    )?;

    // The pools, as a deployment has them: one login role per group role.
    let app = db::connect(fx.serve_app_options.clone(), 4)
        .await
        .step("a rustsso_app login role connects")?;
    let realm_admin = db::connect(fx.serve_admin_options.clone(), 2)
        .await
        .step("a rustsso_realm_admin login role connects")?;

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .step("a loopback listener is opened")?;
    let addr = listener
        .local_addr()
        .step("a loopback listener is opened")?;
    let base_url = format!("http://localhost:{}", addr.port());
    let settings = ServeSettings {
        // Not opened by anything below: the configuration is `config`.
        config_dir: PathBuf::new(),
        secrets_dir: PathBuf::new(),
        base_url: base_url.clone(),
        rp_id: "localhost".to_owned(),
        listen_addr: addr,
        recovery_cooldown_hours: 24,
    };

    // Pools that are not what they should be never get a server.
    probe.ensure(
        refusal(fx, &settings, &config, &fx.owner, &realm_admin).await?
            == Some(NotReady::LegalHoldVaultExposed),
        "no server is built on a request-handling pool that is a superuser or reaches the legal hold vault",
    )?;
    probe.ensure(
        refusal(fx, &settings, &config, &realm_admin, &realm_admin).await?
            == Some(NotReady::AppRoleMisconfigured),
        "no server is built on a request-handling pool that holds rustsso_realm_admin",
    )?;
    probe.ensure(
        refusal(fx, &settings, &config, &app, &fx.owner).await?
            == Some(NotReady::RealmAdminNotConfined),
        "no server is built on a realm admin pool that is a superuser",
    )?;
    probe.ensure(
        refusal(fx, &settings, &config, &app, &app).await?
            == Some(NotReady::RealmAdminRoleMisconfigured),
        "no server is built on a realm admin pool that does not hold rustsso_realm_admin",
    )?;

    let pools = Pools {
        app: app.clone(),
        realm_admin: realm_admin.clone(),
    };
    let listen = Some(fx.serve_app_options.clone());
    let parts = build_services(&settings, config, pools, keys_for(fx, &realms)?, listen).await;
    probe.ensure(
        parts.is_ok(),
        "the server is assembled on a rustsso_app pool and a rustsso_realm_admin pool",
    )?;
    let router = build_app_router(parts.step("the services are built")?);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
    });
    let get = |path: String| async move { request(addr, "GET", &path, "").await.step(ASKED) };

    // Probes.
    let health = get("/healthz".to_owned()).await?;
    probe.ensure(
        health.status == 200 && health.body == r#"{"status":"ok"}"#,
        "GET /healthz answers 200 with a fixed body",
    )?;
    probe.ensure(
        health.header("x-content-type-options") == Some("nosniff")
            && health.header("x-frame-options") == Some("DENY")
            && health.header("cache-control") == Some("no-store")
            && health.header("content-security-policy").is_some()
            && health.header("strict-transport-security").is_some(),
        "every answer carries the security headers",
    )?;
    let ready = get("/readyz".to_owned()).await?;
    probe.ensure(
        ready.status == 200 && ready.body == r#"{"status":"ready"}"#,
        "GET /readyz answers 200 while both pools are the roles they are meant to be",
    )?;

    // Discovery and JWKS of every realm, under the public origin.
    let mut kids = BTreeSet::new();
    let mut published = true;
    for realm in &realms {
        let issuer = format!("{base_url}/realms/{realm}");
        let discovery = get(format!("/realms/{realm}/.well-known/openid-configuration")).await?;
        let document = discovery.json();
        published &= discovery.status == 200
            && document["issuer"] == issuer.as_str()
            && document["jwks_uri"] == format!("{issuer}/.well-known/jwks.json").as_str()
            && document["code_challenge_methods_supported"] == serde_json::json!(["S256"]);
        let jwks = get(format!("/realms/{realm}/.well-known/jwks.json")).await?;
        let document = jwks.json();
        let keys = document["keys"].as_array().cloned().unwrap_or_default();
        published &= jwks.status == 200
            && keys.len() == 1
            && keys[0]["kty"] == "OKP"
            && keys[0]["crv"] == "Ed25519"
            && keys[0].get("d").is_none();
        if let Some(kid) = keys.first().and_then(|key| key["kid"].as_str()) {
            kids.insert(kid.to_owned());
        }
    }
    probe.ensure(
        published,
        "discovery and JWKS of every realm are served under the public origin, public keys only",
    )?;
    probe.ensure(
        kids.len() == realms.len(),
        "each realm publishes a signing key of its own",
    )?;
    let nowhere = get("/realms/nowhere/.well-known/openid-configuration".to_owned()).await?;
    probe.ensure(
        nowhere.status == 404,
        "a realm that is not configured has no discovery document",
    )?;

    // Nobody is signed in: whatever needs a caller is refused.
    let realm = realms
        .iter()
        .find(|realm| realm.as_str() != "admin")
        .step("the configuration has an ecosystem realm")?;
    let evaluate = request(addr, "POST", &format!("/realms/{realm}/pdp/evaluate"), "{}")
        .await
        .step(ASKED)?;
    let erase = request(
        addr,
        "POST",
        &format!("/realms/{realm}/subjects/me/erase"),
        "",
    )
    .await
    .step(ASKED)?;
    let scim = request(
        addr,
        "DELETE",
        &format!(
            "/realms/{realm}/tenants/{}/scim/v2/Users/{}",
            Uuid::new_v4(),
            Uuid::new_v4()
        ),
        "",
    )
    .await
    .step(ASKED)?;
    probe.ensure(
        evaluate.status == 401 && erase.status == 401 && scim.status == 401,
        "a decision, an erasure and a SCIM deprovisioning without credentials answer 401",
    )?;
    let unknown = get("/.env?token=not-a-token".to_owned()).await?;
    probe.ensure(
        unknown.status == 404 && unknown.body == r#"{"error":"not_found"}"#,
        "a path that is not a route gets one fixed 404",
    )?;

    // Metrics: route templates and statuses, nothing a caller typed.
    let metrics = get("/metrics".to_owned()).await?;
    probe.ensure(
        metrics.status == 200
            && metrics.body.contains(r#"route="/healthz",status="200"} 1"#)
            && metrics
                .body
                .contains(r#"route="/realms/{realm}/pdp/evaluate",status="401"} 1"#)
            && metrics
                .body
                .contains(r#"route="unmatched",status="404"} 1"#),
        "GET /metrics counts requests by method, route template and status",
    )?;
    probe.ensure(
        !metrics.body.contains(realm.as_str())
            && !metrics.body.contains("not-a-token")
            && !metrics.body.contains(".env")
            && !metrics.body.contains("postgres"),
        "the metrics carry no realm, no path a caller typed and no connection detail",
    )?;

    // The request-handling pool goes away: not ready, and the answer does not say why.
    app.close().await;
    let unready = get("/readyz".to_owned()).await?;
    probe.ensure(
        unready.status == 503 && unready.body == r#"{"status":"unavailable"}"#,
        "GET /readyz answers 503 with a fixed body once the database is out of reach",
    )?;
    let alive = get("/healthz".to_owned()).await?;
    probe.ensure(
        alive.status == 200,
        "GET /healthz still answers 200: it asks nothing of the database",
    )?;

    // Asked to stop, it stops.
    let _ = stop.send(());
    let ended = tokio::time::timeout(REQUEST_TIMEOUT, server).await;
    probe.ensure(
        matches!(ended, Ok(Ok(Ok(())))),
        "the server stops gracefully when asked to",
    )?;
    probe.ensure(
        request(addr, "GET", "/healthz", "").await.is_none(),
        "the listener is closed after the stop",
    )?;
    realm_admin.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chunked_body_is_put_back_together() {
        assert_eq!(
            dechunk("4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n").as_deref(),
            Some("Wikipedia")
        );
        assert_eq!(dechunk("0\r\n\r\n").as_deref(), Some(""));
        for broken in [
            "",
            "4\r\nWi",
            "zz\r\nWiki\r\n0\r\n\r\n",
            "4\r\nWikiX0\r\n\r\n",
        ] {
            assert_eq!(dechunk(broken), None, "{broken:?}");
        }
    }
}
