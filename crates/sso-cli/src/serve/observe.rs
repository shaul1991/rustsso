//! `/healthz`, `/readyz`, `/metrics`, and the layer every request passes: a deadline, the
//! security headers and the request counter.
//!
//! None of the three endpoints says anything a stranger may not know. `/readyz` answers with
//! one of two fixed bodies, whatever the database said, and `/metrics` labels requests by
//! method, route template and status only: no realm, no subject, no client, no query string.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::{MatchedPath, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY,
    STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;

/// Longest a request may take, from its first byte of routing to its response head.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest `/readyz` waits for the database.
const READINESS_TIMEOUT: Duration = Duration::from_secs(2);

/// Route label of a request no route matched. One label for all of them, so that scanning
/// paths cannot grow the metrics.
const UNMATCHED: &str = "unmatched";

const OPENMETRICS: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Request counters and the start time of the process.
#[derive(Debug)]
pub struct Metrics {
    started: Instant,
    /// By `(method, route template, status)`. Every component comes from a fixed set: the
    /// methods below, the routes of the router, and three-digit status codes.
    requests: Mutex<BTreeMap<(&'static str, String, u16), u64>>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            requests: Mutex::default(),
        }
    }
}

/// The method as a label. Anything unusual is `OTHER`: a method is caller-chosen text.
fn method_label(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        _ => "OTHER",
    }
}

impl Metrics {
    fn record(&self, method: &'static str, route: String, status: StatusCode) {
        let mut requests = self.requests.lock().unwrap_or_else(PoisonError::into_inner);
        *requests
            .entry((method, route, status.as_u16()))
            .or_default() += 1;
    }

    /// The Prometheus text exposition of the counters.
    #[must_use]
    pub fn render(&self) -> String {
        let mut text = String::from(
            "# HELP rustsso_http_requests_total Requests answered, by method, route template and status.\n\
             # TYPE rustsso_http_requests_total counter\n",
        );
        let requests = self.requests.lock().unwrap_or_else(PoisonError::into_inner);
        for ((method, route, status), count) in requests.iter() {
            let _ = writeln!(
                text,
                "rustsso_http_requests_total{{method=\"{method}\",route=\"{route}\",status=\"{status}\"}} {count}"
            );
        }
        drop(requests);
        let _ = write!(
            text,
            "# HELP rustsso_uptime_seconds Seconds since the process started serving.\n\
             # TYPE rustsso_uptime_seconds gauge\n\
             rustsso_uptime_seconds {}\n\
             # HELP rustsso_build_info The running version.\n\
             # TYPE rustsso_build_info gauge\n\
             rustsso_build_info{{version=\"{}\"}} 1\n",
            self.started.elapsed().as_secs(),
            env!("CARGO_PKG_VERSION"),
        );
        text
    }
}

/// Which of the server's two database pools is meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolRole {
    /// The pool every request is served from: `rustsso_app`.
    App,
    /// The pool of the flows that span tenants: `rustsso_realm_admin`.
    RealmAdmin,
}

/// What `/readyz` asks the database.
#[derive(Debug, Clone)]
pub struct Readiness {
    app_pool: PgPool,
    realm_admin_pool: PgPool,
}

/// Why the database is not ready to serve from. Fixed texts for the server's own log; the
/// endpoint tells callers none of them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotReady {
    /// No answer within the deadline, or the schema is not installed.
    #[error("the database did not answer, or the schema is not installed")]
    DatabaseUnavailable,
    /// The request-handling role could read or write `legal_hold_vault`, or is not subject
    /// to row-level security at all.
    #[error(
        "the request-handling role is not confined: legal_hold_vault or RLS is within its reach"
    )]
    LegalHoldVaultExposed,
    /// The same, for the realm admin pool.
    #[error(
        "the realm admin role is not confined: it is a superuser, bypasses RLS, or legal_hold_vault is within its reach"
    )]
    RealmAdminNotConfined,
    /// The request-handling pool is not `rustsso_app` and nothing more.
    #[error(
        "the request-handling pool has the wrong role: it must be a member of rustsso_app and must not be a member of rustsso_realm_admin"
    )]
    AppRoleMisconfigured,
    /// The realm admin pool is not `rustsso_realm_admin`.
    #[error("the realm admin pool has the wrong role: it must be a member of rustsso_realm_admin")]
    RealmAdminRoleMisconfigured,
}

/// What the roles of a connection are: the role it acts as (`current_user`) and the role it
/// logged in as (`session_user`), which it can go back to with `RESET ROLE`. Both count.
///
/// - `confined`: neither is a superuser nor bypasses row-level security, and neither has a
///   privilege of any kind on `legal_hold_vault`, directly or through a role it is a member
///   of (which includes the owner of the table);
/// - `app`: both are members of `rustsso_app`;
/// - `any_realm_admin` / `realm_admin`: one of them / both are members of
///   `rustsso_realm_admin`.
const ROLE_FACTS: &str = "\
SELECT bool_and(NOT (r.rolsuper OR r.rolbypassrls)
            AND NOT has_table_privilege(r.oid, 'legal_hold_vault',
                    'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
            AND NOT pg_has_role(r.oid, 'rustsso_legal_hold', 'MEMBER')
            AND NOT pg_has_role(r.oid, c.relowner, 'MEMBER')),
       bool_and(pg_has_role(r.oid, 'rustsso_app', 'MEMBER')),
       bool_or(pg_has_role(r.oid, 'rustsso_realm_admin', 'MEMBER')),
       bool_and(pg_has_role(r.oid, 'rustsso_realm_admin', 'MEMBER'))
FROM pg_roles r, pg_class c
WHERE r.rolname IN (current_user, session_user) AND c.oid = 'legal_hold_vault'::regclass";

#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent answers of one query"
)]
struct RoleFacts {
    confined: bool,
    app: bool,
    any_realm_admin: bool,
    realm_admin: bool,
}

async fn role_facts(pool: &PgPool) -> Result<RoleFacts, NotReady> {
    type Row = (Option<bool>, Option<bool>, Option<bool>, Option<bool>);
    let row: Row = sqlx::query_as(ROLE_FACTS)
        .fetch_one(pool)
        .await
        .map_err(|_| NotReady::DatabaseUnavailable)?;
    // All NULL when no role matched, which a connected session cannot explain.
    match row {
        (Some(confined), Some(app), Some(any_realm_admin), Some(realm_admin)) => Ok(RoleFacts {
            confined,
            app,
            any_realm_admin,
            realm_admin,
        }),
        _ => Err(NotReady::DatabaseUnavailable),
    }
}

/// Checks that the role `pool` is connected as cannot reach `legal_hold_vault` and does not
/// bypass row-level security (`SEC-13`): it is not a superuser, has no `BYPASSRLS`, and has no
/// privilege on the table by any route. Holds for the role the connection acts as and for
/// the one it logged in as.
///
/// # Errors
///
/// [`NotReady::LegalHoldVaultExposed`] if it can; [`NotReady::DatabaseUnavailable`] if the
/// question could not be asked, which includes a database without the schema.
pub async fn assert_legal_hold_vault_isolated(pool: &PgPool) -> Result<(), NotReady> {
    if role_facts(pool).await?.confined {
        Ok(())
    } else {
        Err(NotReady::LegalHoldVaultExposed)
    }
}

/// Checks that `pool` is connected as what `expected` says and as nothing more.
///
/// - [`PoolRole::App`]: confined as [`assert_legal_hold_vault_isolated`] demands, a member
///   of `rustsso_app`, and **not** a member of `rustsso_realm_admin`: the all-tenant scope
///   is bound to that membership, and requests must never be able to obtain it.
/// - [`PoolRole::RealmAdmin`]: confined in the same way, and a member of
///   `rustsso_realm_admin`.
///
/// # Errors
///
/// The [`NotReady`] that names the first of these that does not hold.
pub async fn assert_pool_role(pool: &PgPool, expected: PoolRole) -> Result<(), NotReady> {
    let facts = role_facts(pool).await?;
    match expected {
        PoolRole::App if !facts.confined => Err(NotReady::LegalHoldVaultExposed),
        PoolRole::App if !facts.app || facts.any_realm_admin => Err(NotReady::AppRoleMisconfigured),
        PoolRole::RealmAdmin if !facts.confined => Err(NotReady::RealmAdminNotConfined),
        PoolRole::RealmAdmin if !facts.realm_admin => Err(NotReady::RealmAdminRoleMisconfigured),
        PoolRole::App | PoolRole::RealmAdmin => Ok(()),
    }
}

impl Readiness {
    /// `app_pool` is the pool requests are served from, `realm_admin_pool` the one of the
    /// flows that span tenants.
    #[must_use]
    pub fn new(app_pool: PgPool, realm_admin_pool: PgPool) -> Self {
        Self {
            app_pool,
            realm_admin_pool,
        }
    }

    /// Asks both pools who they are connected as ([`assert_pool_role`]), which also proves
    /// that the database answers and the schema is installed.
    ///
    /// # Errors
    ///
    /// [`NotReady`].
    pub async fn check(&self) -> Result<(), NotReady> {
        let checked = async {
            assert_pool_role(&self.app_pool, PoolRole::App).await?;
            assert_pool_role(&self.realm_admin_pool, PoolRole::RealmAdmin).await
        };
        tokio::time::timeout(READINESS_TIMEOUT, checked)
            .await
            .unwrap_or(Err(NotReady::DatabaseUnavailable))
    }
}

/// State of the layer and of the three endpoints.
#[derive(Debug, Clone)]
pub struct Observability {
    /// The request counters.
    pub metrics: Arc<Metrics>,
    /// The readiness probe.
    pub readiness: Readiness,
}

fn fixed(status: StatusCode, body: &'static str) -> Response {
    let mut response = (status, body).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

/// `GET /healthz`: the process is up. Asks nothing of anything.
pub async fn healthz() -> Response {
    fixed(StatusCode::OK, r#"{"status":"ok"}"#)
}

/// `GET /readyz`: 200 when the database answers and both pools are connected as the roles
/// they are meant to be ([`Readiness::check`]), 503 otherwise. The reason goes to the log, not into the response.
pub async fn readyz(State(observability): State<Observability>) -> Response {
    match observability.readiness.check().await {
        Ok(()) => fixed(StatusCode::OK, r#"{"status":"ready"}"#),
        Err(reason) => {
            tracing::warn!(%reason, "not ready");
            fixed(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"status":"unavailable"}"#,
            )
        }
    }
}

/// `GET /metrics`.
pub async fn metrics(State(observability): State<Observability>) -> Response {
    let mut response = observability.metrics.render().into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(OPENMETRICS));
    response
}

/// The fallback of the router: one fixed 404 for every path that is not a route.
pub async fn not_found() -> Response {
    fixed(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#)
}

/// What every response of both listeners carries.
const SECURITY_HEADERS: [(HeaderName, &str); 6] = [
    (X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (X_FRAME_OPTIONS, "DENY"),
    (REFERRER_POLICY, "no-referrer"),
    (
        CONTENT_SECURITY_POLICY,
        "default-src 'none'; frame-ancestors 'none'",
    ),
    (
        STRICT_TRANSPORT_SECURITY,
        "max-age=31536000; includeSubDomains",
    ),
    (
        HeaderName::from_static("cross-origin-resource-policy"),
        "same-origin",
    ),
];

const OPENER_POLICY: HeaderName = HeaderName::from_static("cross-origin-opener-policy");

/// Adds the security headers to `response`, and `no-store` unless it says itself whether it
/// may be kept. Twice is the same as once.
pub(super) fn secure(response: &mut Response) {
    let redirects = response.status().is_redirection();
    let headers = response.headers_mut();
    for (name, value) in SECURITY_HEADERS {
        headers.insert(name, HeaderValue::from_static(value));
    }
    // On a redirect it would cut a sign-in popup off from the page that opened it, even
    // where the popup ends up on that page's own origin.
    if !redirects {
        headers.insert(OPENER_POLICY, HeaderValue::from_static("same-origin"));
    }
    if !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// Bounds the request by [`REQUEST_TIMEOUT`], adds the security headers to whatever comes
/// back, and counts it.
pub async fn layer(
    State(observability): State<Observability>,
    request: Request,
    next: Next,
) -> Response {
    let method = method_label(request.method());
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or(UNMATCHED, MatchedPath::as_str)
        .to_owned();
    let mut response = match tokio::time::timeout(REQUEST_TIMEOUT, next.run(request)).await {
        Ok(response) => response,
        Err(_) => fixed(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"temporarily_unavailable"}"#,
        ),
    };
    secure(&mut response);
    observability
        .metrics
        .record(method, route, response.status());
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_render_counters_uptime_and_version_only() {
        let metrics = Metrics::default();
        metrics.record("GET", "/healthz".to_owned(), StatusCode::OK);
        metrics.record("GET", "/healthz".to_owned(), StatusCode::OK);
        metrics.record("POST", UNMATCHED.to_owned(), StatusCode::NOT_FOUND);
        let text = metrics.render();
        assert!(text.contains(
            "rustsso_http_requests_total{method=\"GET\",route=\"/healthz\",status=\"200\"} 2\n"
        ));
        assert!(text.contains(
            "rustsso_http_requests_total{method=\"POST\",route=\"unmatched\",status=\"404\"} 1\n"
        ));
        assert!(text.contains("rustsso_uptime_seconds "));
        assert!(text.contains("rustsso_build_info{version=\""));
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn a_redirect_has_every_security_header_but_the_opener_policy() {
        for status in [200, 302, 303, 304, 401, 404, 429, 503] {
            let status = StatusCode::from_u16(status).unwrap();
            let mut response = status.into_response();
            secure(&mut response);
            secure(&mut response);
            let headers = response.headers();
            for (name, value) in SECURITY_HEADERS {
                let values: Vec<_> = headers.get_all(&name).iter().collect();
                assert_eq!(values, [value], "{status} {name}");
            }
            let opener = headers.get(OPENER_POLICY).is_some();
            assert_eq!(opener, !status.is_redirection(), "{status}");
            assert_eq!(headers[CACHE_CONTROL], "no-store");
        }
        let mut cached = [(CACHE_CONTROL, "public, max-age=300")].into_response();
        secure(&mut cached);
        assert_eq!(cached.headers()[CACHE_CONTROL], "public, max-age=300");
    }

    #[test]
    fn a_caller_chosen_method_is_not_a_label() {
        let odd = Method::from_bytes(b"X\"}_INJECTED").unwrap_or(Method::TRACE);
        assert_eq!(method_label(&odd), "OTHER");
        assert_eq!(method_label(&Method::TRACE), "OTHER");
        assert_eq!(method_label(&Method::PATCH), "PATCH");
    }
}
