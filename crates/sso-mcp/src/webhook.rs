//! Signed delivery of audit batches to a SIEM or webhook endpoint, guarded against SSRF.
//!
//! - **What is sent**: an [`AuditTriage`] and nothing else. It is the output of the triage
//!   redaction (closed vocabularies, pseudonyms, counts), so no raw identifier, metadata or
//!   secret can reach the wire through this module.
//! - **Where it may go**: an `https://` URL without credentials whose every resolved address
//!   is public. Private, loopback, link-local (cloud metadata included), carrier-grade NAT,
//!   multicast and reserved ranges are refused, also when they hide in an IPv6 form. The
//!   host is resolved once per delivery and every attempt connects to the address that was
//!   checked, so a second DNS answer cannot move it. [`WebhookEndpoint::loopback_test`] is
//!   the one exception: plain HTTP to loopback addresses only, for tests.
//! - **Redirects** are never followed: a `3xx` is a failed delivery.
//! - **Signature**: `X-RustSSO-Signature: t=<unix>,v1=<hex>` where `v1` is
//!   `HMAC-SHA256(secret, "<unix>.<raw body>")`, and `X-RustSSO-Delivery-Id`, which stays the
//!   same across the retries of one delivery so the receiver can deduplicate.
//! - **Bounds**: [`WEBHOOK_TIMEOUT`] per attempt, [`MAX_WEBHOOK_BODY_BYTES`], and a fixed
//!   number of attempts. Only a `5xx` or a failed connection is retried; a `4xx` is final.
//!
//! This crate carries no TLS stack. The process that serves supplies the HTTPS
//! [`WebhookTransport`]; [`LoopbackHttpTransport`] speaks plain HTTP to loopback only.

use std::fmt::{self, Write as _};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use aws_lc_rs::hmac;
use serde::Serialize;
use serde_json::json;
use sso_crypto::SecretBytes;
use sso_crypto::hash::sha256;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

use crate::AuditTriage;
use crate::snapshot::hex;

/// Longest a single attempt (resolve, connect, send, response status) may take.
pub const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest request body a delivery may carry.
pub const MAX_WEBHOOK_BODY_BYTES: usize = 256 * 1024;
/// Most attempts one delivery makes, whatever the dispatcher was configured with.
pub const MAX_WEBHOOK_ATTEMPTS: u32 = 5;
pub(crate) const MIN_SECRET_BYTES: usize = 32;

/// Why a delivery was not attempted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebhookError {
    /// The URL or one of its addresses is not an allowed destination.
    #[error("webhook endpoint refused: {0}")]
    EndpointNotAllowed(&'static str),
    /// The signing secret is shorter than 32 bytes.
    #[error("the webhook signing secret must be at least 32 bytes")]
    WeakSecret,
    /// The batch does not fit [`MAX_WEBHOOK_BODY_BYTES`].
    #[error("the audit batch exceeds the webhook payload limit")]
    PayloadTooLarge,
}

const fn refused(reason: &'static str) -> WebhookError {
    WebhookError::EndpointNotAllowed(reason)
}

/// A destination and the secret its deliveries are signed with. The secret is zeroed on drop
/// and never printed.
pub struct WebhookEndpoint {
    https: bool,
    host: String,
    port: u16,
    path: String,
    secret: SecretBytes,
    loopback_test: bool,
}

impl fmt::Debug for WebhookEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.https { "https" } else { "http" };
        // The path and query may carry a token of the receiver, so they are not printed.
        let origin = format!("{scheme}://{}:{}", self.host, self.port);
        f.debug_struct("WebhookEndpoint")
            .field("origin", &origin)
            .field("path", &"[REDACTED]")
            .field("loopback_test", &self.loopback_test)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl WebhookEndpoint {
    /// A production endpoint: `https://` only, public addresses only.
    ///
    /// # Errors
    ///
    /// [`WebhookError::EndpointNotAllowed`], [`WebhookError::WeakSecret`].
    pub fn new(url: &str, secret: SecretBytes) -> Result<Self, WebhookError> {
        Self::parse(url, secret, false, MIN_SECRET_BYTES)
    }

    /// A test endpoint: plain HTTP allowed, loopback addresses only. Never for production.
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    pub fn loopback_test(url: &str, secret: SecretBytes) -> Result<Self, WebhookError> {
        Self::parse(url, secret, true, MIN_SECRET_BYTES)
    }

    /// Both constructors, for a secret of at least `min_secret` bytes.
    pub(crate) fn parse(
        url: &str,
        secret: SecretBytes,
        loopback_test: bool,
        min_secret: usize,
    ) -> Result<Self, WebhookError> {
        if secret.expose().len() < min_secret {
            return Err(WebhookError::WeakSecret);
        }
        let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
            (Some(rest), _) => (true, rest),
            (None, Some(rest)) if loopback_test => (false, rest),
            _ => return Err(refused("the endpoint must be an https:// URL")),
        };
        let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(split);
        if authority.contains('@') {
            return Err(refused("the URL must not carry credentials"));
        }
        if path.contains('#') || !path.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(refused("the URL path is malformed"));
        }
        let (host, port) = match authority.strip_prefix('[') {
            Some(v6) => v6
                .split_once(']')
                .ok_or(refused("the URL host is malformed"))?,
            None => authority.rsplit_once(':').unwrap_or((authority, "")),
        };
        let port = match port.strip_prefix(':').unwrap_or(port) {
            "" if https => 443,
            "" => 80,
            port => port
                .parse()
                .map_err(|_| refused("the URL port is malformed"))?,
        };
        let is_name = |host: &str| {
            let label = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.';
            !host.is_empty() && host.bytes().all(label)
        };
        if port == 0 || !(host.parse::<IpAddr>().is_ok() || is_name(host)) {
            return Err(refused("the URL host is malformed"));
        }
        Ok(Self {
            https,
            host: host.to_ascii_lowercase(),
            port,
            path: if path.starts_with('/') {
                path.to_owned()
            } else {
                format!("/{path}")
            },
            secret,
            loopback_test,
        })
    }

    pub(crate) const fn secret(&self) -> &SecretBytes {
        &self.secret
    }

    /// Resolves the host and returns the one address to connect to, after every resolved
    /// address passed the destination rule.
    async fn vetted_addr(&self) -> Result<SocketAddr, WebhookError> {
        let resolved = tokio::net::lookup_host((self.host.as_str(), self.port)).await;
        let addrs: Vec<SocketAddr> = resolved
            .map_err(|_| refused("the host does not resolve"))?
            .collect();
        let allowed = |addr: &SocketAddr| {
            if self.loopback_test {
                addr.ip().is_loopback()
            } else {
                is_public(addr.ip())
            }
        };
        if !addrs.iter().all(allowed) {
            return Err(refused(if self.loopback_test {
                "a test endpoint must resolve to loopback addresses only"
            } else {
                "the host resolves to a private, loopback, link-local or reserved address"
            }));
        }
        addrs
            .first()
            .copied()
            .ok_or(refused("the host does not resolve"))
    }
}

/// Whether `ip` is a globally routable unicast address a webhook may be sent to.
///
/// IPv6 is allowlisted: only native global unicast `2000::/3`, minus its special-purpose
/// blocks (`2001::/23` with Teredo `2001::/32` and benchmarking `2001:2::/48`,
/// documentation `2001:db8::/32` and `3fff::/20`, 6to4 `2002::/16`). Everything outside it
/// is refused, which covers unspecified `::`, loopback `::1`, IPv4-mapped `::ffff:0:0/96`
/// whatever address it carries, NAT64 `64:ff9b::/96`, unique local `fc00::/7`, link-local
/// `fe80::/10` and multicast `ff00::/8`.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            let [first, second, ..] = v6.segments();
            let global_unicast = first & 0xe000 == 0x2000;
            let protocol_assignments = first == 0x2001 && second < 0x0200;
            let documentation =
                (first == 0x2001 && second == 0x0db8) || (first == 0x3fff && second & 0xf000 == 0);
            let six_to_four = first == 0x2002;
            global_unicast && !(protocol_assignments || documentation || six_to_four)
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_documentation()
        || a >= 240
        || (a == 100 && b & 0xc0 == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && b & 0xfe == 18))
}

/// One HTTP `POST`, already checked and signed.
#[derive(Clone, Copy)]
pub struct WebhookRequest<'a> {
    /// The address to connect to. It was checked; the transport must not resolve again.
    pub addr: SocketAddr,
    /// Whether to speak TLS, with `host` as the server name.
    pub https: bool,
    /// Host of the URL, for `Host` and SNI.
    pub host: &'a str,
    /// Path and query of the URL.
    pub path: &'a str,
    /// Headers to send besides `Host` and `Content-Length`.
    pub headers: &'a [(&'static str, String)],
    /// The exact bytes that were signed.
    pub body: &'a [u8],
}

/// Prints where the request goes and how large it is. The path and query may carry a token
/// of the receiver, the headers carry the signature and the body is the batch: none of them
/// is printed.
impl fmt::Debug for WebhookRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.https { "https" } else { "http" };
        let origin = format!("{scheme}://{}:{}", self.host, self.addr.port());
        f.debug_struct("WebhookRequest")
            .field("method", &"POST")
            .field("origin", &origin)
            .field("addr", &self.addr)
            .field("content_length", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Sends a [`WebhookRequest`] and reports the response status.
///
/// An implementation connects to `request.addr`, never follows a redirect and never retries:
/// the dispatcher owns both decisions.
pub trait WebhookTransport: Sync {
    /// # Errors
    ///
    /// A message for the operator when no response status was received.
    fn post(
        &self,
        request: &WebhookRequest<'_>,
    ) -> impl Future<Output = Result<u16, String>> + Send;
}

/// Plain HTTP/1.1 to a loopback address. Refuses everything else, so it cannot carry a
/// production delivery.
#[derive(Debug, Clone, Copy, Default)]
pub struct LoopbackHttpTransport;

impl WebhookTransport for LoopbackHttpTransport {
    async fn post(&self, request: &WebhookRequest<'_>) -> Result<u16, String> {
        if request.https || !request.addr.ip().is_loopback() {
            return Err("the loopback transport only speaks plain HTTP to loopback".into());
        }
        let failed = |err: std::io::Error| err.to_string();
        let mut head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            request.path,
            request.host,
            request.body.len()
        );
        for (name, value) in request.headers {
            let _ = write!(head, "{name}: {value}\r\n");
        }
        head.push_str("\r\n");
        let mut stream = TcpStream::connect(request.addr).await.map_err(failed)?;
        stream.write_all(head.as_bytes()).await.map_err(failed)?;
        stream.write_all(request.body).await.map_err(failed)?;
        // `HTTP/1.1 200`: the status line is all that is read of the response.
        let mut status_line = [0_u8; 12];
        stream.read_exact(&mut status_line).await.map_err(failed)?;
        std::str::from_utf8(&status_line[9..])
            .ok()
            .filter(|_| status_line.starts_with(b"HTTP/1."))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| "the response is not HTTP".to_owned())
    }
}

/// How a delivery ended, or what one response status means for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryOutcome {
    /// The receiver took it.
    Accepted,
    /// The receiver refused it. Sending it again is pointless.
    Rejected,
    /// No attempt was answered for good; it may be sent again later.
    Exhausted,
}

/// What became of one delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeliveryReceipt {
    /// Value of `X-RustSSO-Delivery-Id`, the same for every attempt.
    pub delivery_id: Uuid,
    /// Whether the endpoint answered `2xx`.
    pub delivered: bool,
    /// The last response status, if any attempt got one.
    pub status: Option<u16>,
    /// Attempts made.
    pub attempts: u32,
    /// Unix time in the signature.
    pub signed_at: i64,
    /// SHA-256 of the body that was sent.
    pub body_sha256: String,
}

/// Delivers audit batches through `T`.
#[derive(Debug, Clone)]
pub struct WebhookDispatcher<T> {
    transport: T,
    max_attempts: u32,
    backoff: Duration,
}

impl<T: WebhookTransport> WebhookDispatcher<T> {
    /// Three attempts, waiting 200 ms and then 400 ms between them.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            max_attempts: 3,
            backoff: Duration::from_millis(200),
        }
    }

    /// `max_attempts` (clamped to `1..=`[`MAX_WEBHOOK_ATTEMPTS`]) with a wait that starts at
    /// `backoff` and doubles.
    #[must_use]
    pub fn with_retry(mut self, max_attempts: u32, backoff: Duration) -> Self {
        self.max_attempts = max_attempts.clamp(1, MAX_WEBHOOK_ATTEMPTS);
        self.backoff = backoff.min(WEBHOOK_TIMEOUT);
        self
    }

    /// Signs `batch` at `now` and posts it to `endpoint`.
    ///
    /// The receipt says whether the endpoint accepted it. A `3xx` or `4xx` ends the delivery
    /// at once; a `5xx`, a timeout or a failed connection is retried while attempts remain.
    ///
    /// # Errors
    ///
    /// [`WebhookError`] if the destination is not allowed or the batch is too large. Nothing
    /// was sent then.
    pub async fn dispatch(
        &self,
        endpoint: &WebhookEndpoint,
        batch: &AuditTriage,
        now: OffsetDateTime,
    ) -> Result<DeliveryReceipt, WebhookError> {
        let delivery_id = Uuid::now_v7();
        let body = json!({
            "type": "rustsso.audit.batch.v1",
            "delivery_id": delivery_id,
            "batch": batch,
        })
        .to_string()
        .into_bytes();
        if body.len() > MAX_WEBHOOK_BODY_BYTES {
            return Err(WebhookError::PayloadTooLarge);
        }
        let signed_at = now.unix_timestamp();
        let headers = [
            ("Content-Type", "application/json".to_owned()),
            ("User-Agent", "rustsso-webhook/1".to_owned()),
            ("X-RustSSO-Delivery-Id", delivery_id.to_string()),
            (
                "X-RustSSO-Signature",
                signature(&endpoint.secret, signed_at, &body),
            ),
        ];
        let judge = |status| match status {
            200..=299 => DeliveryOutcome::Accepted,
            500..=599 => DeliveryOutcome::Exhausted,
            _ => DeliveryOutcome::Rejected,
        };
        let (outcome, status, attempts) = self.post(endpoint, &headers, &body, judge).await?;
        Ok(DeliveryReceipt {
            delivery_id,
            delivered: outcome == DeliveryOutcome::Accepted,
            status,
            attempts,
            signed_at,
            body_sha256: hex(&sha256(&body)),
        })
    }

    /// Posts `body` until `judge` settles it or the attempts run out. An attempt without a
    /// status is retried. Returns the outcome, the last status and the attempts made.
    pub(crate) async fn post(
        &self,
        endpoint: &WebhookEndpoint,
        headers: &[(&'static str, String)],
        body: &[u8],
        judge: fn(u16) -> DeliveryOutcome,
    ) -> Result<(DeliveryOutcome, Option<u16>, u32), WebhookError> {
        // Resolved and checked once: every attempt goes to the address that passed.
        let vetted = tokio::time::timeout(WEBHOOK_TIMEOUT, endpoint.vetted_addr()).await;
        let request = WebhookRequest {
            addr: vetted.map_err(|_| refused("the host does not resolve"))??,
            https: endpoint.https,
            host: &endpoint.host,
            path: &endpoint.path,
            headers,
            body,
        };
        let mut wait = self.backoff;
        let (mut outcome, mut last_status, mut attempts) = (DeliveryOutcome::Exhausted, None, 0);
        while outcome == DeliveryOutcome::Exhausted && attempts < self.max_attempts {
            if attempts > 0 {
                tokio::time::sleep(wait).await;
                wait = wait.saturating_mul(2).min(WEBHOOK_TIMEOUT);
            }
            attempts += 1;
            let attempt = tokio::time::timeout(WEBHOOK_TIMEOUT, self.transport.post(&request));
            // No status: the attempt timed out or the connection failed.
            let status = attempt.await.ok().and_then(Result::ok);
            last_status = status.or(last_status);
            outcome = status.map_or(DeliveryOutcome::Exhausted, judge);
        }
        Ok((outcome, last_status, attempts))
    }
}

/// `t=<unix>,v1=<hex HMAC-SHA256(secret, "<unix>.<body>")>`.
pub(crate) fn signature(secret: &SecretBytes, signed_at: i64, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.expose());
    let mut context = hmac::Context::with_key(&key);
    context.update(format!("{signed_at}.").as_bytes());
    context.update(body);
    format!("t={signed_at},v1={}", hex(context.sign().as_ref()))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::{TriageBudget, TriagedEvent};

    const SECRET: &[u8] = b"whsec-0123456789abcdef0123456789abcdef";
    const REDIRECT: &str = "Location: http://169.254.169.254/latest/meta-data/";

    fn secret() -> SecretBytes {
        SecretBytes::from_slice(SECRET)
    }

    fn batch(events: usize) -> AuditTriage {
        let event = TriagedEvent {
            event_id: 7,
            created_at: "2026-12-27T00:00:00Z".into(),
            action: "token.refresh_reuse_detected",
            outcome: "deny",
            auth_method: "passkey",
            subject_pseudonym: Some("subject_0123456789abcdef0123456789abcdef".into()),
            actor_pseudonym: None,
        };
        AuditTriage {
            realm_id: "ecosystem".into(),
            since: "2026-12-26T00:00:00Z".into(),
            until: "2026-12-27T00:00:00Z".into(),
            budget: TriageBudget {
                max_window_days: 7,
                max_scan_rows: 1000,
                max_response_bytes: 65536,
                statement_timeout_ms: 3000,
            },
            scanned_rows: events,
            truncated: false,
            anomalies_truncated: false,
            counts: Vec::new(),
            anomalies: Vec::new(),
            events: vec![event; events],
        }
    }

    pub(crate) fn header<'a>(head: &'a str, name: &str) -> &'a str {
        let line = head.lines().find(|line| line.starts_with(name));
        line.unwrap_or_else(|| panic!("no {name} in {head}"))[name.len() + 2..].trim()
    }

    /// A loopback HTTP server that answers one connection per entry of `statuses`, then
    /// closes. Yields the head and body of every request it received.
    pub(crate) async fn receiver(
        statuses: &'static [u16],
    ) -> (String, JoinHandle<Vec<(String, Vec<u8>)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/hooks/audit?source=rustsso",
            listener.local_addr().unwrap()
        );
        let task = tokio::spawn(async move {
            let mut seen = Vec::new();
            for status in statuses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let request = loop {
                    let mut chunk = [0_u8; 4096];
                    let read = stream.read(&mut chunk).await.unwrap();
                    assert!(read > 0, "the request ended early");
                    raw.extend_from_slice(&chunk[..read]);
                    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8(raw[..end].to_vec()).unwrap();
                    let length: usize = header(&head, "Content-Length").parse().unwrap();
                    if raw.len() >= end + 4 + length {
                        break (head, raw[end + 4..].to_vec());
                    }
                };
                let reply =
                    format!("HTTP/1.1 {status} X\r\n{REDIRECT}\r\nContent-Length: 0\r\n\r\n");
                stream.write_all(reply.as_bytes()).await.unwrap();
                seen.push(request);
            }
            seen
        });
        (url, task)
    }

    fn dispatcher() -> WebhookDispatcher<LoopbackHttpTransport> {
        WebhookDispatcher::new(LoopbackHttpTransport).with_retry(3, Duration::from_millis(1))
    }

    async fn deliver(statuses: &'static [u16]) -> (DeliveryReceipt, Vec<(String, Vec<u8>)>) {
        let (url, received) = receiver(statuses).await;
        let endpoint = WebhookEndpoint::loopback_test(&url, secret()).unwrap();
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let receipt = dispatcher()
            .dispatch(&endpoint, &batch(2), now)
            .await
            .unwrap();
        (receipt, received.await.unwrap())
    }

    #[tokio::test]
    async fn a_delivery_is_signed_and_carries_only_the_redacted_batch() {
        let (receipt, requests) = deliver(&[200]).await;
        assert!(receipt.delivered);
        assert_eq!((receipt.status, receipt.attempts), (Some(200), 1));
        let (head, body) = &requests[0];
        assert!(
            head.starts_with("POST /hooks/audit?source=rustsso HTTP/1.1\r\n"),
            "{head}"
        );
        assert_eq!(
            header(head, "X-RustSSO-Delivery-Id"),
            receipt.delivery_id.to_string()
        );
        assert_eq!(receipt.body_sha256, hex(&sha256(body)));

        // The receiver's side: recompute the HMAC over `t.body` with the shared secret.
        let (t, v1) = header(head, "X-RustSSO-Signature")
            .split_once(",v1=")
            .unwrap();
        assert_eq!(t, "t=1800000000");
        let tag: Vec<u8> = (0..v1.len() / 2)
            .map(|i| u8::from_str_radix(&v1[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET);
        let signed = [b"1800000000.".as_slice(), body].concat();
        hmac::verify(&key, &signed, &tag).expect("the signature verifies");
        let tampered = [b"1800000001.".as_slice(), body].concat();
        assert!(hmac::verify(&key, &tampered, &tag).is_err());

        let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(sent["type"], "rustsso.audit.batch.v1");
        assert_eq!(sent["delivery_id"], receipt.delivery_id.to_string());
        assert_eq!(sent["batch"], serde_json::to_value(batch(2)).unwrap());
        let wire = format!("{head}{}", String::from_utf8_lossy(body));
        assert!(!wire.contains(std::str::from_utf8(SECRET).unwrap()));
    }

    #[tokio::test]
    async fn only_a_5xx_is_retried_and_a_redirect_is_never_followed() {
        let (receipt, requests) = deliver(&[503, 502, 204]).await;
        assert!(receipt.delivered);
        assert_eq!((receipt.status, receipt.attempts), (Some(204), 3));
        // One delivery: every attempt carries the same id, signature and body.
        assert!(requests.iter().all(|request| request == &requests[0]));

        // The receiver takes one connection and is gone: a second attempt would be seen as
        // more than one attempt in the receipt.
        for status in [&[400_u16], &[404], &[302], &[307]] {
            let (receipt, requests) = deliver(status).await;
            assert!(!receipt.delivered);
            assert_eq!((receipt.status, receipt.attempts), (Some(status[0]), 1));
            assert_eq!(requests.len(), 1);
        }

        // A 5xx that does not recover, and an endpoint nobody listens on, stop at the bound.
        let (receipt, _) = deliver(&[500, 500, 500]).await;
        assert_eq!(
            (receipt.delivered, receipt.status, receipt.attempts),
            (false, Some(500), 3)
        );
        let (url, received) = receiver(&[]).await;
        received.await.unwrap();
        let endpoint = WebhookEndpoint::loopback_test(&url, secret()).unwrap();
        let receipt = dispatcher()
            .dispatch(&endpoint, &batch(1), OffsetDateTime::UNIX_EPOCH)
            .await
            .unwrap();
        assert_eq!(
            (receipt.delivered, receipt.status, receipt.attempts),
            (false, None, 3)
        );
    }

    /// Records the requests it is handed and answers 200 without touching the network.
    #[derive(Default)]
    struct Recording(Mutex<Vec<(SocketAddr, bool, String)>>);

    impl WebhookTransport for Recording {
        fn post(
            &self,
            request: &WebhookRequest<'_>,
        ) -> impl Future<Output = Result<u16, String>> + Send {
            let seen = (request.addr, request.https, request.host.to_owned());
            self.0.lock().unwrap().push(seen);
            std::future::ready(Ok(200))
        }
    }

    type Endpoint = Result<WebhookEndpoint, WebhookError>;

    /// Whether `endpoint` is refused as a destination, when it is built or when it resolves.
    async fn blocked(dispatcher: &WebhookDispatcher<Recording>, endpoint: Endpoint) -> bool {
        let now = OffsetDateTime::UNIX_EPOCH;
        let sent = match endpoint {
            Ok(endpoint) => dispatcher.dispatch(&endpoint, &batch(1), now).await,
            Err(refusal) => Err(refusal),
        };
        matches!(sent, Err(WebhookError::EndpointNotAllowed(_)))
    }

    const BLOCKED: &str = "http://siem.example.com/hook ftp://siem.example.com/hook \
        siem.example.com/hook https://user:pw@siem.example.com/hook https:///hook \
        https://siem.example.com:0/hook https://siem.example.com:99999/hook \
        https://siem.example.com/hook#fragment https://[::1/hook https://exa_mple.com/hook \
        https://10.0.0.5/hook https://172.16.0.1/hook https://192.168.1.1:8443/hook \
        https://127.0.0.1/hook https://169.254.169.254/latest/meta-data/ \
        https://100.64.0.1/hook https://0.0.0.0/hook https://[::1]/hook \
        https://[::ffff:10.0.0.5]/hook https://[fd00:ec2::254]/hook https://[fe80::1]/hook";

    #[tokio::test]
    async fn private_and_non_https_destinations_are_refused_before_anything_is_sent() {
        let dispatcher = WebhookDispatcher::new(Recording::default());
        for url in BLOCKED.split_whitespace() {
            assert!(
                blocked(&dispatcher, WebhookEndpoint::new(url, secret())).await,
                "{url}"
            );
        }
        let injected = "https://siem.example.com/a\r\nX-Injected: 1";
        assert!(blocked(&dispatcher, WebhookEndpoint::new(injected, secret())).await);
        // Test mode is loopback only, and the loopback transport carries nothing else.
        for url in ["http://10.0.0.5/hook", "http://93.184.216.34/hook"] {
            let endpoint = WebhookEndpoint::loopback_test(url, secret());
            assert!(blocked(&dispatcher, endpoint).await, "{url}");
        }
        assert!(dispatcher.transport.0.lock().unwrap().is_empty());
        let (host, path, headers, body) = ("example.com", "/", &[][..], &b"{}"[..]);
        let secret_request = WebhookRequest {
            addr: "93.184.216.34:8443".parse().unwrap(),
            https: true,
            host: "siem.example.com",
            path: "/hooks/T0K3N?key=s3cret",
            headers: &[("X-RustSSO-Signature", "t=1,v1=51gnatur3".to_owned())],
            body: b"{\"batch\":\"b0dy-c0ntent\"}",
        };
        let debug = format!("{secret_request:?} {secret_request:#?}");
        assert!(debug.contains("https://siem.example.com:8443") && debug.contains("POST"));
        for hidden in ["hooks", "T0K3N", "s3cret", "51gnatur3", "Signature", "b0dy"] {
            assert!(!debug.contains(hidden), "{debug}");
        }
        for (addr, https) in [("93.184.216.34:80", false), ("127.0.0.1:443", true)] {
            let addr = addr.parse().unwrap();
            let request = WebhookRequest {
                addr,
                https,
                host,
                path,
                headers,
                body,
            };
            assert!(LoopbackHttpTransport.post(&request).await.is_err());
        }

        // A public address goes to the transport pinned to the address that was checked.
        let endpoint = WebhookEndpoint::new("https://93.184.216.34:8443/hook", secret()).unwrap();
        let now = OffsetDateTime::UNIX_EPOCH;
        let receipt = dispatcher.dispatch(&endpoint, &batch(1), now).await;
        assert!(receipt.unwrap().delivered);
        let pinned: SocketAddr = "93.184.216.34:8443".parse().unwrap();
        let seen = dispatcher.transport.0.lock().unwrap().clone();
        assert_eq!(seen, [(pinned, true, "93.184.216.34".to_owned())]);

        let tokened = "https://user-siem.example.com:8443/hooks/T0K3N?key=s3cret";
        let debug = format!("{:?}", WebhookEndpoint::new(tokened, secret()).unwrap());
        assert!(
            debug.contains("https://user-siem.example.com:8443\""),
            "{debug}"
        );
        for hidden in ["whsec", "hooks", "T0K3N", "s3cret"] {
            assert!(!debug.contains(hidden), "{debug}");
        }
        let too_large = dispatcher.dispatch(&endpoint, &batch(5000), now).await;
        assert_eq!(too_large.unwrap_err(), WebhookError::PayloadTooLarge);
        let weak = WebhookEndpoint::new("https://siem.example.com/", SecretBytes::new(vec![1; 31]));
        assert_eq!(weak.unwrap_err(), WebhookError::WeakSecret);
    }

    const PUBLIC: &str = "93.184.216.34 8.8.8.8 100.128.0.1 2606:4700:4700::1111 \
        2001:4860:4860::8888 2a00:1450:4001::1 3ffe::1 3fff:1000::1 3fff:ffff::1";
    const NOT_PUBLIC: &str = "0.0.0.0 0.1.2.3 10.1.2.3 100.64.0.1 100.127.255.254 127.0.0.1 \
        169.254.169.254 172.16.0.1 172.31.255.255 192.0.0.8 192.0.2.1 192.168.0.1 198.18.0.1 \
        198.19.255.255 198.51.100.7 203.0.113.9 224.0.0.1 240.0.0.1 255.255.255.255 :: ::1 \
        ::ffff:127.0.0.1 ::ffff:169.254.169.254 ::10.0.0.1 64:ff9b::a00:1 2002:a00:1::1 \
        fc00::1 fd00:ec2::254 fe80::1 febf::1 ff02::1 ff0e::1 2001:db8::1 3fff::1 2001::1 \
        2001:0:4136:e378:8000:63bf:3fff:fdd2 2001:2::1 2001:10::1 64:ff9b::808:808 \
        2002:808:808::1 ::8.8.8.8 100::1 4000::1 ::ffff:10.0.0.1 ::ffff:0.0.0.0 \
        ::ffff:8.8.8.8 ::ffff:93.184.216.34 3fff:0fff::1 3fff:fff:ffff::1";

    #[test]
    fn only_globally_routable_unicast_addresses_are_public() {
        for ip in PUBLIC.split_whitespace() {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in NOT_PUBLIC.split_whitespace() {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
