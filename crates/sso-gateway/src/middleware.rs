//! Axum middleware around [`AuthNormalizer`] and [`ActGuard`].

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, TRANSFER_ENCODING,
    WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use sso_domain::Principal;

use crate::act_guard::{DigestedRequest, GuardedRequest, PresentedApproval, request_sha256};
use crate::{
    ActDenied, ActGuard, AuthError, AuthNormalizer, HITL_APPROVAL_HEADER, LEGACY_API_KEY_HEADER,
    OutboundError, RequestBoundary,
};

/// Largest request body the guard will digest for a HITL approval.
const MAX_APPROVED_BODY_BYTES: usize = 1024 * 1024;
const MAX_APPROVAL_TOKEN_LEN: usize = 4096;

/// The `X-Hitl-Approval` values [`authenticate`] took off the request, kept for [`guard_act`].
/// Private to this module, so nothing downstream can read it back.
#[derive(Clone)]
struct ApprovalHeaders(Vec<HeaderValue>);

fn refuse(status: StatusCode) -> Response {
    // A fixed body per status: the precise reason goes to the audit log, not to the caller.
    let body = match status {
        StatusCode::BAD_REQUEST => "invalid_request",
        StatusCode::UNAUTHORIZED => "unauthorized",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::BAD_GATEWAY => "bad_gateway",
        _ => "temporarily_unavailable",
    };
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        refuse(self.status())
    }
}

impl IntoResponse for ActDenied {
    fn into_response(self) -> Response {
        refuse(self.status())
    }
}

impl IntoResponse for OutboundError {
    fn into_response(self) -> Response {
        refuse(self.status())
    }
}

/// Takes every credential-bearing header off the request and returns the approval values.
fn strip_credentials(request: &mut Request) -> Vec<HeaderValue> {
    let headers = request.headers_mut();
    headers.remove(AUTHORIZATION);
    headers.remove(&LEGACY_API_KEY_HEADER);
    let approvals = headers
        .get_all(&HITL_APPROVAL_HEADER)
        .iter()
        .cloned()
        .collect();
    headers.remove(&HITL_APPROVAL_HEADER);
    approvals
}

/// Authenticates the request and hands the upstream a [`Principal`] request extension.
///
/// The realm and tenant boundary is read from a [`RequestBoundary`] request extension, which
/// the trusted routing layer in front of this middleware must set.
///
/// `Authorization`, `X-Legacy-Api-Key` and `X-Hitl-Approval` are always removed before the
/// request goes on, with or without [`guard_act`] behind this middleware, so the upstream
/// (and its logs) only ever sees the normalised principal.
pub async fn authenticate(
    State(normalizer): State<Arc<AuthNormalizer>>,
    mut request: Request,
    next: Next,
) -> Response {
    let boundary = request.extensions().get::<RequestBoundary>().cloned();
    let result = normalizer
        .authenticate(request.headers(), boundary.as_ref())
        .await;
    let approvals = strip_credentials(&mut request);
    match result {
        Ok(principal) => {
            let extensions = request.extensions_mut();
            extensions.insert(principal);
            if !approvals.is_empty() {
                extensions.insert(ApprovalHeaders(approvals));
            }
            next.run(request).await
        }
        Err(error) => error.into_response(),
    }
}

/// The single well-formed approval token, if that is what was sent.
fn approval_token(values: &[HeaderValue]) -> Result<Option<&str>, ()> {
    match values {
        [] => Ok(None),
        [value] => match value.to_str() {
            Ok(token)
                if !token.is_empty()
                    && token.len() <= MAX_APPROVAL_TOKEN_LEN
                    && !token.contains(char::is_whitespace) =>
            {
                Ok(Some(token))
            }
            _ => Err(()),
        },
        _ => Err(()),
    }
}

/// Headers that ask the upstream to treat the request as another method than the one sent.
const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

enum Approval<'a> {
    Absent,
    Malformed,
    Unbindable,
    Token(&'a str),
}

/// The request's `Content-Type`, provided it has at most one and nothing re-encodes its body.
fn bindable_content_type(headers: &HeaderMap) -> Result<Option<String>, ()> {
    if headers.contains_key(CONTENT_ENCODING) || headers.contains_key(TRANSFER_ENCODING) {
        return Err(());
    }
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(value), None) => value
            .to_str()
            .map(|value| Some(value.to_owned()))
            .map_err(drop),
        (Some(_), Some(_)) => Err(()),
    }
}

/// Applies the [`ActGuard`] to the [`Principal`] left by [`authenticate`].
///
/// A request with no principal is refused with 401: the guard never runs unauthenticated.
///
/// When a single well-formed approval token was sent, the request must be one an approval can
/// be bound to: no `Content-Encoding`, no `Transfer-Encoding`, at most one `Content-Type` and
/// a body of at most 1 MiB. The body is then read, digested together with the method, path,
/// query and `Content-Type` (see [`request_sha256`]) and passed on unchanged. A method
/// override header is refused on any request with an approval or from a delegated caller,
/// because the guard decides on the method that was actually sent.
pub async fn guard_act(
    State(guard): State<Arc<ActGuard>>,
    mut request: Request,
    next: Next,
) -> Response {
    // Only what `authenticate` collected counts; a header still on the request is dropped.
    strip_credentials(&mut request);
    let approvals = request
        .extensions_mut()
        .remove::<ApprovalHeaders>()
        .map(|approvals| approvals.0)
        .unwrap_or_default();
    let Some(principal) = request.extensions().get::<Principal>().cloned() else {
        return refuse(StatusCode::UNAUTHORIZED);
    };

    let mut digest = [0u8; 32];
    let mut approval = match approval_token(&approvals) {
        Ok(None) => Approval::Absent,
        Ok(Some(token)) => Approval::Token(token),
        Err(()) => Approval::Malformed,
    };
    let overridden = METHOD_OVERRIDE_HEADERS
        .iter()
        .any(|name| request.headers().contains_key(*name));
    let delegated = principal.act.is_some() || principal.imp_ro;
    if overridden && (delegated || !matches!(approval, Approval::Absent)) {
        approval = Approval::Unbindable;
    }
    if let Approval::Token(_) = approval {
        let content_type = bindable_content_type(request.headers());
        let (parts, body) = request.into_parts();
        let body = to_bytes(body, MAX_APPROVED_BODY_BYTES).await;
        match (&content_type, &body) {
            (Ok(content_type), Ok(body)) => {
                digest = request_sha256(&DigestedRequest {
                    method: &parts.method,
                    path: parts.uri.path(),
                    query: parts.uri.query(),
                    content_type: content_type.as_deref(),
                    body,
                });
            }
            // Encoded, ambiguous, too large or unreadable: nothing to bind the approval to.
            _ => approval = Approval::Unbindable,
        }
        request = Request::from_parts(parts, body.map(Body::from).unwrap_or_default());
    }
    let approval = match approval {
        Approval::Absent => PresentedApproval::Absent,
        Approval::Malformed => PresentedApproval::Malformed,
        Approval::Unbindable => PresentedApproval::Unbindable,
        Approval::Token(token) => PresentedApproval::Token {
            token,
            request_sha256: &digest,
        },
    };
    let verdict = guard
        .authorize(
            &principal,
            &GuardedRequest {
                method: request.method(),
                path: request.uri().path(),
                approval,
            },
        )
        .await;
    match verdict {
        Ok(()) => next.run(request).await,
        Err(denied) => denied.into_response(),
    }
}

/// Puts `router` behind [`authenticate`] and then [`guard_act`].
pub fn protect(router: Router, normalizer: Arc<AuthNormalizer>, guard: Arc<ActGuard>) -> Router {
    router
        .layer(from_fn_with_state(guard, guard_act))
        .layer(from_fn_with_state(normalizer, authenticate))
}
