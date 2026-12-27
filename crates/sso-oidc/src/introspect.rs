//! Token introspection (RFC 7662) and revocation (RFC 7009).
//!
//! Introspection is for authenticated callers only (RFC 7662 §2.1). The host authenticates
//! the caller and passes it in as an [`IntrospectCaller`] request extension; no request
//! parameter can stand in for it. A caller learns about a token only if it owns it: a
//! resource server by the token's audience, a client by having been issued the token. Every
//! other case is the same `{"active": false}`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde_json::{Value, json};
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use time::OffsetDateTime;

use crate::client::load_client;
use crate::error::{ErrorCode, OAuthError, no_store};
use crate::params::{FormPairs, Params};
use crate::state::{IntrospectCaller, IntrospectCallerKind, OidcState};
use crate::store::{
    Audit, access_token_is_live, audit, live_family, load_active_subject, revoke_family_by_token,
};
use crate::tokens::{Binding, RefreshToken, scope_string};

pub(crate) async fn introspect(
    State(state): State<OidcState>,
    Path(realm): Path<String>,
    caller: Option<Extension<IntrospectCaller>>,
    form: FormPairs,
) -> Response {
    let caller = caller.map(|Extension(caller)| caller);
    match inspect(&state, &realm, caller, form, OffsetDateTime::now_utc()).await {
        Ok(answer) => no_store(Json(answer)),
        Err(error) => error.into_response(),
    }
}

async fn inspect(
    state: &OidcState,
    realm: &str,
    caller: Option<IntrospectCaller>,
    form: FormPairs,
    now: OffsetDateTime,
) -> Result<Value, OAuthError> {
    state.realm(realm)?;
    // Fail closed: no authenticated caller, no answer, before the body is even looked at.
    let caller = caller.ok_or(OAuthError::new(
        ErrorCode::InvalidClient,
        "introspection requires an authenticated caller",
    ))?;
    if caller.realm.as_str() != realm {
        return Err(OAuthError::new(
            ErrorCode::Forbidden,
            "the caller is not authorized for this realm",
        ));
    }
    let params = Params::from_form(form)?;
    let token = params.require("token")?;
    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    let inactive = json!({"active": false});

    // The audience whose access tokens the caller may see, and, for a client, the client id
    // those access tokens and any refresh token must have been issued to.
    let (audience, client_id) = match &caller.kind {
        IntrospectCallerKind::ResourceServer { audience } => (audience.clone(), None),
        IntrospectCallerKind::Client { client_id } => {
            let Some(client) = load_client(&mut tx, client_id.as_str()).await? else {
                return Ok(inactive);
            };
            (client.audience, Some(client_id.as_str()))
        }
    };

    if let Ok(claims) = state.verify_access_token(realm, audience.as_str(), token, now) {
        // A client owns the access tokens issued to it, not every token for its audience:
        // the audience may be shared with, or have belonged to, another client.
        let owned = client_id.is_none_or(|client_id| claims.client_id == client_id);
        if !owned {
            return Ok(inactive);
        }
        if !access_token_is_live(&mut tx, &claims, now).await? {
            // What the check revoked (`SEC-19`) is committed before the answer is given.
            tx.commit().await?;
            return Ok(inactive);
        }
        let mut answer = json!({
            "active": true,
            "token_type": if claims.cnf.is_some() { "DPoP" } else { "Bearer" },
            "iss": claims.iss,
            "sub": claims.sub,
            "aud": claims.aud,
            "client_id": claims.client_id,
            "scope": claims.scope,
            "exp": claims.exp,
            "iat": claims.iat,
            "jti": claims.jti,
        });
        if let Some(cnf) = &claims.cnf {
            answer["cnf"] = json!(cnf);
        }
        // Who is really calling, for a resource server that decides on it (`SEC-10`).
        if let Some(act) = &claims.act {
            answer["act"] = json!(act);
        }
        if claims.imp_ro {
            answer["imp_ro"] = json!(true);
        }
        if let Some(nhi_kind) = claims.nhi_kind {
            answer["nhi_kind"] = json!(nhi_kind);
        }
        return Ok(answer);
    }
    match client_id {
        Some(client_id) => {
            let answer =
                inspect_refresh_token(state, realm, &mut tx, client_id, token, now).await?;
            Ok(answer.unwrap_or(inactive))
        }
        None => Ok(inactive),
    }
}

/// The introspection answer for a live refresh token issued to `client_id`.
async fn inspect_refresh_token(
    state: &OidcState,
    realm: &str,
    tx: &mut RealmTx,
    client_id: &str,
    token: &str,
    now: OffsetDateTime,
) -> Result<Option<Value>, OAuthError> {
    let mac_key = &state.realm(realm)?.mac_key;
    let binding = Binding { realm, client_id };
    let Some(presented) = RefreshToken::authenticate(mac_key, binding, token) else {
        return Ok(None);
    };
    let Some(expires_at) = live_family(tx, &presented, client_id, now).await? else {
        return Ok(None);
    };
    let on_current_session = load_active_subject(tx, presented.sub)
        .await?
        .is_some_and(|subject| subject.session_version == presented.session_version);
    if !on_current_session {
        return Ok(None);
    }
    Ok(Some(json!({
        "active": true,
        "token_type": "refresh_token",
        "iss": state.issuer(realm),
        "sub": presented.sub,
        "client_id": client_id,
        "scope": scope_string(&presented.scope),
        "exp": expires_at.unix_timestamp(),
    })))
}

pub(crate) async fn revoke(
    State(state): State<OidcState>,
    Path(realm): Path<String>,
    form: FormPairs,
) -> Response {
    match revoke_token(&state, &realm, form, OffsetDateTime::now_utc()).await {
        Ok(()) => no_store(StatusCode::OK),
        Err(error) => error.into_response(),
    }
}

/// Revokes the family of a refresh token, which also ends its access tokens. The caller is
/// a public client: it proves itself by presenting a token this server issued to it (current
/// or previous generation). Anything else (an access token, a forged, unknown or foreign
/// token) is answered with the same 200 and changes nothing.
async fn revoke_token(
    state: &OidcState,
    realm: &str,
    form: FormPairs,
    now: OffsetDateTime,
) -> Result<(), OAuthError> {
    let mac_key = &state.realm(realm)?.mac_key;
    let params = Params::from_form(form)?;
    let token = params.require("token")?;
    let client_id = params.require("client_id")?;
    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    load_client(&mut tx, client_id)
        .await?
        .ok_or(OAuthError::invalid_client())?;

    let binding = Binding { realm, client_id };
    let Some(presented) = RefreshToken::authenticate(mac_key, binding, token) else {
        return Ok(());
    };
    let revoked = revoke_family_by_token(&mut tx, &presented, client_id, now).await?;
    if let Some(sub) = revoked {
        let event = Audit {
            event_type: "token.revoke",
            outcome: AuditOutcome::Allow,
            sub: Some(sub),
            auth_method: "refresh_token",
            ip_country: None,
            metadata: json!({"client_id": client_id, "family_id": presented.family_id}),
        };
        audit(&mut tx, event).await?;
    }
    tx.commit().await?;
    Ok(())
}
