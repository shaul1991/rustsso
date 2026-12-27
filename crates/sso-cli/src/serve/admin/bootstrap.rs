//! The passkey of the first operator, enrolled by whoever holds the token that
//! `rustsso bootstrap-admin` printed.
//!
//! | route | body | answers |
//! |---|---|---|
//! | `POST /admin/v1/bootstrap/start` | `token` | `challenge_id`, `options` |
//! | `POST /admin/v1/bootstrap/finish` | `token`, `challenge_id`, `credential`, `label` | `credential_id`, `label` |
//!
//! There is no session yet, so these two are outside [`super::auth::authorize`]; the exact
//! `Origin` is still asked for ([`super::auth::guard`]). The token is all that opens them:
//! without one that is unused, unexpired and of an operator who has no passkey, both answer
//! 401 `invalid_bootstrap_token` and nothing about why, which is also all a deployment that
//! was never bootstrapped, or long ago, ever answers.
//!
//! `start` does not spend the token, so a dismissed prompt can be repeated. `finish` spends
//! it, with an audit event, in one transaction before the answer of the authenticator is
//! looked at: of two at once one is refused, and an answer that does not verify costs the
//! token. Nobody is signed in: the operator does that next, with the new passkey.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::json;

use super::AdminState;
use super::auth::AdminError;
use super::me::{Answer, Members, Refusal, passkey_refusal};
use crate::bootstrap::{BootstrapError, BootstrapService};

const INVALID_TOKEN: Refusal = Refusal::Other(StatusCode::UNAUTHORIZED, "invalid_bootstrap_token");

fn refused(err: BootstrapError) -> Refusal {
    match err {
        BootstrapError::Storage(err) => err.into(),
        _ => INVALID_TOKEN,
    }
}

/// The `token` of the body. A token is 43 characters, and nothing near that is looked up.
fn token(members: &mut Members) -> Result<String, Refusal> {
    let token = members.text("token")?.ok_or(AdminError::InvalidRequest)?;
    if token.len() <= 128 && !token.contains('\0') {
        Ok(token)
    } else {
        Err(INVALID_TOKEN)
    }
}

async fn start(State(state): State<AdminState>, body: Bytes) -> Answer {
    let mut members = Members::of(&body, &["token"])?;
    let (realm, token) = (state.realm(), token(&mut members)?);
    let bootstrap = BootstrapService::new(state.inner.app_pool.clone());
    let (sub, authority) = bootstrap.check(realm, &token).await.map_err(refused)?;
    let (passkeys, name) = (&state.inner.webauthn, sub.to_string());
    let started = passkeys.start_registration(realm, sub, &authority, &name, "rustsso operator");
    let challenge = started.await.map_err(|err| passkey_refusal(&err))?;
    Ok(Json(json!({
        "challenge_id": challenge.challenge_id,
        "options": challenge.options,
    })))
}

async fn finish(State(state): State<AdminState>, body: Bytes) -> Answer {
    let mut members = Members::of(&body, &["token", "challenge_id", "credential", "label"])?;
    let (realm, token, label) = (state.realm(), token(&mut members)?, members.label()?);
    // Judged before the token is spent: a malformed request costs nothing.
    let (challenge_id, credential) = members.registration()?;
    let bootstrap = BootstrapService::new(state.inner.app_pool.clone());
    let (sub, authority) = bootstrap.redeem(realm, &token).await.map_err(refused)?;
    let passkeys = &state.inner.webauthn;
    let finished =
        passkeys.finish_registration(realm, sub, &authority, challenge_id, &credential, &label);
    let registered = finished.await.map_err(|err| passkey_refusal(&err))?;
    let label = Some(label).filter(|label| !label.is_empty());
    Ok(Json(json!({
        "credential_id": registered.credential_id,
        "label": label,
    })))
}

pub(super) fn router(state: AdminState) -> Router {
    Router::new()
        .route("/admin/v1/bootstrap/start", post(start))
        .route("/admin/v1/bootstrap/finish", post(finish))
        .with_state(state)
}
