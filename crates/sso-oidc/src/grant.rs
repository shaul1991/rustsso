//! Token endpoint (`POST /realms/{realm}/oauth2/token`): `authorization_code` and
//! `refresh_token` grants for public clients (PKCE instead of a client secret), and the
//! dispatch to `client_credentials` (`nhi`), RFC 8693 token exchange (`exchange`) and the
//! device flow (`par_device`). A `DPoP` proof on the request binds whatever is issued.
//!
//! Every token issued here is tied to the subject's `session_version` at the time the user
//! authorized: once the stored version has moved on, pending codes and refresh tokens are
//! refused and access tokens stop passing the online check.

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::json;
use sqlx::PgConnection;
use sso_crypto::hash::verify_pkce_s256;
use sso_domain::{Audience, Scope};
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::client::{RegisteredClient, load_client, load_client_by_audience, share_client};
use crate::code::{CodeGrant, Consumed, consume};
use crate::dpop_rar::{Confirmation, unproven_key};
use crate::error::{ErrorCode, OAuthError, no_store};
use crate::exchange::{TOKEN_EXCHANGE_GRANT, exchange, region_admits, region_refused};
use crate::mcp_oauth::{granted_resource, invalid_target};
use crate::nhi::client_credentials;
use crate::par_device::{DEVICE_CODE_GRANT, redeem_device_code};
use crate::params::{FormPairs, Params};
use crate::state::OidcState;
use crate::store::{
    ActiveSubject, Audit, NewFamily, audit, insert_family, load_active_subject, lock_code_family,
    lock_family, record_code_tombstone, revoke_family, revoke_family_of_replayed_code,
    rotate_family, share_active_subject,
};
use crate::tokens::{
    AccessClaims, AuthorizationCode, Binding, GrantKind, IdClaims, RefreshContext, RefreshToken,
    TokenUse, parse_scope, scope_string,
};

/// RFC 8693 §3: the token type of everything the exchange and machine grants deal in.
pub(crate) const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

#[derive(Serialize)]
pub(crate) struct TokenResponse {
    access_token: String,
    /// RFC 8693 §2.2.1; only token exchange answers with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    issued_token_type: Option<&'static str>,
    token_type: &'static str,
    expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<String>,
    scope: String,
}

/// `DPoP` for a token bound to a key (RFC 9449 §5).
const fn token_type(bound: bool) -> &'static str {
    if bound { "DPoP" } else { "Bearer" }
}

impl TokenResponse {
    /// An access token and nothing that could renew it: the answer of the token exchange
    /// and `client_credentials` grants.
    pub(crate) fn access_only(
        access_token: String,
        issued_token_type: Option<&'static str>,
        expires_in: i64,
        scope: &BTreeSet<Scope>,
        bound: bool,
    ) -> Self {
        Self {
            access_token,
            issued_token_type,
            token_type: token_type(bound),
            expires_in,
            refresh_token: None,
            id_token: None,
            scope: scope_string(scope),
        }
    }
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

pub(crate) async fn token(
    State(state): State<OidcState>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    form: FormPairs,
) -> Response {
    match dispatch(&state, &realm, &headers, form, OffsetDateTime::now_utc()).await {
        Ok(tokens) => no_store(Json(tokens)),
        Err(error) => error.into_response(),
    }
}

async fn dispatch(
    state: &OidcState,
    realm: &str,
    headers: &HeaderMap,
    form: FormPairs,
    now: OffsetDateTime,
) -> Result<TokenResponse, OAuthError> {
    state.realm(realm)?;
    let params = Params::from_form(form)?;
    let extensions = state.inner().extensions;
    // Naming the target this way was always refused, not ignored.
    if !extensions
        && params.get("grant_type") == Some(TOKEN_EXCHANGE_GRANT)
        && params.get("resource").is_some()
    {
        return Err(OAuthError::invalid_request(
            "name the target with audience; resource is not supported",
        ));
    }
    let params = params.known_to(extensions);
    let grant_type = params.require("grant_type")?;
    // The key everything issued below is bound to, if the client proves one.
    let endpoint = state.token_endpoint(realm);
    let proven = state.proven_key(realm, headers, &endpoint, now).await?;
    match grant_type {
        "authorization_code" => redeem_code(state, realm, &params, proven.as_deref(), now).await,
        "refresh_token" => refresh(state, realm, &params, proven, now).await,
        "client_credentials" => client_credentials(state, realm, &params, proven, now).await,
        TOKEN_EXCHANGE_GRANT => exchange(state, realm, &params, proven, now).await,
        DEVICE_CODE_GRANT if extensions => {
            redeem_device_code(state, realm, &params, proven.as_deref(), now).await
        }
        _ => Err(OAuthError::new(
            ErrorCode::UnsupportedGrantType,
            "the grant type is not supported",
        )),
    }
}

async fn redeem_code(
    state: &OidcState,
    realm: &str,
    params: &Params,
    proven: Option<&str>,
    now: OffsetDateTime,
) -> Result<TokenResponse, OAuthError> {
    let code = params.require("code")?;
    let redirect_uri = params.require("redirect_uri")?;
    let code_verifier = params.require("code_verifier")?;
    let client_id = params.require("client_id")?;

    // Proof of issuance first: only a string this server issued as a code to this client in
    // this realm gets any further. Forged and garbage codes end here, before the database.
    let issuer = state.realm(realm)?;
    let binding = Binding { realm, client_id };
    let presented = AuthorizationCode::authenticate(&issuer.mac_key, binding, code)
        .ok_or(OAuthError::invalid_grant())?;

    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    let client = load_client(&mut tx, client_id)
        .await?
        .ok_or(OAuthError::invalid_client())?;

    // For its client the code is now spent, whether or not the checks below pass.
    let (grant, _redeeming) = match consume(state, realm, client_id, code, now).await? {
        Consumed::Fresh { grant, redeeming } => (grant, redeeming),
        // Presented before, and the first redemption may still be running: wait for it, so
        // that its family is either committed, and found below, or will never exist.
        Consumed::Replayed { first } => {
            drop(tx);
            first.finished().await;
            let tx = begin_realm_tx(state.pool(), realm).await?;
            revoke_replayed(tx, presented, client_id, true, now).await?;
            return Err(OAuthError::invalid_grant());
        }
        // Another instance may be redeeming the code, or still have it pending.
        Consumed::Unknown => {
            revoke_replayed(tx, presented, client_id, false, now).await?;
            return Err(OAuthError::invalid_grant());
        }
    };
    if grant.family_id == presented.family_id
        && grant.sub == presented.sub
        && grant.redirect_uri == redirect_uri
        && verify_pkce_s256(code_verifier, &grant.code_challenge)
    {
        let loopback = state.inner().allow_loopback_resources;
        granted_resource(&client, params, grant.resource.as_ref(), loopback)?;
        // RFC 9449 §10: a code asked for with a key is worth nothing without it.
        if grant.dpop_jkt.is_some() && grant.dpop_jkt.as_deref() != proven {
            return Err(unproven_key());
        }
        issue_for_code(state, realm, tx, "authorization_code", &grant, proven, now).await
    } else {
        Err(OAuthError::invalid_grant())
    }
}

/// Creates the refresh token family of a spent code (`auth_method`: which kind) and signs
/// the tokens, bound to the key `proven`. Committing is the last step.
pub(crate) async fn issue_for_code(
    state: &OidcState,
    realm: &str,
    mut tx: RealmTx,
    auth_method: &str,
    grant: &CodeGrant,
    proven: Option<&str>,
    now: OffsetDateTime,
) -> Result<TokenResponse, OAuthError> {
    lock_code_family(&mut tx, grant.family_id).await?;
    // The client may have been tightened since the code was issued: how the user signed in
    // must be good enough for the client as it is now, and stays so until the commit.
    let client = share_client(&mut tx, &grant.client_id)
        .await?
        .filter(|client| client.accepts(&grant.amr))
        .ok_or(OAuthError::invalid_grant())?;
    // So must the scope the user approved: nothing the client has lost since is issued.
    if !grant.scope.is_subset(&client.allowed_scopes) {
        let why = "the client is no longer allowed the approved scope";
        return Err(OAuthError::new(ErrorCode::InvalidScope, why));
    }
    // The subject must still be active and on the session version the code was issued under.
    // `FOR SHARE`, held until the commit: a logout of this subject (`FOR UPDATE`) either
    // went first, and the version no longer matches, or waits and then revokes the family
    // created below. There is no order in which the family survives the logout.
    let person = share_active_subject(&mut tx, grant.sub)
        .await?
        .filter(|subject| subject.session_version == grant.session_version)
        .ok_or(OAuthError::invalid_grant())?;

    let issuer = Issuer {
        state,
        realm,
        client: &client,
        now,
    };
    let grantee = Grantee {
        family_id: grant.family_id,
        sub: grant.sub,
        session_version: grant.session_version,
    };
    let resource = grant.resource.as_ref();
    let target = issuer.target(&mut tx, resource, &grant.scope, &person, grant.sub);
    let target = target.await?;
    let context = RefreshContext {
        amr: grant.amr.clone(),
        resource: resource.map(|uri| uri.as_str().to_owned()),
        jkt: proven.map(str::to_owned),
    };
    let (refresh_token, token_hash) = issuer.refresh_token(grantee, &grant.scope, &context)?;
    insert_family(
        &mut tx,
        &NewFamily {
            family_id: grant.family_id,
            sub: grant.sub,
            client_id: client.client_id.as_str(),
            token_hash: &token_hash,
            now,
            expires_at: now + state.refresh_ttl(),
        },
    )
    .await?;
    let response = TokenResponse {
        access_token: issuer.access_token(grantee, &target, proven)?,
        issued_token_type: None,
        token_type: token_type(proven.is_some()),
        expires_in: target.ttl_secs,
        refresh_token: Some(refresh_token),
        id_token: issuer.id_token(grant)?,
        scope: scope_string(&target.scope),
    };
    let mut metadata =
        json!({"client_id": client.client_id.as_str(), "family_id": grant.family_id});
    if let Some(sid) = &grant.sid {
        // Which browser session the client took part in: who is told when it ends.
        metadata["sid"] = json!(sid);
    }
    let event = Audit {
        event_type: "token.issue",
        outcome: AuditOutcome::Allow,
        sub: Some(grant.sub),
        auth_method,
        ip_country: None,
        metadata,
    };
    audit(&mut tx, event).await?;
    tx.commit().await?;
    Ok(response)
}

/// `SEC-06`: serialize an authentic replay with issuance on any instance. A local
/// replay has already waited for the only holder of the grant to finish.
async fn revoke_replayed(
    mut tx: RealmTx,
    code: AuthorizationCode,
    client_id: &str,
    remembered: bool,
    now: OffsetDateTime,
) -> Result<(), OAuthError> {
    lock_code_family(&mut tx, code.family_id).await?;
    let revoked = revoke_family_of_replayed_code(&mut tx, code, client_id, now).await?;
    if !revoked && !remembered {
        record_code_tombstone(&mut tx, code, client_id, now).await?;
    } else {
        let replay = Audit {
            event_type: "token.code_replay",
            outcome: AuditOutcome::Deny,
            sub: revoked.then_some(code.sub),
            auth_method: "authorization_code",
            ip_country: None,
            metadata: json!({
                "client_id": client_id,
                "family_id": code.family_id,
                "family_revoked": revoked,
            }),
        };
        audit(&mut tx, replay).await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn refresh(
    state: &OidcState,
    realm: &str,
    params: &Params,
    proven: Option<String>,
    now: OffsetDateTime,
) -> Result<TokenResponse, OAuthError> {
    let client_id = params.require("client_id")?;
    let binding = Binding { realm, client_id };
    let mac_key = &state.realm(realm)?.mac_key;
    // Proof of issuance first. Anything but a string this server issued, byte for byte, to
    // this client in this realm (forged, garbage after a known family id, a re-encoding of
    // a real token, another realm's or client's token) ends here and never reaches a
    // family row. What does get through is hashed as presented, the same bytes the tag was
    // checked over, so the hash comparison below cannot disagree with the tag.
    let presented = RefreshToken::authenticate(mac_key, binding, params.require("refresh_token")?)
        .ok_or(OAuthError::invalid_grant())?;

    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    // Held until the commit: a client that is being tightened either already is, or waits.
    let client = share_client(&mut tx, client_id)
        .await?
        .ok_or(OAuthError::invalid_client())?;
    let issuer = Issuer {
        state,
        realm,
        client: &client,
        now,
    };
    let grantee = Grantee {
        family_id: presented.family_id,
        sub: presented.sub,
        session_version: presented.session_version,
    };

    // The successor keeps the originally granted scope, even if this request narrows it.
    // So do the sign-in, the resource and the key; a first proof binds an unbound token.
    let context = RefreshContext {
        jkt: proven.clone().or(presented.context.jkt.clone()),
        ..presented.context.clone()
    };
    let (refresh_token, next_hash) = issuer.refresh_token(grantee, &presented.scope, &context)?;
    if !rotate_family(&mut tx, &presented, client_id, &next_hash, now).await? {
        revoke_if_reused(&mut tx, &presented, client_id, now).await?;
        tx.commit().await?;
        return Err(OAuthError::invalid_grant());
    }

    // Returning early below drops the transaction, which undoes the rotation.
    if presented.context.jkt.is_some() && presented.context.jkt != proven {
        return Err(unproven_key());
    }
    // How the user signed in must be good enough for the client as it is now.
    if !client.accepts(&presented.context.amr) {
        return Err(OAuthError::invalid_grant());
    }
    let person = load_active_subject(&mut tx, presented.sub)
        .await?
        .filter(|subject| subject.session_version == presented.session_version)
        .ok_or(OAuthError::invalid_grant())?;
    let scope: BTreeSet<Scope> = match params.get("scope") {
        None => presented.scope,
        Some(requested) => parse_scope(requested)
            .filter(|requested| !requested.is_empty() && requested.is_subset(&presented.scope))
            .ok_or(OAuthError::new(
                ErrorCode::InvalidScope,
                "scope exceeds the original grant",
            ))?,
    };
    // The client's registration may have shrunk since the grant.
    let scope: BTreeSet<Scope> = scope
        .intersection(&client.allowed_scopes)
        .cloned()
        .collect();

    let bound = (presented.context.resource.map(Audience::new).transpose())
        .map_err(|_| OAuthError::server_error())?;
    let loopback = state.inner().allow_loopback_resources;
    let resource = granted_resource(&client, params, bound.as_ref(), loopback)?;
    let target = issuer.target(&mut tx, resource.as_ref(), &scope, &person, grantee.sub);
    let target = target.await?;

    let response = TokenResponse {
        access_token: issuer.access_token(grantee, &target, proven.as_deref())?,
        issued_token_type: None,
        token_type: token_type(proven.is_some()),
        expires_in: target.ttl_secs,
        refresh_token: Some(refresh_token),
        id_token: None,
        scope: scope_string(&target.scope),
    };
    let event = Audit {
        event_type: "token.refresh",
        outcome: AuditOutcome::Allow,
        sub: Some(grantee.sub),
        auth_method: "refresh_token",
        ip_country: None,
        metadata: json!({"client_id": client_id, "family_id": grantee.family_id}),
    };
    audit(&mut tx, event).await?;
    tx.commit().await?;
    Ok(response)
}

/// `SEC-07`: `presented` is authentic, so this server did issue it for this family, and it
/// is not the family's current token: it was rotated away and is being replayed. The family
/// is revoked.
///
/// The row is locked first, so this decision is made on the state a concurrent rotation
/// left behind, not on a snapshot from before it.
async fn revoke_if_reused(
    conn: &mut PgConnection,
    presented: &RefreshToken,
    client_id: &str,
    now: OffsetDateTime,
) -> Result<(), OAuthError> {
    let Some(family) = lock_family(conn, presented.family_id).await? else {
        return Ok(());
    };
    // Current token of an expired family: nothing was reused.
    if family.revoked
        || family.sub != presented.sub
        || family.client_id != client_id
        || family.current == presented.hash
    {
        return Ok(());
    }
    revoke_family(conn, presented.family_id, "refresh_token_reuse", now).await?;
    let reuse = Audit {
        event_type: "token.refresh.reuse_detected",
        outcome: AuditOutcome::Deny,
        sub: Some(family.sub),
        auth_method: "refresh_token",
        ip_country: None,
        metadata: json!({"client_id": client_id, "family_id": presented.family_id}),
    };
    audit(conn, reuse).await
}

/// What every token of one sign-in is tied to.
#[derive(Debug, Clone, Copy)]
struct Grantee {
    family_id: Uuid,
    sub: Uuid,
    session_version: i64,
}

/// Signs tokens of one realm for one client.
struct Issuer<'a> {
    state: &'a OidcState,
    realm: &'a str,
    client: &'a RegisteredClient,
    now: OffsetDateTime,
}

/// The API an access token is for, and what it may do there.
struct Target {
    audience: String,
    scope: BTreeSet<Scope>,
    ttl_secs: i64,
}

impl Issuer<'_> {
    fn expiry(&self, ttl_secs: i64) -> i64 {
        (self.now + Duration::seconds(ttl_secs)).unix_timestamp()
    }

    /// The client's own API, or the one `resource` names. For another API the rules are
    /// those of a token exchange to it: the client's allow-list, the scopes and token
    /// lifetime of that API, and its region policy, all as they are now.
    async fn target(
        &self,
        tx: &mut RealmTx,
        resource: Option<&Audience>,
        scope: &BTreeSet<Scope>,
        person: &ActiveSubject,
        sub: Uuid,
    ) -> Result<Target, OAuthError> {
        let Some(resource) = resource.filter(|uri| **uri != self.client.audience) else {
            return Ok(Target {
                audience: self.client.audience.as_str().to_owned(),
                scope: scope.clone(),
                ttl_secs: self.client.access_ttl_secs,
            });
        };
        if !self.client.may_target(resource) {
            return Err(invalid_target());
        }
        let api = load_client_by_audience(tx, resource.as_str())
            .await?
            .ok_or_else(invalid_target)?;
        if !region_admits(tx, &api, person, sub, self.now).await? {
            return Err(region_refused());
        }
        let scope: BTreeSet<Scope> = scope.intersection(&api.allowed_scopes).cloned().collect();
        if scope.is_empty() {
            return Err(OAuthError::new(
                ErrorCode::InvalidScope,
                "the resource allows none of the granted scope",
            ));
        }
        Ok(Target {
            audience: resource.as_str().to_owned(),
            scope,
            ttl_secs: self.client.access_ttl_secs.min(api.access_ttl_secs),
        })
    }

    fn refresh_token(
        &self,
        grantee: Grantee,
        scope: &BTreeSet<Scope>,
        context: &RefreshContext,
    ) -> Result<(String, sso_crypto::hash::TokenHash), OAuthError> {
        let binding = Binding {
            realm: self.realm,
            client_id: self.client.client_id.as_str(),
        };
        RefreshToken::mint(
            &self.state.realm(self.realm)?.mac_key,
            binding,
            grantee.family_id,
            grantee.sub,
            grantee.session_version,
            scope,
            context,
        )
    }

    fn access_token(
        &self,
        grantee: Grantee,
        target: &Target,
        proven: Option<&str>,
    ) -> Result<String, OAuthError> {
        let issued_at = self.now.unix_timestamp();
        let claims = AccessClaims {
            iss: self.state.issuer(self.realm),
            sub: grantee.sub,
            aud: target.audience.clone(),
            exp: self.expiry(target.ttl_secs),
            iat: issued_at,
            nbf: issued_at,
            jti: Uuid::now_v7(),
            client_id: self.client.client_id.as_str().to_owned(),
            scope: scope_string(&target.scope),
            sv: Some(grantee.session_version),
            fid: Some(grantee.family_id),
            token_use: TokenUse::Access,
            gty: GrantKind::Session,
            act: None,
            imp_ro: false,
            imp_id: None,
            nhi_kind: None,
            cnf: proven.map(|jkt| Confirmation {
                jkt: jkt.to_owned(),
            }),
        };
        self.state.sign(self.realm, &claims)
    }

    /// An ID token, if the grant includes the `openid` scope.
    fn id_token(&self, grant: &CodeGrant) -> Result<Option<String>, OAuthError> {
        if !grant.scope.iter().any(|scope| scope.as_str() == "openid") {
            return Ok(None);
        }
        let claims = IdClaims {
            iss: self.state.issuer(self.realm),
            sub: grant.sub,
            aud: self.client.client_id.as_str().to_owned(),
            exp: self.expiry(self.client.access_ttl_secs),
            iat: self.now.unix_timestamp(),
            auth_time: grant.auth_time.unix_timestamp(),
            nonce: grant.nonce.clone(),
            acr: grant.acr.clone(),
            amr: grant.amr.clone(),
            sid: grant.sid.clone(),
            locale: grant.locale.clone(),
            token_use: TokenUse::Id,
        };
        self.state.sign(self.realm, &claims).map(Some)
    }
}
