//! `client_credentials` for non-human identities (service accounts, AI agents), authenticated
//! with `private_key_jwt` (RFC 7523 §2.2).
//!
//! The assertion is a JWT the identity signs with its own `EdDSA` or `ES256` key:
//! `iss` = `sub` = its `nhi_id`, `aud` = this realm's token endpoint and nothing else, a
//! `jti`, and an `exp` at most five minutes away. It is accepted once: its `jti` is claimed
//! in the [`JtiReplayStore`](crate::JtiReplayStore), which alone decides what a replay is.
//! The audit log records the decision and is never asked.
//!
//! The identity must be usable at the moment the token is issued, as the database sees it
//! inside the same transaction: not revoked, `expires_at` still ahead of `clock_timestamp()`,
//! and its owner an active subject (`SEC-19`). The identity and its owner are locked first;
//! the database clock is read after the locks were granted, and once more immediately before
//! the token is signed, and each time the assertion's own `exp` is held against it too. An
//! assertion or an identity that ran out while the request waited for a lock is refused.
//! Tokens are short-lived, carry `nhi_kind`, and never come with a refresh token; they stop
//! passing the online check as soon as the identity does.
//!
//! An identity whose owner is found inactive is an orphan. The lock that finds it revokes it
//! (`revoked_at`) in the transaction that then records the refusal: the revocation, its
//! `nhi.orphan.revoked` event and `nhi.token.denied` are one commit, or none of them
//! happened and nothing was answered. The same holds wherever one of its tokens is checked
//! online. Nothing clears `revoked_at`: when the owner is active again the identity and its
//! tokens stay refused, and the owner registers a new identity.

use std::collections::BTreeSet;
use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Value, json};
use sso_crypto::hash::sha256;
use sso_crypto::{CryptoError, VerificationPolicy, VerifyingKey};
use sso_domain::Scope;
use sso_storage::{AuditOutcome, RealmTx, begin_realm_tx};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::client::{RegisteredClient, load_client_by_audience};
use crate::dpop_rar::Confirmation;
use crate::error::{ErrorCode, OAuthError};
use crate::grant::TokenResponse;
use crate::mcp_oauth::requested_audience;
use crate::params::Params;
use crate::replay::{IAT_LEEWAY_SECS, MAX_ASSERTION_LIFETIME_SECS, ReplayOrFull};
use crate::state::OidcState;
use crate::store::{Audit, NhiClock, SharedNhi, audit, lock_nhi, nhi_clock};
use crate::tokens::{AccessClaims, GrantKind, TokenUse, parse_scope, scope_string};

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Longest accepted assertion. Larger ones are refused before anything is decoded.
const MAX_ASSERTION_LEN: usize = 4096;
const MAX_JTI_LEN: usize = 128;

/// Lifetime of a machine token, unless the target API's own limit is shorter.
const NHI_ACCESS_TTL_SECS: i64 = 300;

/// Where the public keys of machine identities come from. The schema keeps none, so the host
/// supplies them (from its secret manager or its own registration records).
pub trait NhiKeyResolver: Send + Sync + fmt::Debug {
    /// The keys `nhi_id` of `realm` may currently sign assertions with. An identity without
    /// keys cannot authenticate.
    fn keys(&self, realm: &str, nhi_id: Uuid) -> Vec<VerifyingKey>;
}

/// The claims of a client assertion. Never printed.
#[derive(Deserialize)]
struct AssertionClaims {
    iss: String,
    sub: String,
    aud: Value,
    exp: i64,
    #[serde(default)]
    iat: Option<i64>,
    jti: String,
}

/// An identity that proved possession of its key with an assertion whose `jti` it was the
/// first to claim.
struct Authenticated {
    nhi_id: Uuid,
    /// base64url SHA-256 over the identity and the assertion's `jti`, for the audit log.
    fingerprint: String,
    /// The assertion's `exp`, to be held against the database clock at issuance.
    exp: OffsetDateTime,
}

fn invalid_client() -> OAuthError {
    // One message for every cause: unknown identity, wrong key, replay, expiry, revocation.
    OAuthError::new(ErrorCode::InvalidClient, "client authentication failed")
}

/// The `iss` an assertion claims, read without trusting it: it only selects whose keys the
/// signature is then checked against.
fn claimed_issuer(assertion: &str) -> Option<Uuid> {
    #[derive(Deserialize)]
    struct Unverified {
        iss: String,
    }
    let payload = assertion.split('.').nth(1)?;
    let payload = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let claims: Unverified = serde_json::from_slice(&payload).ok()?;
    // Only the canonical spelling, so that `iss` names one identity in one way.
    let nhi_id = Uuid::try_parse(&claims.iss).ok()?;
    (nhi_id.as_hyphenated().to_string() == claims.iss).then_some(nhi_id)
}

/// An authenticated assertion: the first presentation of its `jti`, or a later one.
enum Presented {
    Fresh(Authenticated),
    Replayed(Authenticated),
}

async fn authenticate(
    state: &OidcState,
    realm: &str,
    params: &Params,
    now: OffsetDateTime,
) -> Result<Presented, OAuthError> {
    let resolver = state.nhi_keys().ok_or_else(invalid_client)?;
    if params.require("client_assertion_type")? != ASSERTION_TYPE {
        return Err(OAuthError::invalid_request(
            "client_assertion_type must be jwt-bearer",
        ));
    }
    let assertion = params.require("client_assertion")?;
    if assertion.len() > MAX_ASSERTION_LEN {
        return Err(invalid_client());
    }
    let nhi_id = claimed_issuer(assertion).ok_or_else(invalid_client)?;
    let issuer = nhi_id.as_hyphenated().to_string();
    if params.get("client_id").is_some_and(|id| id != issuer) {
        return Err(invalid_client());
    }

    let endpoint = state.token_endpoint(realm);
    let policy = VerificationPolicy::new(issuer.as_str(), endpoint.as_str())
        .map_err(|_| invalid_client())?;
    let mut verified = None;
    for key in resolver.keys(realm, nhi_id) {
        match key.verify::<AssertionClaims>(assertion, &policy, now) {
            Ok(claims) => {
                verified = Some(claims);
                break;
            }
            // Signed with another of the identity's keys.
            Err(CryptoError::UnknownKid) => {}
            Err(_) => return Err(invalid_client()),
        }
    }
    let claims = verified.ok_or_else(invalid_client)?;

    // The verifier accepts `aud` as one of several; here it must be the only one.
    let sole_audience = match &claims.aud {
        Value::String(audience) => *audience == endpoint,
        Value::Array(audiences) => {
            matches!(audiences.as_slice(), [Value::String(audience)] if *audience == endpoint)
        }
        _ => false,
    };
    if !sole_audience
        || claims.sub != claims.iss
        || claims.jti.is_empty()
        || claims.jti.len() > MAX_JTI_LEN
    {
        return Err(invalid_client());
    }

    // The validity window, on this process's clock: open, at most five minutes long, and
    // not issued in the future. The database clock has the last word (see `usability`).
    let at = now.unix_timestamp();
    let window_open = claims.exp > at
        && claims.exp <= at.saturating_add(MAX_ASSERTION_LIFETIME_SECS)
        && claims.iat.is_none_or(|iat| {
            iat <= at.saturating_add(IAT_LEEWAY_SECS)
                && claims.exp.saturating_sub(iat) <= MAX_ASSERTION_LIFETIME_SECS
        });
    let exp = OffsetDateTime::from_unix_timestamp(claims.exp).ok();
    let Some(exp) = exp.filter(|_| window_open) else {
        return Err(invalid_client());
    };

    let mut input = Vec::with_capacity(16 + claims.jti.len());
    input.extend_from_slice(nhi_id.as_bytes());
    input.extend_from_slice(claims.jti.as_bytes());
    let caller = Authenticated {
        nhi_id,
        fingerprint: URL_SAFE_NO_PAD.encode(sha256(&input)),
        exp,
    };
    // The one authority on replay. Claimed only now, with the signature verified: nobody
    // can spend an identity's `jti` without its key.
    // The provider is not built with keys and without a store; if it ever were, no
    // assertion would be accepted.
    let claimed = match state.jti_replays() {
        Some(store) => store.claim_jti_once(realm, &issuer, &claims.jti, exp).await,
        None => Err(ReplayOrFull::Full),
    };
    match claimed {
        Ok(()) => Ok(Presented::Fresh(caller)),
        Err(ReplayOrFull::Replayed) => Ok(Presented::Replayed(caller)),
        Err(ReplayOrFull::Full) => Err(OAuthError::new(
            ErrorCode::TemporarilyUnavailable,
            "too many client assertions are outstanding",
        )),
    }
}

/// Audits a replayed assertion of an identity of this realm.
async fn record_replay(
    state: &OidcState,
    realm: &str,
    caller: &Authenticated,
) -> Result<(), OAuthError> {
    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    if nhi_clock(&mut tx, caller.nhi_id).await?.is_none() {
        return Ok(());
    }
    let replay = Audit {
        event_type: "nhi.assertion.replayed",
        outcome: AuditOutcome::Deny,
        sub: Some(caller.nhi_id),
        auth_method: "private_key_jwt",
        ip_country: None,
        metadata: json!({"assertion": caller.fingerprint}),
    };
    audit(&mut tx, replay).await?;
    tx.commit().await?;
    Ok(())
}

/// Why no token can be issued on this reading of the database clock, if anything.
fn usability(caller: &Authenticated, nhi: &SharedNhi, clock: NhiClock) -> Option<&'static str> {
    // An orphan was revoked by the lock that found it: its owner is the reason.
    if !nhi.owner_active {
        Some("owner_inactive")
    } else if clock.revoked {
        Some("revoked")
    } else if clock.expired {
        Some("expired")
    } else if caller.exp <= clock.now {
        Some("assertion_expired")
    } else {
        None
    }
}

/// Records the decision about one assertion, with its fingerprint, and commits.
async fn conclude(
    mut tx: RealmTx,
    caller: &Authenticated,
    outcome: AuditOutcome,
    mut metadata: Value,
) -> Result<(), OAuthError> {
    metadata["assertion"] = json!(caller.fingerprint);
    let event = Audit {
        event_type: match outcome {
            AuditOutcome::Allow => "nhi.token.issued",
            _ => "nhi.token.denied",
        },
        outcome,
        sub: Some(caller.nhi_id),
        auth_method: "private_key_jwt",
        ip_country: None,
        metadata,
    };
    audit(&mut tx, event).await?;
    tx.commit().await?;
    Ok(())
}

/// What the identity asked for and may have.
struct Grant {
    target: RegisteredClient,
    scope: BTreeSet<Scope>,
}

/// The audience and scope of the request, checked against what the identity is allowed.
async fn requested_grant(
    tx: &mut RealmTx,
    params: &Params,
    nhi: &SharedNhi,
    allow_loopback: bool,
) -> Result<Result<Grant, (&'static str, OAuthError)>, OAuthError> {
    let audience = requested_audience(params, allow_loopback)?;
    let target = if nhi
        .allowed_audiences
        .iter()
        .any(|allowed| allowed == audience)
    {
        // An audience of another realm is not an API of this one, whatever the list says.
        load_client_by_audience(tx, audience).await?
    } else {
        None
    };
    let Some(target) = target else {
        let error = OAuthError::new(
            ErrorCode::InvalidTarget,
            "the audience is not allowed for this client",
        );
        return Ok(Err(("audience_not_allowed", error)));
    };
    let scope: Option<BTreeSet<Scope>> = match params.get("scope") {
        None => Some(nhi.allowed_scopes.clone()),
        Some(requested) => parse_scope(requested),
    }
    .filter(|scope| !scope.is_empty() && scope.is_subset(&nhi.allowed_scopes));
    let Some(scope) = scope else {
        let error = OAuthError::new(
            ErrorCode::InvalidScope,
            "scope exceeds what the client is allowed",
        );
        return Ok(Err(("scope_not_allowed", error)));
    };
    Ok(Ok(Grant { target, scope }))
}

pub(crate) async fn client_credentials(
    state: &OidcState,
    realm: &str,
    params: &Params,
    proven: Option<String>,
    now: OffsetDateTime,
) -> Result<TokenResponse, OAuthError> {
    let caller = match authenticate(state, realm, params, now).await? {
        Presented::Fresh(caller) => caller,
        Presented::Replayed(caller) => {
            record_replay(state, realm, &caller).await?;
            return Err(invalid_client());
        }
    };
    let mut tx = begin_realm_tx(state.pool(), realm).await?;
    // Not an identity of this realm: the keys the host returned belong to nobody here.
    let Some(nhi) = lock_nhi(&mut tx, caller.nhi_id).await? else {
        return Err(invalid_client());
    };
    if let Some(reason) = usability(&caller, &nhi, nhi.clock) {
        let metadata = json!({"reason": reason, "owner_sub": nhi.owner_sub});
        conclude(tx, &caller, AuditOutcome::Deny, metadata).await?;
        return Err(invalid_client());
    }
    let loopback = state.inner().allow_loopback_resources;
    let granted = requested_grant(&mut tx, params, &nhi, loopback);
    let Grant { target, scope } = match granted.await? {
        Ok(grant) => grant,
        Err((reason, error)) => {
            let metadata = json!({"reason": reason, "owner_sub": nhi.owner_sub});
            conclude(tx, &caller, AuditOutcome::Deny, metadata).await?;
            return Err(error);
        }
    };

    // Last statement before the token exists: the database clock again, against the
    // identity's expiry and the assertion's. The locks keep everything else as it was.
    let at_issuance = nhi_clock(&mut tx, caller.nhi_id)
        .await?
        .ok_or_else(invalid_client)?;
    if let Some(reason) = usability(&caller, &nhi, at_issuance) {
        let metadata = json!({"reason": reason, "owner_sub": nhi.owner_sub});
        conclude(tx, &caller, AuditOutcome::Deny, metadata).await?;
        return Err(invalid_client());
    }

    let ttl = NHI_ACCESS_TTL_SECS.min(target.access_ttl_secs);
    let issued_at = now.unix_timestamp();
    let jti = Uuid::now_v7();
    let claims = AccessClaims {
        iss: state.issuer(realm),
        sub: caller.nhi_id,
        aud: target.audience.as_str().to_owned(),
        exp: (now + Duration::seconds(ttl)).unix_timestamp(),
        iat: issued_at,
        nbf: issued_at,
        jti,
        client_id: caller.nhi_id.as_hyphenated().to_string(),
        scope: scope_string(&scope),
        sv: None,
        fid: None,
        token_use: TokenUse::Access,
        gty: GrantKind::ClientCredentials,
        act: None,
        imp_ro: false,
        imp_id: None,
        nhi_kind: Some(nhi.kind),
        cnf: proven.map(|jkt| Confirmation { jkt }),
    };
    let access_token = state.sign(realm, &claims)?;
    let bound = claims.cnf.is_some();
    let metadata = json!({
        "nhi_kind": nhi.kind.as_str(),
        "owner_sub": nhi.owner_sub,
        "audience": claims.aud,
        "scopes": scope.iter().map(Scope::as_str).collect::<Vec<_>>(),
        "jti": jti,
    });
    conclude(tx, &caller, AuditOutcome::Allow, metadata).await?;
    Ok(TokenResponse::access_only(
        access_token,
        None,
        ttl,
        &scope,
        bound,
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::future::Future;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};
    use sqlx::postgres::PgPoolOptions;
    use sso_crypto::{JwksKeyRing, SecretBytes, SigningAlgorithm, SigningKey, VerifyingKey};
    use sso_domain::RealmId;
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use super::{ASSERTION_TYPE, NhiKeyResolver, Presented, authenticate, claimed_issuer};
    use crate::error::ErrorCode;
    use crate::params::Params;
    use crate::{
        InMemoryJtiReplayStore, JtiClaim, JtiReplayStore, OidcConfig, OidcState, RealmKeys,
        ReplayOrFull,
    };

    const ENDPOINT: &str = "https://auth.example.com/realms/ecosystem/oauth2/token";

    #[derive(Debug, Default)]
    struct Keys(HashMap<(String, Uuid), Vec<VerifyingKey>>);

    impl NhiKeyResolver for Keys {
        fn keys(&self, realm: &str, nhi_id: Uuid) -> Vec<VerifyingKey> {
            self.0
                .get(&(realm.to_owned(), nhi_id))
                .cloned()
                .unwrap_or_default()
        }
    }

    fn realm_keys(mac: u8) -> RealmKeys {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let kid = key.kid().to_owned();
        let mut signing = JwksKeyRing::new();
        signing.stage(key).unwrap();
        signing
            .activate(&kid, OffsetDateTime::now_utc(), Duration::seconds(300))
            .unwrap();
        RealmKeys {
            signing,
            mac_key: SecretBytes::from_slice(&[mac; 32]),
            logout_signing: None,
        }
    }

    /// A machine identity of `ecosystem` with one key of `algorithm`, and a provider that
    /// knows it and remembers at most `capacity` assertions. The pool is never connected.
    fn fixture(algorithm: SigningAlgorithm, capacity: usize) -> (OidcState, Uuid, SigningKey) {
        let key = SigningKey::generate(algorithm).unwrap();
        let nhi_id = Uuid::now_v7();
        let mut keys = Keys::default();
        keys.0.insert(
            ("ecosystem".to_owned(), nhi_id),
            vec![key.verifying_key().clone()],
        );
        let replays =
            InMemoryJtiReplayStore::explicit_single_process_only(["admin", "ecosystem"], capacity);
        let config = OidcConfig {
            jti_replay_store: Some(Arc::new(replays)),
            nhi_keys: Some(Arc::new(keys)),
            ..OidcConfig::new("https://auth.example.com")
        };
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let realms = [
            (RealmId::new("admin").unwrap(), realm_keys(1)),
            (RealmId::new("ecosystem").unwrap(), realm_keys(2)),
        ];
        (OidcState::new(&config, pool, realms).unwrap(), nhi_id, key)
    }

    fn assertion_claims(nhi_id: Uuid, now: OffsetDateTime) -> Value {
        json!({
            "iss": nhi_id,
            "sub": nhi_id,
            "aud": ENDPOINT,
            "iat": now.unix_timestamp(),
            "exp": (now + Duration::seconds(60)).unix_timestamp(),
            "jti": Uuid::now_v7(),
        })
    }

    fn present(
        state: &OidcState,
        realm: &str,
        assertion: &str,
        extra: &[(&str, &str)],
    ) -> Result<Uuid, ErrorCode> {
        let mut pairs = vec![
            ("grant_type".to_owned(), "client_credentials".to_owned()),
            (
                "client_assertion_type".to_owned(),
                ASSERTION_TYPE.to_owned(),
            ),
            ("client_assertion".to_owned(), assertion.to_owned()),
        ];
        pairs.extend(
            extra
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
        );
        let params = Params::from_pairs(pairs).unwrap();
        match settled(authenticate(
            state,
            realm,
            &params,
            OffsetDateTime::now_utc(),
        )) {
            Ok(Presented::Fresh(caller)) => Ok(caller.nhi_id),
            Ok(Presented::Replayed(_)) => Err(ErrorCode::InvalidClient),
            Err(error) => Err(error.code),
        }
    }

    /// The output of a future that needs nothing to wait for: neither the in-memory replay
    /// store nor the stores of these tests ever suspend.
    fn settled<T>(future: impl Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("authentication waited for something"),
        }
    }

    /// A replay store that records what it is asked and answers what it is told.
    #[derive(Debug)]
    struct Scripted {
        answer: Result<(), ReplayOrFull>,
        asked: Mutex<Vec<(String, String, String, i64)>>,
    }

    impl JtiReplayStore for Scripted {
        fn claim_jti_once<'a>(
            &'a self,
            realm_id: &'a str,
            client_id: &'a str,
            jti: &'a str,
            expires_at: OffsetDateTime,
        ) -> JtiClaim<'a> {
            self.asked.lock().unwrap().push((
                realm_id.to_owned(),
                client_id.to_owned(),
                jti.to_owned(),
                expires_at.unix_timestamp(),
            ));
            Box::pin(std::future::ready(self.answer))
        }
    }

    /// The configured store alone decides: the provider keeps no second memory beside it.
    #[tokio::test]
    async fn the_replay_store_is_the_only_authority_on_replay() {
        let key = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let nhi_id = Uuid::now_v7();
        let provider = |answer| {
            let mut keys = Keys::default();
            keys.0.insert(
                ("ecosystem".to_owned(), nhi_id),
                vec![key.verifying_key().clone()],
            );
            let store = Arc::new(Scripted {
                answer,
                asked: Mutex::default(),
            });
            let config = OidcConfig {
                nhi_keys: Some(Arc::new(keys)),
                jti_replay_store: Some(store.clone()),
                ..OidcConfig::new("https://auth.example.com")
            };
            let pool = PgPoolOptions::new()
                .connect_lazy("postgres://unused@127.0.0.1:1/unused")
                .unwrap();
            let realms = [(RealmId::new("ecosystem").unwrap(), realm_keys(2))];
            (OidcState::new(&config, pool, realms).unwrap(), store)
        };
        let now = OffsetDateTime::now_utc();
        let claims = assertion_claims(nhi_id, now);
        let assertion = key.sign(&claims).unwrap();

        // It says "new" every time: the same assertion passes every time.
        let (state, store) = provider(Ok(()));
        for _ in 0..2 {
            assert_eq!(present(&state, "ecosystem", &assertion, &[]), Ok(nhi_id));
        }
        // Asked with the realm, the client, the `jti` and the assertion's `exp`.
        let asked = store.asked.lock().unwrap().clone();
        let expected = (
            "ecosystem".to_owned(),
            nhi_id.to_string(),
            claims["jti"].as_str().unwrap().to_owned(),
            claims["exp"].as_i64().unwrap(),
        );
        assert_eq!(asked, [expected.clone(), expected]);

        let (state, _) = provider(Err(ReplayOrFull::Replayed));
        assert_eq!(
            present(&state, "ecosystem", &assertion, &[]),
            Err(ErrorCode::InvalidClient)
        );
        let (state, _) = provider(Err(ReplayOrFull::Full));
        assert_eq!(
            present(&state, "ecosystem", &assertion, &[]),
            Err(ErrorCode::TemporarilyUnavailable)
        );
        // Nothing is claimed for an assertion that does not authenticate.
        let (state, store) = provider(Ok(()));
        let stranger = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let forged = stranger.sign(&claims).unwrap();
        assert_eq!(
            present(&state, "ecosystem", &forged, &[]),
            Err(ErrorCode::InvalidClient)
        );
        assert!(store.asked.lock().unwrap().is_empty());
    }

    fn unsigned(payload: &str) -> String {
        format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(payload))
    }

    #[tokio::test]
    async fn a_fresh_assertion_authenticates_with_either_algorithm_and_only_once() {
        for algorithm in [SigningAlgorithm::EdDsa, SigningAlgorithm::Es256] {
            let (state, nhi_id, key) = fixture(algorithm, 16);
            let now = OffsetDateTime::now_utc();
            let assertion = key.sign(&assertion_claims(nhi_id, now)).unwrap();
            assert_eq!(present(&state, "ecosystem", &assertion, &[]), Ok(nhi_id));
            // `SEC-15`: the same assertion again, at once or later, is a replay.
            for _ in 0..3 {
                assert_eq!(
                    present(&state, "ecosystem", &assertion, &[]),
                    Err(ErrorCode::InvalidClient)
                );
            }
            // A new `jti` is a new assertion.
            let next = key.sign(&assertion_claims(nhi_id, now)).unwrap();
            let id = nhi_id.to_string();
            assert_eq!(
                present(&state, "ecosystem", &next, &[("client_id", &id)]),
                Ok(nhi_id)
            );
        }
    }

    #[tokio::test]
    async fn assertions_that_do_not_fit_the_profile_are_refused() {
        let (state, nhi_id, key) = fixture(SigningAlgorithm::EdDsa, 64);
        let now = OffsetDateTime::now_utc();
        let good = assertion_claims(nhi_id, now);
        let with = |field: &str, value: Value| {
            let mut claims = good.clone();
            claims["jti"] = json!(Uuid::now_v7());
            claims[field] = value;
            claims
        };
        let without = |field: &str| {
            let mut claims = good.clone();
            claims.as_object_mut().unwrap().remove(field);
            claims
        };
        let seconds = |offset: i64| json!((now + Duration::seconds(offset)).unix_timestamp());
        let other = Uuid::now_v7();
        let bad = [
            // `aud` must be this realm's token endpoint and nothing else.
            with("aud", json!("https://auth.example.com/realms/ecosystem")),
            with(
                "aud",
                json!("https://auth.example.com/realms/admin/oauth2/token"),
            ),
            with("aud", json!([ENDPOINT, "https://other.example.com"])),
            with("aud", json!([ENDPOINT, ENDPOINT])),
            with("aud", json!([])),
            with("aud", json!(format!("{ENDPOINT}/"))),
            // `iss` and `sub` are the identity itself.
            with("sub", json!(other)),
            with("sub", json!(nhi_id.simple().to_string())),
            // Valid for at most five minutes, and not yet expired.
            with("exp", seconds(301)),
            with("exp", seconds(3600)),
            with("exp", seconds(-1)),
            with("iat", seconds(-600)),
            with("iat", seconds(30)),
            with("jti", json!("")),
            with("jti", json!("j".repeat(129))),
            with("jti", json!(7)),
            without("jti"),
            without("exp"),
            without("aud"),
            without("sub"),
        ];
        for claims in &bad {
            let assertion = key.sign(claims).unwrap();
            assert_eq!(
                present(&state, "ecosystem", &assertion, &[]),
                Err(ErrorCode::InvalidClient),
                "{claims}"
            );
        }
        // The identity's own key is what counts: another key, another identity's name on
        // it, no signature, another realm, or a `client_id` that disagrees with `iss`.
        let stranger = SigningKey::generate(SigningAlgorithm::EdDsa).unwrap();
        let forged = stranger.sign(&with("jti", json!("a"))).unwrap();
        let impostor = key
            .sign(&json!({
                "iss": other, "sub": other, "aud": ENDPOINT, "jti": "b", "exp": seconds(60),
            }))
            .unwrap();
        let none = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(with("jti", json!("c")).to_string())
        );
        let valid = key.sign(&with("jti", json!("d"))).unwrap();
        let oversized = format!("{valid}{}", "A".repeat(4096));
        for assertion in [&forged, &impostor, &none, &oversized, "", "a.b.c"] {
            let outcome = present(&state, "ecosystem", assertion, &[]);
            assert!(
                matches!(
                    outcome,
                    Err(ErrorCode::InvalidClient | ErrorCode::InvalidRequest)
                ),
                "{outcome:?}"
            );
        }
        assert_eq!(
            present(&state, "admin", &valid, &[]),
            Err(ErrorCode::InvalidClient)
        );
        let other_id = other.to_string();
        assert_eq!(
            present(&state, "ecosystem", &valid, &[("client_id", &other_id)]),
            Err(ErrorCode::InvalidClient)
        );
        // None of the refusals above used the assertion up.
        assert_eq!(present(&state, "ecosystem", &valid, &[]), Ok(nhi_id));
    }

    #[tokio::test]
    async fn the_assertion_type_is_mandatory_and_a_provider_without_keys_refuses_everyone() {
        let (state, nhi_id, key) = fixture(SigningAlgorithm::EdDsa, 16);
        let assertion = key
            .sign(&assertion_claims(nhi_id, OffsetDateTime::now_utc()))
            .unwrap();
        for pairs in [
            vec![("client_assertion", assertion.as_str())],
            vec![
                ("client_assertion", assertion.as_str()),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:saml2-bearer",
                ),
            ],
            vec![("client_assertion_type", ASSERTION_TYPE)],
        ] {
            let pairs = pairs
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            let params = Params::from_pairs(pairs).unwrap();
            let outcome = settled(authenticate(
                &state,
                "ecosystem",
                &params,
                OffsetDateTime::now_utc(),
            ));
            assert_eq!(
                outcome.err().map(|e| e.code),
                Some(ErrorCode::InvalidRequest)
            );
        }

        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let realms = [(RealmId::new("ecosystem").unwrap(), realm_keys(2))];
        let config = OidcConfig::new("https://auth.example.com");
        let keyless = OidcState::new(&config, pool, realms).unwrap();
        assert_eq!(
            present(&keyless, "ecosystem", &assertion, &[]),
            Err(ErrorCode::InvalidClient)
        );
    }

    /// A full replay store answers 503 and forgets nothing.
    #[tokio::test]
    async fn a_saturated_replay_cache_refuses_new_assertions_with_503() {
        let (state, nhi_id, key) = fixture(SigningAlgorithm::EdDsa, 2);
        let now = OffsetDateTime::now_utc();
        let sign = || key.sign(&assertion_claims(nhi_id, now)).unwrap();
        let (first, second, third) = (sign(), sign(), sign());
        assert_eq!(present(&state, "ecosystem", &first, &[]), Ok(nhi_id));
        assert_eq!(present(&state, "ecosystem", &second, &[]), Ok(nhi_id));
        assert_eq!(
            present(&state, "ecosystem", &third, &[]),
            Err(ErrorCode::TemporarilyUnavailable)
        );
        for seen in [&first, &second] {
            assert_eq!(
                present(&state, "ecosystem", seen, &[]),
                Err(ErrorCode::InvalidClient)
            );
        }
        // The other realm's cache is its own.
        let (other, other_id, other_key) = fixture(SigningAlgorithm::EdDsa, 2);
        let assertion = other_key.sign(&assertion_claims(other_id, now)).unwrap();
        assert_eq!(present(&other, "ecosystem", &assertion, &[]), Ok(other_id));
    }

    #[test]
    fn the_claimed_issuer_must_be_a_canonical_uuid() {
        let id = Uuid::now_v7();
        assert_eq!(
            claimed_issuer(&unsigned(&format!(r#"{{"iss":"{id}"}}"#))),
            Some(id)
        );
        for other in [
            format!(r#"{{"iss":"{}"}}"#, id.simple()),
            format!(r#"{{"iss":"{}"}}"#, id.to_string().to_uppercase()),
            format!(r#"{{"iss":"urn:uuid:{id}"}}"#),
            format!(r#"{{"iss":"{{{id}}}"}}"#),
            r#"{"iss":"service-a"}"#.to_owned(),
            r#"{"iss":7}"#.to_owned(),
            r#"{"sub":"x"}"#.to_owned(),
            "not json".to_owned(),
        ] {
            assert_eq!(claimed_issuer(&unsigned(&other)), None, "{other}");
        }
        for malformed in ["", "a", "a.b", "a.!!!.c"] {
            assert_eq!(claimed_issuer(malformed), None, "{malformed}");
        }
    }
}
