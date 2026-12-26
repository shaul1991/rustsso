//! B2B identity-provider broker (`SEC-22`): external ID token or SAML response in, local
//! subject out.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;
use sso_crypto::hash::constant_time_eq;
use sso_crypto::{CryptoError, VerificationPolicy, VerifyingKey};
use sso_domain::CountryCode;
use sso_storage::{AuditOutcome, RealmTx, begin_tenant_tx};
use time::OffsetDateTime;
use uuid::Uuid;

pub(crate) mod external;
pub(crate) mod ssrf;

use crate::Error;
use crate::keyed::KeyedHasher;
use crate::replay::AssertionReplayStore;
use crate::saml::{SamlResponseValidator, SamlSignatureVerifier, SamlSpConfig};
use crate::store::{Audit, advisory_lock, audit, lock_subject};
use crate::trust::{FederatedKeyResolver, IdpTrustContext};

const MAX_PROVIDER_SUB_LEN: usize = 255;
const MAX_EMAIL_LEN: usize = 254;
/// SAML attribute names read as the user's e-mail address, in order of preference.
pub(crate) const SAML_EMAIL_ATTRIBUTES: [&str; 3] = [
    "email",
    "urn:oid:0.9.2342.19200300.100.1.3",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
];

/// Protocol of a federated identity provider (`federated_idps.protocol`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdpProtocol {
    /// OpenID Connect.
    Oidc,
    /// SAML 2.0.
    Saml2,
}

/// One row of `federated_idps`: an external identity provider bound to one tenant.
///
/// `config_json` members read here:
/// - `client_id` (OIDC): this server's client id at the identity provider, the required `aud`;
/// - `trusted_additional_audiences` (OIDC): other audiences an ID token may name next to
///   `client_id`. Empty or absent, which is the default, allows none;
/// - `allowed_domains`: e-mail domains the identity provider may assert. Empty or absent allows none;
/// - `jit_country`: ISO 3166-1 alpha-2 `declared_country` of subjects created at first login;
/// - `enable_saml`, `sp_entity_id`, `acs_url`, `clock_skew_secs` (SAML);
/// - `key_pins`: fingerprints of the keys this provider signs with ([`crate::KeyPin`]).
///   Required and never empty.
///
/// A value of this type is only ever built by [`FederationBroker`] from the stored row.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FederatedIdp {
    /// `federated_idps.fed_id`.
    pub fed_id: String,
    /// The tenant every login through this identity provider is bound to.
    pub tenant_id: Uuid,
    /// OIDC or SAML.
    pub protocol: IdpProtocol,
    /// The OIDC issuer, or the SAML identity provider entity id.
    pub issuer_url: String,
    /// The audience external ID tokens must be issued for.
    pub client_id: Option<String>,
    /// Audiences an ID token may carry in addition to `client_id`.
    pub trusted_additional_audiences: BTreeSet<String>,
    /// Lower-case e-mail domains this identity provider may sign users in for.
    pub allowed_domains: BTreeSet<String>,
    /// `declared_country` given to a subject created at first login.
    pub jit_country: CountryCode,
    /// The SAML service-provider settings, present only for a SAML identity provider.
    pub saml: Option<SamlSpConfig>,
    /// The row's identity and pinned keys: what every signature is verified against.
    pub trust: IdpTrustContext,
}

impl FederatedIdp {
    /// Builds the configuration from a `federated_idps` row.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] if the row is not usable. A broken configuration never
    /// degrades to a permissive one.
    pub(crate) fn from_row(
        realm: &str,
        fed_id: String,
        tenant_id: Uuid,
        protocol: &str,
        issuer_url: String,
        config: &Value,
    ) -> Result<Self, Error> {
        let protocol = match protocol {
            "oidc" => IdpProtocol::Oidc,
            "saml2" => IdpProtocol::Saml2,
            _ => return Err(Error::InvalidConfig("unknown IdP protocol")),
        };
        // The provider name must fit `identities.provider` and split unambiguously.
        if fed_id.is_empty() || fed_id.contains(':') {
            return Err(Error::InvalidConfig("fed_id"));
        }
        let text = |key: &str| config.get(key).and_then(Value::as_str).map(str::to_owned);

        let allowed_domains = match config.get("allowed_domains") {
            None => BTreeSet::new(),
            Some(Value::Array(domains)) => domains
                .iter()
                .map(|domain| match domain.as_str() {
                    Some(domain) if is_domain(domain) => Ok(domain.to_ascii_lowercase()),
                    _ => Err(Error::InvalidConfig("allowed_domains")),
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(Error::InvalidConfig("allowed_domains")),
        };
        let jit_country = text("jit_country")
            .and_then(|country| CountryCode::new(country).ok())
            .ok_or(Error::InvalidConfig("jit_country"))?;

        let trusted_additional_audiences = match config.get("trusted_additional_audiences") {
            None => BTreeSet::new(),
            Some(Value::Array(audiences)) => audiences
                .iter()
                .map(|audience| match audience.as_str() {
                    Some(audience) if !audience.is_empty() => Ok(audience.to_owned()),
                    _ => Err(Error::InvalidConfig("trusted_additional_audiences")),
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(Error::InvalidConfig("trusted_additional_audiences")),
        };

        let trust = IdpTrustContext::from_row(realm, tenant_id, &fed_id, &issuer_url, config)?;

        let (client_id, saml) = match protocol {
            IdpProtocol::Oidc => {
                let client_id = text("client_id")
                    .filter(|id| !id.is_empty())
                    .ok_or(Error::InvalidConfig("client_id"))?;
                (Some(client_id), None)
            }
            IdpProtocol::Saml2 => {
                let skew = match config.get("clock_skew_secs") {
                    None => 0,
                    Some(skew) => skew
                        .as_u64()
                        .and_then(|skew| u32::try_from(skew).ok())
                        .ok_or(Error::InvalidConfig("clock_skew_secs"))?,
                };
                let saml = SamlSpConfig {
                    enable_saml: config.get("enable_saml") == Some(&Value::Bool(true)),
                    sp_entity_id: text("sp_entity_id")
                        .ok_or(Error::InvalidConfig("sp_entity_id"))?,
                    acs_url: text("acs_url").ok_or(Error::InvalidConfig("acs_url"))?,
                    clock_skew_secs: skew,
                };
                (None, Some(saml))
            }
        };
        Ok(Self {
            fed_id,
            tenant_id,
            protocol,
            issuer_url,
            client_id,
            trusted_additional_audiences,
            allowed_domains,
            jit_country,
            saml,
            trust,
        })
    }

    /// `identities.provider` of identities asserted by this identity provider.
    fn provider(&self) -> String {
        match self.protocol {
            IdpProtocol::Oidc => format!("b2b_oidc:{}", self.fed_id),
            IdpProtocol::Saml2 => format!("b2b_saml:{}", self.fed_id),
        }
    }
}

/// The local account a federated login resolved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FederatedLogin {
    /// The internal subject id. Never sent to the external identity provider.
    pub sub: Uuid,
    /// The subject's current `session_version`, to mint the session under.
    pub session_version: i64,
    /// The tenant the login is bound to.
    pub tenant_id: Uuid,
    /// Whether this login created the subject.
    pub newly_provisioned: bool,
}

/// What an external identity provider asserted, after its token or response was verified.
struct AssertedIdentity {
    provider_sub: String,
    email: String,
    email_verified: bool,
}

/// Maps identities asserted by a tenant's external identity provider to local subjects.
///
/// The key of a federated identity is `(provider, provider_sub)` and nothing else. An e-mail
/// address never links two accounts: if any other login method of the realm already uses the
/// asserted address, the login is refused with [`Error::MergeRefused`], which does not say
/// whose account that is.
///
/// The broker is the only place a login's identity provider comes from: every login names a
/// tenant and a `fed_id`, and the broker reads that tenant's row under row-level security.
/// Callers cannot hand it a configuration, a SAML validator or a verification key of their
/// own: the keys a signature may be made with are the ones pinned in that row
/// ([`IdpTrustContext`]), whatever issuer string another provider shares with it.
#[derive(Clone)]
pub struct FederationBroker {
    pool: PgPool,
    email_hasher: Arc<KeyedHasher>,
    oidc_keys: Option<Arc<dyn FederatedKeyResolver>>,
    saml_verifier: Option<Arc<dyn SamlSignatureVerifier>>,
    replay: Arc<AssertionReplayStore>,
}

impl std::fmt::Debug for FederationBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederationBroker")
            .field("email_hasher", &self.email_hasher)
            .field("has_oidc_key_resolver", &self.oidc_keys.is_some())
            .field("has_saml_signature_verifier", &self.saml_verifier.is_some())
            .finish_non_exhaustive()
    }
}

impl FederationBroker {
    /// `pool` must be connected as the application role. `email_hasher` keys the
    /// `identities.email_hash` lookup value; it must be the same for every writer of that
    /// column in a deployment.
    #[must_use]
    pub fn new(pool: PgPool, email_hasher: KeyedHasher) -> Self {
        Self {
            pool,
            email_hasher: Arc::new(email_hasher),
            oidc_keys: None,
            saml_verifier: None,
            replay: Arc::new(AssertionReplayStore::default()),
        }
    }

    /// Sets the source of OIDC signing keys. Without one every ID token is refused. Its
    /// answers are filtered by the pins of the registered provider, see
    /// [`FederatedKeyResolver`].
    #[must_use]
    pub fn with_oidc_key_resolver(mut self, resolver: Arc<dyn FederatedKeyResolver>) -> Self {
        self.oidc_keys = Some(resolver);
        self
    }

    /// Sets the XML signature port for SAML logins. Without one every SAML response is
    /// refused.
    #[must_use]
    pub fn with_saml_signature_verifier(
        mut self,
        verifier: Arc<dyn SamlSignatureVerifier>,
    ) -> Self {
        self.saml_verifier = Some(verifier);
        self
    }

    /// Loads the identity provider `fed_id` of `tenant_id`. Row-level security hides the
    /// providers of every other tenant.
    ///
    /// # Errors
    /// [`Error::IdpNotFound`] if the tenant has no such provider; [`Error::InvalidConfig`]
    /// if its stored configuration is malformed.
    pub async fn load_idp(
        &self,
        realm: &str,
        tenant_id: Uuid,
        fed_id: &str,
    ) -> Result<FederatedIdp, Error> {
        let mut tx = begin_tenant_tx(&self.pool, realm, tenant_id).await?;
        let row: Option<(String, String, Value)> = sqlx::query_as(
            "SELECT protocol, issuer_url, config_json FROM federated_idps \
             WHERE realm_id = app_realm_id() AND tenant_id = app_tenant_id() AND fed_id = $1",
        )
        .bind(fed_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.rollback().await?;
        let (protocol, issuer_url, config) = row.ok_or(Error::IdpNotFound)?;
        FederatedIdp::from_row(
            realm,
            fed_id.to_owned(),
            tenant_id,
            &protocol,
            issuer_url,
            &config,
        )
    }

    /// Signs a user in with an ID token of the OIDC provider `fed_id` of `tenant_id`.
    ///
    /// The token must be signed with a key pinned in the provider's row: the key source
    /// ([`FederatedKeyResolver`]) is asked for this provider's keys and only those whose
    /// fingerprint is in the row's `key_pins` are used. The token goes through the strict
    /// verifier of `sso-crypto` (`EdDSA` / `ES256` only, `kid` required, exact `iss`, `aud`
    /// naming the client id, `exp`), and on top of that:
    ///
    /// - `aud` must be the client id alone. Further audiences are accepted only if every one
    ///   of them is in the provider's `trusted_additional_audiences` (empty by default)
    ///   **and** `azp` is the client id;
    /// - `azp`, if present, must be the client id;
    /// - `nbf`, the `nonce` of this login (`expected_nonce`, compared in constant time) and
    ///   a `sub` are required;
    /// - the e-mail address must be in one of the provider's `allowed_domains`.
    ///
    /// # Errors
    /// [`Error::IdpNotFound`] if the tenant has no such provider or is not active,
    /// [`Error::IdTokenRejected`], [`Error::EmailDomainNotAllowed`], [`Error::MergeRefused`],
    /// [`Error::AccountNotActive`], or [`Error::TenantAccessRevoked`] if the tenant removed
    /// the user.
    pub async fn login_oidc(
        &self,
        realm: &str,
        tenant_id: Uuid,
        fed_id: &str,
        id_token: &str,
        expected_nonce: &str,
        now: OffsetDateTime,
    ) -> Result<FederatedLogin, Error> {
        let idp = self.load_idp(realm, tenant_id, fed_id).await?;
        let keys = self.trusted_oidc_keys(&idp);
        let asserted = match verify_id_token(&idp, &keys, id_token, expected_nonce, now) {
            Ok(asserted) => asserted,
            Err(refusal) => return Err(self.refused(realm, &idp, refusal).await),
        };
        self.resolve(realm, &idp, asserted).await
    }

    /// Signs a user in with a SAML response of the SAML provider `fed_id` of `tenant_id`.
    ///
    /// The validator is built here, from that provider's stored row and from nothing else:
    /// the row must be a SAML provider of this tenant with `enable_saml` set, and its issuer,
    /// service-provider entity id and assertion consumer URL are the expected `Issuer`,
    /// `Audience` and `Destination` / `Recipient`. A provider that did not opt in, or one of
    /// another tenant, never gets as far as parsing the response. The e-mail attribute must
    /// be in one of the provider's `allowed_domains`.
    ///
    /// # Errors
    /// [`Error::IdpNotFound`], [`Error::SamlDisabled`], [`Error::SamlXxeRejected`],
    /// [`Error::SamlMalformed`], [`Error::SamlSignatureUnverified`],
    /// [`Error::SamlAssertionRejected`], [`Error::SamlReplay`],
    /// [`Error::ReplayStoreSaturated`], and those of [`Self::login_oidc`] after verification.
    pub async fn login_saml(
        &self,
        realm: &str,
        tenant_id: Uuid,
        fed_id: &str,
        saml_response: &str,
        expected_in_response_to: &str,
        now: OffsetDateTime,
    ) -> Result<FederatedLogin, Error> {
        let idp = self.load_idp(realm, tenant_id, fed_id).await?;
        let asserted = self
            .saml_validator(&idp)
            .and_then(|validator| {
                validator.validate(realm, saml_response, expected_in_response_to, now)
            })
            .and_then(|assertion| {
                let email = SAML_EMAIL_ATTRIBUTES
                    .iter()
                    .find_map(|name| assertion.attributes.get(*name)?.first())
                    .ok_or(Error::SamlAssertionRejected("e-mail attribute"))?;
                Ok(AssertedIdentity {
                    email: allowed_email(&idp, email)?,
                    provider_sub: assertion.name_id,
                    // The tenant's own IdP is authoritative for its whitelisted domains.
                    email_verified: true,
                })
            });
        match asserted {
            Ok(asserted) => self.resolve(realm, &idp, asserted).await,
            Err(refusal) => Err(self.refused(realm, &idp, refusal).await),
        }
    }

    /// The keys ID tokens of `idp` may be signed with: of what the key source offers for
    /// this very provider, only the keys pinned in its row.
    fn trusted_oidc_keys(&self, idp: &FederatedIdp) -> Vec<VerifyingKey> {
        let candidates = self
            .oidc_keys
            .as_deref()
            .map(|resolver| resolver.oidc_keys(&idp.trust))
            .unwrap_or_default();
        idp.trust.trusted(candidates)
    }

    /// The validator for `idp`, which must be a SAML provider that opted in.
    fn saml_validator(&self, idp: &FederatedIdp) -> Result<SamlResponseValidator, Error> {
        let (IdpProtocol::Saml2, Some(config)) = (idp.protocol, idp.saml.as_ref()) else {
            return Err(Error::SamlDisabled);
        };
        if !config.enable_saml {
            return Err(Error::SamlDisabled);
        }
        SamlResponseValidator::new(
            config.clone(),
            idp.trust.clone(),
            self.saml_verifier.clone(),
            Arc::clone(&self.replay),
        )
    }

    /// Records a refused login and returns the error to report: `refusal`, or the storage
    /// failure if the audit event could not be written.
    async fn refused(&self, realm: &str, idp: &FederatedIdp, refusal: Error) -> Error {
        let recorded = async {
            let mut tx = begin_tenant_tx(&self.pool, realm, idp.tenant_id).await?;
            login_audit(&mut tx, idp, None, AuditOutcome::Deny, &refusal).await?;
            tx.commit().await?;
            Ok::<(), Error>(())
        };
        match recorded.await {
            Ok(()) => refusal,
            Err(err) => err,
        }
    }

    async fn resolve(
        &self,
        realm: &str,
        idp: &FederatedIdp,
        asserted: AssertedIdentity,
    ) -> Result<FederatedLogin, Error> {
        let provider = idp.provider();
        let email_hash =
            self.email_hasher
                .digest(&[b"email", realm.as_bytes(), asserted.email.as_bytes()]);

        let mut tx = begin_tenant_tx(&self.pool, realm, idp.tenant_id).await?;
        let home_region: Option<String> = sqlx::query_scalar(
            "SELECT home_region FROM tenants \
             WHERE realm_id = app_realm_id() AND tenant_id = app_tenant_id() \
               AND status = 'active'",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(home_region) = home_region else {
            return Err(Error::IdpNotFound);
        };

        // Serialises concurrent first logins of one external identity.
        advisory_lock(
            &mut tx,
            &format!(
                "rustsso:fed:identity:{realm}:{provider}:{}",
                asserted.provider_sub
            ),
        )
        .await?;
        let known: Option<Uuid> = sqlx::query_scalar(
            "SELECT sub FROM identities \
             WHERE realm_id = app_realm_id() AND provider = $1 AND provider_sub = $2",
        )
        .bind(&provider)
        .bind(&asserted.provider_sub)
        .fetch_optional(&mut *tx)
        .await?;

        let outcome = if let Some(sub) = known {
            match lock_subject(&mut tx, sub).await? {
                Some((status, session_version)) if status == "active" => {
                    // Under the subject's lock, which SCIM deprovisioning takes as well. The
                    // subject may be active only because another tenant still has it.
                    if removed_from_tenant(&mut tx, sub).await? {
                        Err((Some(sub), Error::TenantAccessRevoked))
                    } else {
                        Ok(FederatedLogin {
                            sub,
                            session_version,
                            tenant_id: idp.tenant_id,
                            newly_provisioned: false,
                        })
                    }
                }
                _ => Err((Some(sub), Error::AccountNotActive)),
            }
        } else {
            // Serialises concurrent first logins that assert one e-mail address through
            // different providers, so that exactly one of them can create the account.
            advisory_lock(
                &mut tx,
                &format!("rustsso:fed:email:{realm}:{}", hex(&email_hash)),
            )
            .await?;
            let email_in_use: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM identities \
                 WHERE realm_id = app_realm_id() AND email_hash = $1)",
            )
            .bind(&email_hash[..])
            .fetch_one(&mut *tx)
            .await?;
            if email_in_use {
                Err((None, Error::MergeRefused))
            } else {
                let sub = Uuid::new_v4();
                provision(
                    &mut tx,
                    idp,
                    &provider,
                    &asserted,
                    &email_hash,
                    sub,
                    &home_region,
                )
                .await?;
                Ok(FederatedLogin {
                    sub,
                    session_version: 1,
                    tenant_id: idp.tenant_id,
                    newly_provisioned: true,
                })
            }
        };

        // A refusal changed nothing, so its audit event can share the transaction.
        match outcome {
            Ok(login) => {
                let allowed = json!({ "newly_provisioned": login.newly_provisioned });
                federation_audit(&mut tx, idp, Some(login.sub), AuditOutcome::Allow, allowed)
                    .await?;
                tx.commit().await?;
                Ok(login)
            }
            Err((sub, refusal)) => {
                login_audit(&mut tx, idp, sub, AuditOutcome::Deny, &refusal).await?;
                tx.commit().await?;
                Err(refusal)
            }
        }
    }
}

/// Whether the tenant of the transaction removed the subject: it has membership rows there
/// and every one of them is revoked. A subject without any row was never removed.
async fn removed_from_tenant(tx: &mut RealmTx, sub: Uuid) -> Result<bool, Error> {
    let (live, ever): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE revoked_at IS NULL), count(*) \
         FROM tenant_memberships \
         WHERE realm_id = app_realm_id() AND tenant_id = app_tenant_id() AND sub = $1",
    )
    .bind(sub)
    .fetch_one(&mut **tx)
    .await?;
    Ok(ever > 0 && live == 0)
}

/// Creates the subject and its federated identity.
async fn provision(
    tx: &mut RealmTx,
    idp: &FederatedIdp,
    provider: &str,
    asserted: &AssertedIdentity,
    email_hash: &[u8; 32],
    sub: Uuid,
    home_region: &str,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
         VALUES ($1, app_realm_id(), 'active', $2, $3)",
    )
    .bind(sub)
    .bind(home_region)
    .bind(idp.jit_country.as_str())
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO identities \
             (identity_id, realm_id, sub, provider, provider_sub, email_hash, email_verified) \
         VALUES ($1, app_realm_id(), $2, $3, $4, $5, $6)",
    )
    .bind(Uuid::new_v4())
    .bind(sub)
    .bind(provider)
    .bind(&asserted.provider_sub)
    .bind(&email_hash[..])
    .bind(asserted.email_verified)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn login_audit(
    tx: &mut RealmTx,
    idp: &FederatedIdp,
    sub: Option<Uuid>,
    outcome: AuditOutcome,
    refusal: &Error,
) -> Result<(), Error> {
    let reason = json!({ "error_code": refusal.status_and_code().1 });
    federation_audit(tx, idp, sub, outcome, reason).await
}

async fn federation_audit(
    tx: &mut RealmTx,
    idp: &FederatedIdp,
    sub: Option<Uuid>,
    outcome: AuditOutcome,
    mut metadata: Value,
) -> Result<(), Error> {
    metadata["fed_id"] = json!(idp.fed_id);
    audit(
        tx,
        Audit {
            tenant_id: None,
            sub,
            auth_method: match idp.protocol {
                IdpProtocol::Oidc => "b2b_oidc",
                IdpProtocol::Saml2 => "b2b_saml",
            },
            event_type: "federation.login",
            outcome,
            ip_country: None,
            metadata,
        },
    )
    .await
}

fn verify_id_token(
    idp: &FederatedIdp,
    keys: &[VerifyingKey],
    id_token: &str,
    expected_nonce: &str,
    now: OffsetDateTime,
) -> Result<AssertedIdentity, Error> {
    let (IdpProtocol::Oidc, Some(client_id)) = (idp.protocol, idp.client_id.as_deref()) else {
        return Err(Error::InvalidConfig("the identity provider is not OIDC"));
    };
    if expected_nonce.is_empty() {
        return Err(Error::InvalidInput("nonce"));
    }
    let policy = VerificationPolicy::new(idp.issuer_url.as_str(), client_id)
        .map_err(Error::IdTokenRejected)?;

    // The verifier checks `alg` before it looks at any key, and a key answers only for its
    // own `kid`: `UnknownKid` from one key means "ask the next". So does a signature that
    // key did not make, since two pinned keys may be published under one `kid`; the token
    // is accepted only if one of the pinned keys verifies it.
    let mut claims = Err(CryptoError::UnknownKid);
    for key in keys {
        match key.verify::<Value>(id_token, &policy, now) {
            Err(CryptoError::UnknownKid) => {}
            Err(CryptoError::InvalidSignature) => claims = Err(CryptoError::InvalidSignature),
            decided => {
                claims = decided;
                break;
            }
        }
    }
    let claims = claims.map_err(Error::IdTokenRejected)?;
    let rejected = |claim| Error::IdTokenRejected(CryptoError::InvalidClaim(claim));

    if !claims.get("nbf").is_some_and(Value::is_i64) {
        return Err(rejected("nbf"));
    }
    let nonce = claims
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(rejected("nonce"));
    }
    let azp = claims.get("azp");
    if azp.is_some_and(|azp| azp.as_str() != Some(client_id)) {
        return Err(rejected("azp"));
    }
    // The verifier above accepts any `aud` that names the client id. A token that names
    // someone else as well was issued for them too, and they can replay it here.
    let additional = additional_audiences(&claims, client_id).ok_or(rejected("aud"))?;
    if !additional.is_empty()
        && (azp.is_none()
            || !additional
                .iter()
                .all(|audience| idp.trusted_additional_audiences.contains(*audience)))
    {
        return Err(rejected("aud"));
    }
    let provider_sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|sub| !sub.is_empty() && sub.len() <= MAX_PROVIDER_SUB_LEN)
        .ok_or(rejected("sub"))?;
    let email = claims
        .get("email")
        .and_then(Value::as_str)
        .ok_or(rejected("email"))?;
    Ok(AssertedIdentity {
        provider_sub: provider_sub.to_owned(),
        email: allowed_email(idp, email)?,
        email_verified: claims.get("email_verified") == Some(&Value::Bool(true)),
    })
}

/// The audiences of the token other than `client_id`, or `None` if `aud` is not `client_id`
/// or an array of strings naming it exactly once.
fn additional_audiences<'a>(claims: &'a Value, client_id: &str) -> Option<Vec<&'a str>> {
    match claims.get("aud")? {
        Value::String(audience) => (audience == client_id).then(Vec::new),
        Value::Array(audiences) => {
            let audiences: Vec<&str> =
                audiences.iter().map(Value::as_str).collect::<Option<_>>()?;
            let additional: Vec<&str> = audiences
                .iter()
                .copied()
                .filter(|audience| *audience != client_id)
                .collect();
            (additional.len() + 1 == audiences.len()).then_some(additional)
        }
        _ => None,
    }
}

/// The lower-cased address, if its domain is on the provider's whitelist.
fn allowed_email(idp: &FederatedIdp, email: &str) -> Result<String, Error> {
    let email = email.to_ascii_lowercase();
    let allowed = email.len() <= MAX_EMAIL_LEN
        && email.rsplit_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !local.contains('@')
                && is_domain(domain)
                && idp.allowed_domains.contains(domain)
        });
    if allowed {
        Ok(email)
    } else {
        Err(Error::EmailDomainNotAllowed)
    }
}

/// An ASCII host name. Anything else (IDN in Unicode form, a trailing dot, a second `@`)
/// matches no whitelist entry.
fn is_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

#[cfg(test)]
mod tests;
