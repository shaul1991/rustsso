//! Workload authentication with SPIFFE JWT-SVIDs: the OAuth client assertion type
//! [`JWT_SPIFFE_ASSERTION_TYPE`].
//!
//! A realm trusts the trust domains it lists, each with the keys that sign its SVIDs
//! ([`SpiffeTrustBundle`]) and the SPIFFE IDs that may authenticate ([`SpiffeIdPattern`]). An
//! SVID must verify with a key of the trust domain in its own `sub`, so one trust domain can
//! never vouch for a workload of another. Each key has one algorithm: RS256, ES256 or `EdDSA`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, PoisonError, RwLock};

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ED25519, ParsedPublicKey, RSA_PKCS1_2048_8192_SHA256,
    RsaPublicKeyComponents,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use sso_crypto::{CryptoError, VerifyingKey};
use time::{Duration, OffsetDateTime};

use crate::Error;
use crate::broker::external::{BrokerHttp, UpstreamAlg, fetch_json};
use crate::broker::ssrf::OutboundPolicy;
use crate::replay::AssertionReplayStore;

/// The `client_assertion_type` of a JWT-SVID.
pub const JWT_SPIFFE_ASSERTION_TYPE: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe";
/// Longest SPIFFE ID, in bytes (SPIFFE ID specification, section 2.3).
pub const MAX_SPIFFE_ID_LEN: usize = 2048;
/// Longest lifetime (`exp - iat`) an authenticator may be configured to accept. Shorter than
/// [`REPLAY_RETENTION`](crate::REPLAY_RETENTION) by more than the clock skew on both ends, so
/// a `jti` is never forgotten while its token is still valid.
pub const MAX_SVID_TTL: Duration = Duration::minutes(10);
/// The lifetime accepted unless configured otherwise: that of SPIRE's JWT-SVIDs.
pub const DEFAULT_MAX_SVID_TTL: Duration = Duration::minutes(5);
/// Clock skew allowed on `exp`, `iat` and `nbf`, in seconds.
pub const SVID_CLOCK_SKEW_SECS: i64 = 30;

const MAX_TRUST_DOMAIN_LEN: usize = 255;
const MAX_TOKEN_LEN: usize = 16 * 1024;
const MAX_BUNDLE_KEYS: usize = 64;

/// The name of a SPIFFE trust domain: lower-case letters, digits, `.`, `-` and `_`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustDomain(String);

impl FromStr for TrustDomain {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self, Error> {
        let allowed =
            |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_');
        if name.is_empty() || name.len() > MAX_TRUST_DOMAIN_LEN || !name.bytes().all(allowed) {
            return Err(Error::InvalidInput("SPIFFE trust domain"));
        }
        Ok(Self(name.to_owned()))
    }
}

impl fmt::Display for TrustDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whether `segment` may stand between two slashes of a SPIFFE ID's path. That leaves no room
/// for percent-encoding, a query, a fragment or a relative path.
fn is_path_segment(segment: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    !matches!(segment, "" | "." | "..") && segment.bytes().all(allowed)
}

/// The SPIFFE ID of a workload: `spiffe://<trust domain>/<path>`, with a non-empty path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpiffeId {
    trust_domain: TrustDomain,
    /// Starts with a slash.
    path: String,
}

/// Strict: nothing is normalised, so two different strings are two different identities.
impl FromStr for SpiffeId {
    type Err = Error;

    fn from_str(id: &str) -> Result<Self, Error> {
        const INVALID: Error = Error::InvalidInput("SPIFFE ID");
        if id.len() > MAX_SPIFFE_ID_LEN {
            return Err(INVALID);
        }
        let rest = id.strip_prefix("spiffe://").ok_or(INVALID)?;
        let (trust_domain, path) = rest.split_once('/').ok_or(INVALID)?;
        if !path.split('/').all(is_path_segment) {
            return Err(INVALID);
        }
        Ok(Self {
            trust_domain: trust_domain.parse()?,
            path: format!("/{path}"),
        })
    }
}

impl fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "spiffe://{}{}", self.trust_domain, self.path)
    }
}

/// Which workloads of a trust domain may authenticate: one exact path (`/ns/prod/sa/api`), or
/// everything below one (`/ns/prod/*`; `/*` is the whole trust domain). The `*` can only be
/// the last segment, and matches one or more whole segments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SpiffeIdPattern(String);

impl FromStr for SpiffeIdPattern {
    type Err = Error;

    fn from_str(pattern: &str) -> Result<Self, Error> {
        let literal = pattern.strip_suffix("/*").unwrap_or(pattern);
        let whole_domain = literal.is_empty() && !pattern.is_empty();
        let well_formed = literal
            .strip_prefix('/')
            .is_some_and(|path| path.split('/').all(is_path_segment));
        if pattern.len() > MAX_SPIFFE_ID_LEN || !(whole_domain || well_formed) {
            return Err(Error::InvalidConfig("SPIFFE ID pattern"));
        }
        Ok(Self(pattern.to_owned()))
    }
}

impl SpiffeIdPattern {
    /// Whether `path`, the path of a valid [`SpiffeId`], is covered.
    fn matches(&self, path: &str) -> bool {
        match self.0.strip_suffix('*') {
            Some(prefix) => path.starts_with(prefix),
            None => path == self.0,
        }
    }
}

/// A public key of a trust domain, and the only algorithm it verifies.
#[derive(Debug)]
struct SvidKey {
    alg: UpstreamAlg,
    key: ParsedPublicKey,
}

impl SvidKey {
    /// The key a JWK describes; `Ok(None)` for a public key of another kind, which a trust
    /// domain may publish and this server does not use.
    fn from_jwk(jwk: &Value) -> Result<Option<Self>, CryptoError> {
        const PRIVATE: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
        const INVALID: CryptoError = CryptoError::InvalidKey;
        let text = |name: &str| jwk.get(name).and_then(Value::as_str);
        let bytes = |name: &str| {
            let decoded = text(name).and_then(|value| URL_SAFE_NO_PAD.decode(value).ok());
            decoded.ok_or(INVALID)
        };
        // Symmetric and private keys have no place in a bundle anybody can read.
        if text("kty") == Some("oct") || PRIVATE.iter().any(|name| jwk.get(name).is_some()) {
            return Err(INVALID);
        }
        let (name, alg) = match (text("kty"), text("crv")) {
            (Some("RSA"), _) => ("RS256", UpstreamAlg::Rs256),
            (Some("EC"), Some("P-256")) => ("ES256", UpstreamAlg::Es256),
            (Some("OKP"), Some("Ed25519")) => ("EdDSA", UpstreamAlg::EdDsa),
            _ => return Ok(None),
        };
        if jwk.get("alg").is_some_and(|named| named != name) {
            return Ok(None);
        }
        if alg != UpstreamAlg::Rs256 {
            // The strict parser of `sso-crypto` refuses points off the curve and of small
            // order. It knows only `use: sig`, so the SPIFFE value is not shown to it.
            let mut plain = jwk.clone();
            plain.as_object_mut().and_then(|jwk| jwk.remove("use"));
            VerifyingKey::from_public_jwk(&plain)?;
        }
        let key = match alg {
            UpstreamAlg::Rs256 => {
                let (n, e) = (bytes("n")?, bytes("e")?);
                if n.len() < 256 || n[0] == 0 {
                    return Err(INVALID);
                }
                RsaPublicKeyComponents { n, e }.to_parsed_public_key(&RSA_PKCS1_2048_8192_SHA256)
            }
            UpstreamAlg::Es256 => {
                let point = [&[4][..], &bytes("x")?, &bytes("y")?].concat();
                ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            }
            UpstreamAlg::EdDsa => ParsedPublicKey::new(&ED25519, bytes("x")?),
        };
        let key = key.map_err(|_| INVALID)?;
        Ok(Some(Self { alg, key }))
    }
}

/// What a realm trusts one trust domain with: its JWT-SVID signing keys, and which of its
/// workloads may authenticate.
#[derive(Debug)]
pub struct SpiffeTrustBundle {
    keys: BTreeMap<String, SvidKey>,
    sequence: Option<u64>,
    allowed_ids: BTreeSet<SpiffeIdPattern>,
    bundle_endpoint: Option<String>,
}

impl SpiffeTrustBundle {
    /// Reads a SPIFFE bundle document: a JWK set whose `use: jwt-svid` entries are the keys.
    /// Entries of another or no `use`, and public keys other than RSA (RS256), P-256 and
    /// Ed25519, are skipped, as the SPIFFE specification requires.
    ///
    /// `bundle_endpoint` is where [`SpiffeAuthenticator::refresh_bundle`] reads newer keys;
    /// without one the keys are fixed.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] if `allowed_ids` is empty, or the document is malformed, has a
    /// symmetric, private or invalid key, repeats a `kid`, or yields no key.
    pub fn new(
        document: &Value,
        allowed_ids: BTreeSet<SpiffeIdPattern>,
        bundle_endpoint: Option<String>,
    ) -> Result<Self, Error> {
        let (keys, sequence) = read_bundle(document).map_err(Error::InvalidConfig)?;
        if keys.is_empty() || allowed_ids.is_empty() {
            return Err(Error::InvalidConfig("SPIFFE keys and ID patterns"));
        }
        Ok(Self {
            keys,
            sequence,
            allowed_ids,
            bundle_endpoint,
        })
    }
}

type BundleKeys = (BTreeMap<String, SvidKey>, Option<u64>);

fn read_bundle(document: &Value) -> Result<BundleKeys, &'static str> {
    let entries = document.get("keys").and_then(Value::as_array);
    let entries = entries.ok_or("the SPIFFE bundle has no keys array")?;
    if entries.len() > MAX_BUNDLE_KEYS {
        return Err("the SPIFFE bundle has too many keys");
    }
    let sequence = match document.get("spiffe_sequence") {
        None => None,
        Some(number) => Some(number.as_u64().ok_or("spiffe_sequence")?),
    };
    let mut keys = BTreeMap::new();
    for jwk in entries {
        if jwk.get("use").and_then(Value::as_str) != Some("jwt-svid") {
            continue;
        }
        let Some(key) = SvidKey::from_jwk(jwk).map_err(|_| "invalid key in the SPIFFE bundle")?
        else {
            continue;
        };
        let kid = jwk.get("kid").and_then(Value::as_str);
        let kid = kid.filter(|kid| !kid.is_empty());
        let kid = kid.ok_or("a key of the SPIFFE bundle has no kid")?;
        if keys.insert(kid.to_owned(), key).is_some() {
            return Err("a kid is repeated in the SPIFFE bundle");
        }
    }
    Ok((keys, sequence))
}

/// A workload whose JWT-SVID passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkloadIdentity {
    /// The realm the workload authenticated to.
    pub realm_id: String,
    /// The workload.
    pub spiffe_id: SpiffeId,
    /// The SVID's `exp`.
    pub expires_at: OffsetDateTime,
}

/// Authenticates the workloads of one realm.
#[derive(Debug)]
pub struct SpiffeAuthenticator {
    realm_id: String,
    audiences: BTreeSet<String>,
    trust_domains: RwLock<BTreeMap<TrustDomain, SpiffeTrustBundle>>,
    max_ttl: Duration,
    replay: Option<Arc<AssertionReplayStore>>,
}

impl SpiffeAuthenticator {
    /// `audiences` are the exact `aud` values that mean this realm, normally its token
    /// endpoint URL. An SVID may live [`DEFAULT_MAX_SVID_TTL`] and be presented repeatedly;
    /// see [`Self::with_max_svid_ttl`] and [`Self::with_single_use`].
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] without a realm, a non-blank audience or a trust domain.
    pub fn new(
        realm_id: impl Into<String>,
        audiences: BTreeSet<String>,
        trust_domains: BTreeMap<TrustDomain, SpiffeTrustBundle>,
    ) -> Result<Self, Error> {
        let realm_id = realm_id.into();
        let blank = |text: &String| text.trim().is_empty();
        let nothing = audiences.is_empty() || trust_domains.is_empty();
        if nothing || blank(&realm_id) || audiences.iter().any(blank) {
            return Err(Error::InvalidConfig(
                "SPIFFE realm, audiences and trust domains",
            ));
        }
        Ok(Self {
            realm_id,
            audiences,
            trust_domains: RwLock::new(trust_domains),
            max_ttl: DEFAULT_MAX_SVID_TTL,
            replay: None,
        })
    }

    /// Accepts SVIDs issued for at most `max_ttl`.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] unless it is positive and at most [`MAX_SVID_TTL`].
    pub fn with_max_svid_ttl(mut self, max_ttl: Duration) -> Result<Self, Error> {
        if max_ttl <= Duration::ZERO || max_ttl > MAX_SVID_TTL {
            return Err(Error::InvalidConfig("SPIFFE max SVID TTL"));
        }
        self.max_ttl = max_ttl;
        Ok(self)
    }

    /// Accepts each SVID once, by its `jti`, which is then required. Do not share `replay`
    /// with SAML: its ids are not told apart from assertion ids.
    #[must_use]
    pub fn with_single_use(mut self, replay: Arc<AssertionReplayStore>) -> Self {
        self.replay = Some(replay);
        self
    }

    /// Authenticates a workload by its client assertion. In order:
    ///
    /// 1. `client_assertion_type` must be [`JWT_SPIFFE_ASSERTION_TYPE`];
    /// 2. the header's `alg` must be RS256, ES256 or `EdDSA`, `typ` (if any) `JWT` or `JOSE`,
    ///    and there must be a `kid` and no `crit`;
    /// 3. `sub` must be a SPIFFE ID of a trust domain of this realm, and the signature must
    ///    verify with that trust domain's key of that `kid` and algorithm;
    /// 4. every `aud` must be one of this realm, or another recipient could present it here;
    /// 5. `exp`, `iat` (which SPIFFE makes optional) and `nbf` must hold, and `exp - iat` be
    ///    within the configured lifetime;
    /// 6. the SPIFFE ID must match a pattern of its trust domain;
    /// 7. with [`Self::with_single_use`], the `jti` must be new.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] for another assertion type, [`Error::SvidRejected`] for a failed
    /// check, [`Error::SvidReplay`] or [`Error::ReplayStoreSaturated`].
    pub fn authenticate(
        &self,
        client_assertion_type: &str,
        client_assertion: &str,
        now: OffsetDateTime,
    ) -> Result<WorkloadIdentity, Error> {
        if client_assertion_type != JWT_SPIFFE_ASSERTION_TYPE {
            return Err(Error::InvalidInput("client_assertion_type"));
        }
        let (identity, jti) = self
            .verify(client_assertion, now)
            .map_err(Error::SvidRejected)?;
        if let Some(replay) = &self.replay {
            let jti = jti.ok_or(Error::SvidRejected(CryptoError::InvalidClaim("jti")))?;
            // Unique per issuer. A trust domain has no slash, so the pair is unambiguous.
            let id = format!("{}/{jti}", identity.spiffe_id.trust_domain);
            replay
                .consume(&self.realm_id, &id)
                .map_err(|err| match err {
                    Error::SamlReplay => Error::SvidReplay,
                    other => other,
                })?;
        }
        Ok(identity)
    }

    fn verify(
        &self,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<(WorkloadIdentity, Option<String>), CryptoError> {
        let invalid = CryptoError::InvalidClaim;
        let parts: Vec<&str> = token.splitn(4, '.').collect();
        let ([header, payload, signature], ..=MAX_TOKEN_LEN) = (&parts[..], token.len()) else {
            return Err(CryptoError::MalformedToken);
        };
        let decode = |part: &str| {
            let decoded = URL_SAFE_NO_PAD.decode(part);
            decoded.map_err(|_| CryptoError::MalformedToken)
        };
        let object = |part: &str| {
            serde_json::from_slice::<serde_json::Map<String, Value>>(&decode(part)?)
                .map_err(|_| CryptoError::MalformedToken)
        };

        let header = object(header)?;
        let alg = header.get("alg").and_then(Value::as_str);
        let alg = alg.and_then(|alg| alg.parse::<UpstreamAlg>().ok());
        let alg = alg.ok_or(CryptoError::AlgorithmNotAllowed)?;
        if header.contains_key("crit") {
            return Err(CryptoError::UnsupportedCriticalHeader);
        }
        if header.get("typ").is_some_and(|t| t != "JWT" && t != "JOSE") {
            return Err(CryptoError::MalformedToken);
        }
        let kid = header.get("kid").and_then(Value::as_str);
        let kid = kid.ok_or(CryptoError::MissingKid)?;

        // `sub` only selects which trust domain's keys the token must verify under.
        let claims = object(payload)?;
        let sub = claims.get("sub").and_then(Value::as_str);
        let spiffe_id = sub.and_then(|sub| sub.parse::<SpiffeId>().ok());
        let spiffe_id = spiffe_id.ok_or(invalid("sub"))?;
        let trust_domains = self.trust_domains.read();
        let trust_domains = trust_domains.unwrap_or_else(PoisonError::into_inner);
        let bundle = trust_domains.get(&spiffe_id.trust_domain);
        let bundle = bundle.ok_or(CryptoError::InvalidIssuer)?;
        let key = bundle.keys.get(kid).ok_or(CryptoError::UnknownKid)?;
        let signed = &token[..token.len() - signature.len() - 1];
        if key.alg != alg {
            return Err(CryptoError::AlgorithmMismatch);
        }
        key.key
            .verify_sig(signed.as_bytes(), &decode(signature)?)
            .map_err(|_| CryptoError::InvalidSignature)?;

        let audiences = match claims.get("aud") {
            Some(Value::Array(audiences)) => &audiences[..],
            Some(audience) => std::slice::from_ref(audience),
            None => &[],
        };
        let ours = |aud: &Value| aud.as_str().is_some_and(|aud| self.audiences.contains(aud));
        if audiences.is_empty() || !audiences.iter().all(ours) {
            return Err(CryptoError::InvalidAudience);
        }

        let instant = |name: &'static str| {
            let seconds = claims.get(name).and_then(Value::as_i64);
            seconds
                .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
                .ok_or(invalid(name))
        };
        let skew = Duration::seconds(SVID_CLOCK_SKEW_SECS);
        let (expires_at, issued_at) = (instant("exp")?, instant("iat")?);
        if now - skew >= expires_at {
            return Err(CryptoError::TokenExpired);
        }
        if issued_at > now + skew || (claims.contains_key("nbf") && instant("nbf")? > now + skew) {
            return Err(CryptoError::TokenNotYetValid);
        }
        if expires_at <= issued_at || expires_at - issued_at > self.max_ttl {
            return Err(invalid("exp"));
        }
        let mut allowed = bundle.allowed_ids.iter();
        if !allowed.any(|pattern| pattern.matches(&spiffe_id.path)) {
            return Err(invalid("sub"));
        }

        let jti = claims.get("jti").and_then(Value::as_str);
        let identity = WorkloadIdentity {
            realm_id: self.realm_id.clone(),
            spiffe_id,
            expires_at,
        };
        Ok((
            identity,
            jti.filter(|jti| !jti.is_empty()).map(str::to_owned),
        ))
    }

    /// Replaces the keys of `trust_domain` with those its bundle endpoint serves now, and
    /// returns how many there are. The allowed SPIFFE IDs and the endpoint do not change.
    ///
    /// The URL passes [`check_outbound_url`](crate::check_outbound_url), and redirects are
    /// refused. A malformed answer, or one with an older or no `spiffe_sequence` where the
    /// current bundle has one, changes nothing. An empty `keys` array is an answer: the trust
    /// domain revoked its keys, and its workloads are refused until it publishes new ones.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] for a trust domain that is not configured or has no endpoint,
    /// [`Error::OutboundUrlRefused`], or [`Error::UpstreamFailed`].
    pub async fn refresh_bundle<H: BrokerHttp>(
        &self,
        trust_domain: &TrustDomain,
        http: &H,
        policy: OutboundPolicy,
    ) -> Result<usize, Error> {
        const NO_ENDPOINT: Error = Error::InvalidConfig("SPIFFE bundle endpoint");
        let endpoint = self
            .trust_domains
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(trust_domain)
            .and_then(|bundle| bundle.bundle_endpoint.clone())
            .ok_or(NO_ENDPOINT)?;
        let document = fetch_json(http, policy, &endpoint, None).await?;
        let (keys, sequence) = read_bundle(&document).map_err(Error::UpstreamFailed)?;

        let trust_domains = self.trust_domains.write();
        let mut trust_domains = trust_domains.unwrap_or_else(PoisonError::into_inner);
        let bundle = trust_domains.get_mut(trust_domain).ok_or(NO_ENDPOINT)?;
        // Compared under the lock: a slower, older answer must not undo a newer one.
        if sequence < bundle.sequence {
            return Err(Error::UpstreamFailed("the SPIFFE bundle is outdated"));
        }
        (bundle.keys, bundle.sequence) = (keys, sequence);
        Ok(bundle.keys.len())
    }
}

#[cfg(test)]
mod tests;
