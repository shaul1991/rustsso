//! Token formats: JWT claim sets, scope strings, and the opaque, MAC-sealed refresh token
//! and authorization code.

use std::collections::BTreeSet;

use aws_lc_rs::{hmac, rand};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sso_crypto::CryptoError;
use sso_crypto::hash::{TokenHash, constant_time_eq};
use sso_domain::Scope;
use uuid::Uuid;

use crate::dpop_rar::Confirmation;
use crate::error::OAuthError;

/// Tells an access token from an ID token. Both are signed by the same realm keys, and a
/// client id may equal another client's audience, so `aud` alone does not separate them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenUse {
    Access,
    Id,
}

/// How an access token came to be, which decides what keeps it alive (see
/// [`AccessClaims::binding`]). The claim is absent on tokens of a user session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GrantKind {
    /// `authorization_code` / `refresh_token`: a user session.
    #[default]
    #[serde(rename = "session")]
    Session,
    /// RFC 8693 token exchange of a session token.
    #[serde(rename = "token-exchange")]
    TokenExchange,
    /// Read-only admin impersonation.
    #[serde(rename = "impersonation")]
    Impersonation,
    /// `client_credentials` of a non-human identity.
    #[serde(rename = "client-credentials")]
    ClientCredentials,
}

impl GrantKind {
    // The signature is serde's: `skip_serializing_if` passes a reference.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn is_session(&self) -> bool {
        *self == Self::Session
    }
}

/// What an actor in an `act` claim is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActKind {
    AdminImpersonation,
    AiAgent,
    Service,
}

/// The `act` claim (RFC 8693 §4.1): who is acting for `sub`, current actor outermost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActClaim {
    pub sub: Uuid,
    pub kind: ActKind,
    /// Realm the actor belongs to.
    pub realm: String,
    /// The actor this one took over from, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActClaim>>,
}

impl ActClaim {
    /// The chain as a list, current actor first. `None` if it is deeper than `max_depth`.
    #[must_use]
    pub fn actors(&self, max_depth: usize) -> Option<Vec<&ActClaim>> {
        let mut actors = Vec::new();
        let mut next = Some(self);
        while let Some(actor) = next {
            if actors.len() == max_depth {
                return None;
            }
            actors.push(actor);
            next = actor.act.as_deref();
        }
        Some(actors)
    }
}

/// `nhi_principals.kind` of the machine identity a token was issued to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NhiKindClaim {
    M2mClient,
    WorkloadOidc,
    AiAgent,
}

impl NhiKindClaim {
    pub(crate) fn from_stored(kind: &str) -> Option<Self> {
        match kind {
            "m2m_client" => Some(Self::M2mClient),
            "workload_oidc" => Some(Self::WorkloadOidc),
            "ai_agent" => Some(Self::AiAgent),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::M2mClient => "m2m_client",
            Self::WorkloadOidc => "workload_oidc",
            Self::AiAgent => "ai_agent",
        }
    }

    /// What this identity is when it acts for someone else.
    pub(crate) const fn act_kind(self) -> ActKind {
        match self {
            Self::AiAgent => ActKind::AiAgent,
            Self::M2mClient | Self::WorkloadOidc => ActKind::Service,
        }
    }
}

/// Claims of an access token. `iss` is the realm issuer and `aud` the audience of the API
/// the token is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessClaims {
    pub iss: String,
    /// The subject; for a `client_credentials` token, the `nhi_id`.
    pub sub: Uuid,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub nbf: i64,
    pub jti: Uuid,
    /// The client the token was issued to; for a `client_credentials` token, the `nhi_id`.
    pub client_id: String,
    /// Space-separated granted scopes.
    pub scope: String,
    /// `subjects.session_version` the token was issued under. A later version ends it.
    /// Absent only on `client_credentials` tokens, whose `sub` is not a subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv: Option<i64>,
    /// Refresh token family (session) the token belongs to. Revoking the family ends it.
    /// Present on session tokens and on tokens exchanged from them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fid: Option<Uuid>,
    pub token_use: TokenUse,
    #[serde(default, skip_serializing_if = "GrantKind::is_session")]
    pub gty: GrantKind,
    /// Present when someone other than `sub` is driving.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<ActClaim>,
    /// Read-only impersonation: the token must not be accepted for any write.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub imp_ro: bool,
    /// `impersonation_sessions.imp_id`. Ending that session ends the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imp_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nhi_kind: Option<NhiKindClaim>,
    /// The key the token is bound to (RFC 9449): whoever accepts it must ask for a proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
}

/// Deepest `act` chain this provider issues or accepts.
pub(crate) const MAX_ACT_DEPTH: usize = 3;

/// The database state an access token depends on, by grant kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TokenBinding<'a> {
    /// A live refresh token family of `client_id`, and the subject on `session_version`.
    Session {
        family_id: Uuid,
        session_version: i64,
        client_id: &'a str,
    },
    /// As [`Self::Session`] for the family of the exchanged token, whoever its client is,
    /// and every actor (a machine identity of this realm) still usable.
    Exchange {
        family_id: Uuid,
        session_version: i64,
        actors: Vec<Uuid>,
    },
    /// An impersonation session that has neither ended nor expired, started by `operator`,
    /// and the impersonated subject on `session_version`.
    Impersonation {
        imp_id: Uuid,
        session_version: i64,
        operator: Uuid,
    },
    /// A machine identity that is neither revoked nor expired and whose owner is active.
    Nhi,
}

impl AccessClaims {
    /// What keeps this token alive, or `None` if its claims do not fit together as any
    /// token this provider issues. Such a token is never live.
    pub(crate) fn binding(&self) -> Option<TokenBinding<'_>> {
        let actors = match &self.act {
            Some(act) => act.actors(MAX_ACT_DEPTH)?,
            None => Vec::new(),
        };
        let is_admin = |actor: &&ActClaim| actor.kind == ActKind::AdminImpersonation;
        match self.gty {
            GrantKind::Session => match (self, actors.as_slice()) {
                (
                    Self {
                        sv: Some(session_version),
                        fid: Some(family_id),
                        imp_ro: false,
                        imp_id: None,
                        nhi_kind: None,
                        ..
                    },
                    [],
                ) => Some(TokenBinding::Session {
                    family_id: *family_id,
                    session_version: *session_version,
                    client_id: &self.client_id,
                }),
                _ => None,
            },
            GrantKind::TokenExchange => match self {
                Self {
                    sv: Some(session_version),
                    fid: Some(family_id),
                    imp_ro: false,
                    imp_id: None,
                    nhi_kind: None,
                    ..
                } if !actors.iter().any(is_admin) => Some(TokenBinding::Exchange {
                    family_id: *family_id,
                    session_version: *session_version,
                    actors: actors.iter().map(|actor| actor.sub).collect(),
                }),
                _ => None,
            },
            GrantKind::Impersonation => match (self, actors.as_slice()) {
                (
                    Self {
                        sv: Some(session_version),
                        fid: None,
                        imp_ro: true,
                        imp_id: Some(imp_id),
                        nhi_kind: None,
                        ..
                    },
                    [operator],
                ) if is_admin(operator) => Some(TokenBinding::Impersonation {
                    imp_id: *imp_id,
                    session_version: *session_version,
                    operator: operator.sub,
                }),
                _ => None,
            },
            GrantKind::ClientCredentials => match self {
                Self {
                    sv: None,
                    fid: None,
                    act: None,
                    imp_ro: false,
                    imp_id: None,
                    nhi_kind: Some(_),
                    ..
                } => Some(TokenBinding::Nhi),
                _ => None,
            },
        }
    }
}

/// A bearer credential (token, assertion) held in memory. `Debug` prints `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct Sensitive(String);

impl Sensitive {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The credential itself. Never log it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Sensitive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Header `typ` of the access and ID tokens this server issues.
pub(crate) const JWT_TYP: &str = "JWT";

/// Header `typ` of a Back-Channel Logout Token. It keeps a Logout Token from being taken
/// for any other kind of JWT, and the other way round.
pub const LOGOUT_TOKEN_TYP: &str = "logout+jwt";

/// Requires the JOSE header of `token` to declare `typ` as `expected` (media type names
/// compare without regard to ASCII case). A token without `typ` matches nothing.
///
/// This runs before the signature is checked and proves nothing by itself: it only decides
/// which kind of token the caller is willing to verify.
pub(crate) fn require_typ(token: &str, expected: &str) -> Result<(), CryptoError> {
    #[derive(Deserialize)]
    struct Typ {
        typ: Option<String>,
    }
    let header = token.split('.').next().unwrap_or_default();
    let header = URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| CryptoError::MalformedToken)?;
    let header: Typ = serde_json::from_slice(&header).map_err(|_| CryptoError::MalformedToken)?;
    if header
        .typ
        .is_some_and(|typ| typ.eq_ignore_ascii_case(expected))
    {
        Ok(())
    } else {
        Err(CryptoError::InvalidClaim("typ"))
    }
}

/// Claims of an ID token. `aud` is the client id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdClaims {
    pub iss: String,
    pub sub: Uuid,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub auth_time: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// Authentication methods of the browser session (RFC 8176).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// The browser session, as a Back-Channel Logout Token names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub locale: String,
    pub token_use: TokenUse,
}

pub(crate) fn scope_string(scope: &BTreeSet<Scope>) -> String {
    scope
        .iter()
        .map(Scope::as_str)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parses a space-separated scope list. `None` if any token is not a valid scope.
pub(crate) fn parse_scope(scope: &str) -> Option<BTreeSet<Scope>> {
    if scope.is_empty() {
        return Some(BTreeSet::new());
    }
    scope
        .split(' ')
        .map(|token| Scope::new(token).ok())
        .collect()
}

const NONCE_LEN: usize = 32;
/// `family_id || sub || session_version (big endian) || nonce`.
const REFRESH_HEAD_LEN: usize = 16 + 16 + 8 + NONCE_LEN;
/// `family_id || sub || nonce`.
const CODE_HEAD_LEN: usize = 16 + 16 + NONCE_LEN;
const MAX_SEALED_LEN: usize = 4096;
const REFRESH_DOMAIN: &[u8] = b"rustsso/refresh-token/v1";
const CODE_DOMAIN: &[u8] = b"rustsso/authorization-code/v1";

/// What a sealed token is bound to besides the fields it carries: the realm that issued it
/// and the client it was issued to. Both come from the request, never from the token.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Binding<'a> {
    pub realm: &'a str,
    pub client_id: &'a str,
}

/// The tag of `body`, as it appears in the token: base64url of HMAC-SHA256 under the realm's
/// key over the domain, the realm id, the client id (each length-prefixed, so no two
/// different sets of fields give the same input) and the bytes of `body` exactly as they are
/// written in the token.
fn tag(key: &hmac::Key, domain: &[u8], binding: Binding<'_>, body: &str) -> String {
    let mut input = Vec::with_capacity(96 + body.len());
    for field in [
        domain,
        binding.realm.as_bytes(),
        binding.client_id.as_bytes(),
    ] {
        input.extend_from_slice(&(field.len() as u64).to_be_bytes());
        input.extend_from_slice(field);
    }
    input.extend_from_slice(body.as_bytes());
    URL_SAFE_NO_PAD.encode(hmac::sign(key, &input))
}

/// `body "." tag(body)`.
fn seal(key: &hmac::Key, domain: &[u8], binding: Binding<'_>, body: &str) -> String {
    format!("{body}.{}", tag(key, domain, binding, body))
}

/// The body of `token`, if `token` is byte for byte a string [`seal`] produced with this
/// key, domain and binding.
///
/// The tag is recomputed over the presented body bytes and compared, in constant time, with
/// the presented tag characters. Nothing is decoded or normalized before that, so there is
/// exactly one accepted spelling of a token: the one that was issued. Any other string,
/// including one that would decode to the same fields (reordered scope, extra whitespace,
/// padding, another base64 alphabet or stray bits), fails here.
fn unseal<'t>(
    key: &hmac::Key,
    domain: &[u8],
    binding: Binding<'_>,
    token: &'t str,
) -> Option<&'t str> {
    if token.len() > MAX_SEALED_LEN {
        return None;
    }
    let (body, presented) = token.rsplit_once('.')?;
    constant_time_eq(
        tag(key, domain, binding, body).as_bytes(),
        presented.as_bytes(),
    )
    .then_some(body)
}

fn nonce() -> Result<[u8; NONCE_LEN], OAuthError> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::fill(&mut nonce).map_err(|_| OAuthError::server_error())?;
    Ok(nonce)
}

/// What a refresh token hands on from the sign-in to every rotation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RefreshContext {
    /// How the user signed in; empty if the host did not say.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// RFC 8707: the API the family's access tokens are for, unless it is the client's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// RFC 9449 §5: the key the token is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jkt: Option<String>,
}

/// A refresh token this server issued, taken apart.
///
/// Wire form: `base64url(family_id || sub || session_version || nonce) "."
/// base64url(scope) ["." base64url(context)] "." tag`, see [`seal`]. The context is left out
/// when it is empty, as it is in every token from before there was one.
///
/// The tag is the proof that this server issued exactly this string to that client in that
/// realm. Only such a string is ever compared with a family's stored hash, which is the
/// SHA-256 of the same bytes the tag was verified over. So a forged or altered token cannot
/// be mistaken for a rotated-away one and get the family revoked.
#[derive(Debug)]
pub(crate) struct RefreshToken {
    pub family_id: Uuid,
    pub sub: Uuid,
    pub session_version: i64,
    pub scope: BTreeSet<Scope>,
    pub context: RefreshContext,
    /// SHA-256 of the token string as presented.
    pub hash: TokenHash,
}

impl RefreshToken {
    /// A new token of `family_id`, and the hash to store.
    pub(crate) fn mint(
        key: &hmac::Key,
        binding: Binding<'_>,
        family_id: Uuid,
        sub: Uuid,
        session_version: i64,
        scope: &BTreeSet<Scope>,
        context: &RefreshContext,
    ) -> Result<(String, TokenHash), OAuthError> {
        let head = [
            family_id.as_bytes().as_slice(),
            sub.as_bytes(),
            &session_version.to_be_bytes(),
            &nonce()?,
        ]
        .concat();
        let mut body = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(head),
            URL_SAFE_NO_PAD.encode(scope_string(scope))
        );
        if *context != RefreshContext::default() {
            let context = serde_json::to_vec(context).map_err(|_| OAuthError::server_error())?;
            body.push('.');
            body.push_str(&URL_SAFE_NO_PAD.encode(context));
        }
        let token = seal(key, REFRESH_DOMAIN, binding, &body);
        // `unseal` would never take it back.
        if token.len() > MAX_SEALED_LEN {
            return Err(OAuthError::server_error());
        }
        let hash = TokenHash::of(token.as_bytes());
        Ok((token, hash))
    }

    /// `token` taken apart, if this server issued exactly this string to
    /// `binding.client_id` in `binding.realm`. See [`unseal`].
    pub(crate) fn authenticate(key: &hmac::Key, binding: Binding<'_>, token: &str) -> Option<Self> {
        let (head, rest) = unseal(key, REFRESH_DOMAIN, binding, token)?.split_once('.')?;
        let (scope, context) = match rest.split_once('.') {
            None => (rest, RefreshContext::default()),
            Some((scope, context)) => {
                let context = URL_SAFE_NO_PAD.decode(context).ok()?;
                (scope, serde_json::from_slice(&context).ok()?)
            }
        };
        let head: [u8; REFRESH_HEAD_LEN] = URL_SAFE_NO_PAD.decode(head).ok()?.try_into().ok()?;
        let scope = String::from_utf8(URL_SAFE_NO_PAD.decode(scope).ok()?).ok()?;
        Some(Self {
            family_id: Uuid::from_slice(&head[..16]).ok()?,
            sub: Uuid::from_slice(&head[16..32]).ok()?,
            session_version: i64::from_be_bytes(head[32..40].try_into().ok()?),
            scope: parse_scope(&scope)?,
            context,
            hash: TokenHash::of(token.as_bytes()),
        })
    }
}

/// An authorization code this server issued, taken apart.
///
/// Wire form: `base64url(family_id || sub || nonce) "." tag`, see [`seal`]. The code names
/// the refresh token family it creates when redeemed, and the tag binds it to the realm and
/// the client. That is what lets a replay be recognized from the database alone, by a
/// process that has never seen the code: see `grant::redeem_code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthorizationCode {
    pub family_id: Uuid,
    pub sub: Uuid,
}

impl AuthorizationCode {
    pub(crate) fn mint(
        key: &hmac::Key,
        binding: Binding<'_>,
        family_id: Uuid,
        sub: Uuid,
    ) -> Result<String, OAuthError> {
        let head = [family_id.as_bytes().as_slice(), sub.as_bytes(), &nonce()?].concat();
        let body = URL_SAFE_NO_PAD.encode(head);
        Ok(seal(key, CODE_DOMAIN, binding, &body))
    }

    /// `code` taken apart, if this server issued exactly this string to `binding.client_id`
    /// in `binding.realm`. See [`unseal`].
    pub(crate) fn authenticate(key: &hmac::Key, binding: Binding<'_>, code: &str) -> Option<Self> {
        let head = unseal(key, CODE_DOMAIN, binding, code)?;
        let head: [u8; CODE_HEAD_LEN] = URL_SAFE_NO_PAD.decode(head).ok()?.try_into().ok()?;
        Some(Self {
            family_id: Uuid::from_slice(&head[..16]).ok()?,
            sub: Uuid::from_slice(&head[16..32]).ok()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::hmac;
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
    use sso_crypto::hash::TokenHash;
    use uuid::Uuid;

    use super::{
        AccessClaims, ActClaim, ActKind, AuthorizationCode, Binding, GrantKind, NhiKindClaim,
        REFRESH_HEAD_LEN, RefreshContext, RefreshToken, Sensitive, TokenBinding, TokenUse,
        parse_scope, scope_string,
    };

    const BINDING: Binding<'static> = Binding {
        realm: "ecosystem",
        client_id: "app-a",
    };

    const NONE: &RefreshContext = &RefreshContext {
        amr: Vec::new(),
        resource: None,
        jkt: None,
    };

    /// Bindings that must not authenticate something sealed for [`BINDING`].
    const OTHER_BINDINGS: [Binding<'static>; 4] = [
        Binding {
            realm: "admin",
            client_id: "app-a",
        },
        Binding {
            realm: "ecosystem",
            client_id: "app-b",
        },
        Binding {
            realm: "ecosystemapp-a",
            client_id: "",
        },
        Binding {
            realm: "ecosystema",
            client_id: "pp-a",
        },
    ];

    fn key(byte: u8) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &[byte; 32])
    }

    fn mint(key: &hmac::Key, family_id: Uuid) -> String {
        let scope = parse_scope("openid orders:read").unwrap();
        RefreshToken::mint(key, BINDING, family_id, Uuid::now_v7(), 3, &scope, NONE)
            .unwrap()
            .0
    }

    fn authentic(key: &hmac::Key, token: &str) -> bool {
        RefreshToken::authenticate(key, BINDING, token).is_some()
    }

    /// Every string that differs from `token` in exactly one character, over the base64url
    /// alphabet and a few characters outside it.
    fn single_character_variants(token: &str) -> impl Iterator<Item = String> + '_ {
        const ALPHABET: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/. ";
        (0..token.len()).flat_map(move |at| {
            ALPHABET
                .iter()
                .filter(move |&&c| c != token.as_bytes()[at])
                .map(move |&c| {
                    let mut bytes = token.as_bytes().to_vec();
                    bytes[at] = c;
                    String::from_utf8(bytes).unwrap()
                })
        })
    }

    #[test]
    fn refresh_token_round_trips_and_authenticates() {
        let (key, family_id, sub) = (key(1), Uuid::now_v7(), Uuid::now_v7());
        let scope = parse_scope("openid orders:read").unwrap();
        let (token, hash) =
            RefreshToken::mint(&key, BINDING, family_id, sub, 7, &scope, NONE).unwrap();
        let parsed = RefreshToken::authenticate(&key, BINDING, &token).unwrap();
        assert_eq!(
            (parsed.family_id, parsed.sub, parsed.session_version),
            (family_id, sub, 7)
        );
        assert_eq!(scope_string(&parsed.scope), "openid orders:read");
        assert_eq!(parsed.hash, hash);
        assert_eq!(hash, TokenHash::of(token.as_bytes()));

        let (other, other_hash) =
            RefreshToken::mint(&key, BINDING, family_id, sub, 7, &scope, NONE).unwrap();
        assert_ne!(other, token);
        assert_ne!(other_hash, hash);
    }

    #[test]
    fn the_context_of_a_refresh_token_round_trips_under_the_tag() {
        let (key, scope) = (key(1), parse_scope("openid").unwrap());
        let context = RefreshContext {
            amr: vec!["pwd".to_owned(), "fed".to_owned()],
            resource: Some("https://mcp.example.com/mcp".to_owned()),
            jkt: Some("j".repeat(43)),
        };
        let mint = |context: &RefreshContext| {
            let (family_id, sub) = (Uuid::from_u128(1), Uuid::from_u128(2));
            RefreshToken::mint(&key, BINDING, family_id, sub, 1, &scope, context)
        };
        let (token, _) = mint(&context).unwrap();
        let parsed = RefreshToken::authenticate(&key, BINDING, &token).unwrap();
        assert_eq!(parsed.context, context);
        // Dropping the context, and with it every restriction in it, breaks the tag.
        let parts: Vec<&str> = token.split('.').collect();
        let stripped = format!("{}.{}.{}", parts[0], parts[1], parts[3]);
        assert!(!authentic(&key, &stripped));
    }

    /// Knowing a family id (or a whole token) is not enough to make another token this
    /// server accepts as its own.
    #[test]
    fn tokens_not_issued_by_this_realm_key_for_this_client_are_not_authentic() {
        let (key, family_id) = (key(1), Uuid::now_v7());
        let token = mint(&key, family_id);
        let parts: Vec<&str> = token.split('.').collect();
        let head = URL_SAFE_NO_PAD.decode(parts[0]).unwrap();
        let reassemble = |head: &[u8], scope: &str, tag: &str| {
            format!(
                "{}.{}.{tag}",
                URL_SAFE_NO_PAD.encode(head),
                URL_SAFE_NO_PAD.encode(scope)
            )
        };
        assert_eq!(reassemble(&head, "openid orders:read", parts[2]), token);

        // The right family id with made-up bytes after it.
        let mut garbage = head.clone();
        garbage[16..].fill(0x41);
        // Each field changed on its own, the tag kept.
        let mut other_family = head.clone();
        other_family[..16].copy_from_slice(Uuid::now_v7().as_bytes());
        let mut other_sub = head.clone();
        other_sub[16..32].copy_from_slice(Uuid::now_v7().as_bytes());
        let mut other_version = head.clone();
        other_version[39] ^= 1;
        let mut other_nonce = head.clone();
        other_nonce[REFRESH_HEAD_LEN - 1] ^= 1;
        let forgeries = [
            reassemble(&garbage, "openid orders:read", parts[2]),
            reassemble(
                &garbage,
                "openid orders:read",
                &URL_SAFE_NO_PAD.encode([0u8; 32]),
            ),
            reassemble(&other_family, "openid orders:read", parts[2]),
            reassemble(&other_sub, "openid orders:read", parts[2]),
            reassemble(&other_version, "openid orders:read", parts[2]),
            reassemble(&other_nonce, "openid orders:read", parts[2]),
            reassemble(&head, "openid orders:read admin:all", parts[2]),
            reassemble(&head, "openid", parts[2]),
        ];
        for forged in forgeries {
            assert!(!authentic(&key, &forged), "{forged}");
        }

        assert!(authentic(&key, &token));
        // Another realm's key, another realm id, another client.
        assert!(!authentic(&super::tests::key(2), &token));
        for binding in OTHER_BINDINGS {
            assert!(
                RefreshToken::authenticate(&key, binding, &token).is_none(),
                "{binding:?}"
            );
        }
        // A refresh token is not an authorization code, and the other way round.
        assert!(AuthorizationCode::authenticate(&key, BINDING, &token).is_none());
        let code = AuthorizationCode::mint(&key, BINDING, family_id, Uuid::now_v7()).unwrap();
        assert!(!authentic(&key, &code));
    }

    /// Audit round 2, blocker 2: the tag and the stored hash are both over the token string
    /// as issued, so no other spelling of the same fields gets as far as the hash
    /// comparison, where it would look like a rotated-away token and revoke the family.
    #[test]
    fn only_the_exact_issued_string_is_authentic() {
        let key = key(1);
        let token = mint(&key, Uuid::now_v7());
        let parts: Vec<&str> = token.split('.').collect();
        let (head, scope, tag) = (parts[0], parts[1], parts[2]);
        assert_eq!(
            URL_SAFE_NO_PAD.decode(scope).unwrap(),
            b"openid orders:read"
        );
        let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).unwrap();
        let respell_scope = |scope: &str| format!("{head}.{}.{tag}", URL_SAFE_NO_PAD.encode(scope));
        assert_eq!(respell_scope("openid orders:read"), token);

        // The last character of a 32-byte value carries two unused bits: `tag` with those
        // bits set decodes, leniently, to the same tag.
        let stray_bits = |part: &str| {
            const ALPHABET: &[u8] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let last = *part.as_bytes().last().unwrap();
            let index = ALPHABET.iter().position(|&c| c == last).unwrap();
            assert_eq!(
                index % 4,
                0,
                "canonical encodings leave the unused bits clear"
            );
            format!("{}{}", &part[..part.len() - 1], ALPHABET[index + 1] as char)
        };

        let variants = [
            // The same scope set, spelled differently.
            respell_scope("orders:read openid"),
            respell_scope("openid orders:read openid"),
            respell_scope("openid  orders:read"),
            respell_scope(" openid orders:read"),
            respell_scope("openid orders:read "),
            respell_scope("openid\torders:read"),
            respell_scope("OPENID ORDERS:READ"),
            // The same bytes in another base64 spelling.
            format!("{head}.{scope}.{}", URL_SAFE.encode(decode(tag))),
            format!("{head}.{scope}.{}", STANDARD.encode(decode(tag))),
            format!("{head}.{scope}.{}", stray_bits(tag)),
            format!("{head}=.{scope}.{tag}"),
            format!("{head}.{scope}=.{tag}"),
            format!("{head}.{scope}.{tag}="),
            // Whitespace, case and framing around the whole string.
            format!(" {token}"),
            format!("{token} "),
            format!("{token}\n"),
            format!("{token}."),
            format!(".{token}"),
            format!("{head}..{scope}.{tag}"),
            token.to_uppercase(),
            token.to_lowercase(),
            token.replace('.', " "),
            token[..token.len() - 1].to_owned(),
            format!("{token}A"),
        ];
        for variant in &variants {
            assert_ne!(variant, &token);
            assert!(!authentic(&key, variant), "{variant:?}");
        }
        // Exhaustively: no string one character away from the token is accepted.
        let mut tried = 0;
        for variant in single_character_variants(&token) {
            assert!(!authentic(&key, &variant), "{variant:?}");
            tried += 1;
        }
        assert!(tried > 5_000, "{tried}");
        assert!(authentic(&key, &token));
    }

    #[test]
    fn malformed_refresh_tokens_are_not_authentic() {
        let key = key(1);
        let long = "a".repeat(5000);
        let token = mint(&key, Uuid::now_v7());
        let truncated = &token[..token.len() - 2];
        let extra = format!("{token}.AAAA");
        for bad in [
            "",
            "abc",
            "abc.def",
            "abc.def.ghi",
            "..",
            "!!!.###.$$$",
            &long,
            truncated,
            &extra,
        ] {
            assert!(!authentic(&key, bad), "{bad:.20}");
        }
    }

    /// Audit round 2, blocker 1: a code carries its family and subject under the realm's
    /// tag, bound to the realm and the client, and only the issued string is accepted.
    #[test]
    fn authorization_code_carries_its_family_and_authenticates_only_as_issued() {
        let (key, family_id, sub) = (key(1), Uuid::now_v7(), Uuid::now_v7());
        let code = AuthorizationCode::mint(&key, BINDING, family_id, sub).unwrap();
        assert_eq!(
            AuthorizationCode::authenticate(&key, BINDING, &code),
            Some(AuthorizationCode { family_id, sub })
        );
        assert_ne!(
            AuthorizationCode::mint(&key, BINDING, family_id, sub).unwrap(),
            code
        );

        assert!(AuthorizationCode::authenticate(&super::tests::key(2), BINDING, &code).is_none());
        for binding in OTHER_BINDINGS {
            assert!(
                AuthorizationCode::authenticate(&key, binding, &code).is_none(),
                "{binding:?}"
            );
        }
        let (head, tag) = code.split_once('.').unwrap();
        let mut other_family = URL_SAFE_NO_PAD.decode(head).unwrap();
        other_family[..16].copy_from_slice(Uuid::now_v7().as_bytes());
        let long = "a".repeat(5000);
        for bad in [
            format!("{}.{tag}", URL_SAFE_NO_PAD.encode(&other_family)),
            format!("{head}.{}", URL_SAFE_NO_PAD.encode([0u8; 32])),
            head.to_owned(),
            format!("{code}="),
            format!(" {code}"),
            String::new(),
            "garbage".to_owned(),
            long,
        ] {
            assert!(
                AuthorizationCode::authenticate(&key, BINDING, &bad).is_none(),
                "{bad:.20}"
            );
        }
        for variant in single_character_variants(&code) {
            assert!(
                AuthorizationCode::authenticate(&key, BINDING, &variant).is_none(),
                "{variant:?}"
            );
        }
    }

    fn access(gty: GrantKind) -> AccessClaims {
        AccessClaims {
            iss: "https://auth.example.com/realms/ecosystem".to_owned(),
            sub: Uuid::from_u128(1),
            aud: "api:app-a".to_owned(),
            exp: 2,
            iat: 1,
            nbf: 1,
            jti: Uuid::from_u128(2),
            client_id: "app-a".to_owned(),
            scope: "openid".to_owned(),
            sv: None,
            fid: None,
            token_use: TokenUse::Access,
            gty,
            act: None,
            imp_ro: false,
            imp_id: None,
            nhi_kind: None,
            cnf: None,
        }
    }

    fn actor(n: u128, kind: ActKind, inner: Option<ActClaim>) -> ActClaim {
        ActClaim {
            sub: Uuid::from_u128(n),
            kind,
            realm: "ecosystem".to_owned(),
            act: inner.map(Box::new),
        }
    }

    /// A session token keeps the wire format it always had, and a token issued before the
    /// new claims existed still reads as a session token.
    #[test]
    fn session_tokens_carry_none_of_the_delegation_claims() {
        let claims = AccessClaims {
            sv: Some(3),
            fid: Some(Uuid::from_u128(9)),
            ..access(GrantKind::Session)
        };
        let wire = serde_json::to_value(&claims).unwrap();
        let mut keys: Vec<&str> = wire
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "aud",
                "client_id",
                "exp",
                "fid",
                "iat",
                "iss",
                "jti",
                "nbf",
                "scope",
                "sub",
                "sv",
                "token_use"
            ]
        );
        assert_eq!(wire["token_use"], "access");
        assert_eq!(
            serde_json::from_value::<AccessClaims>(wire).unwrap(),
            claims
        );
        assert!(matches!(
            claims.binding(),
            Some(TokenBinding::Session {
                session_version: 3,
                client_id: "app-a",
                ..
            })
        ));
    }

    #[test]
    fn delegation_claims_use_the_names_the_gateway_reads() {
        let claims = AccessClaims {
            sv: Some(1),
            imp_ro: true,
            imp_id: Some(Uuid::from_u128(7)),
            act: Some(actor(5, ActKind::AdminImpersonation, None)),
            ..access(GrantKind::Impersonation)
        };
        let wire = serde_json::to_value(&claims).unwrap();
        assert_eq!(wire["gty"], "impersonation");
        assert_eq!(wire["imp_ro"], true);
        assert_eq!(wire["act"]["kind"], "admin_impersonation");
        assert_eq!(wire["act"]["realm"], "ecosystem");
        assert!(wire.get("fid").is_none());
        assert!(wire["act"].get("act").is_none());

        let machine = AccessClaims {
            nhi_kind: Some(NhiKindClaim::AiAgent),
            ..access(GrantKind::ClientCredentials)
        };
        let wire = serde_json::to_value(&machine).unwrap();
        assert_eq!(wire["gty"], "client-credentials");
        assert_eq!(wire["nhi_kind"], "ai_agent");
        assert_eq!(wire["token_use"], "access");
        assert!(wire.get("sv").is_none() && wire.get("fid").is_none());
        assert_eq!(machine.binding(), Some(TokenBinding::Nhi));
    }

    /// Claims that do not fit together as one kind of token bind to nothing, so such a
    /// token is never live.
    #[test]
    #[expect(clippy::too_many_lines, reason = "one table of broken claim sets")]
    fn inconsistent_claims_have_no_binding() {
        let session = AccessClaims {
            sv: Some(1),
            fid: Some(Uuid::from_u128(9)),
            ..access(GrantKind::Session)
        };
        let impersonation = AccessClaims {
            sv: Some(1),
            imp_ro: true,
            imp_id: Some(Uuid::from_u128(7)),
            act: Some(actor(5, ActKind::AdminImpersonation, None)),
            ..access(GrantKind::Impersonation)
        };
        let machine = AccessClaims {
            nhi_kind: Some(NhiKindClaim::M2mClient),
            ..access(GrantKind::ClientCredentials)
        };
        let exchanged = AccessClaims {
            gty: GrantKind::TokenExchange,
            act: Some(actor(5, ActKind::AiAgent, None)),
            ..session.clone()
        };
        for good in [&session, &impersonation, &machine, &exchanged] {
            assert!(good.binding().is_some(), "{good:?}");
        }
        assert_eq!(
            exchanged.binding(),
            Some(TokenBinding::Exchange {
                family_id: Uuid::from_u128(9),
                session_version: 1,
                actors: vec![Uuid::from_u128(5)],
            })
        );

        let agent = || Some(actor(5, ActKind::AiAgent, None));
        let admin = || Some(actor(5, ActKind::AdminImpersonation, None));
        let four_deep = (1..=4).fold(None, |inner, n| Some(actor(n, ActKind::AiAgent, inner)));
        let broken = [
            // A session token is nobody's delegate and is never read-only.
            AccessClaims {
                act: agent(),
                ..session.clone()
            },
            AccessClaims {
                imp_ro: true,
                ..session.clone()
            },
            AccessClaims {
                fid: None,
                ..session.clone()
            },
            AccessClaims {
                sv: None,
                ..session.clone()
            },
            AccessClaims {
                nhi_kind: Some(NhiKindClaim::AiAgent),
                ..session
            },
            // An impersonation token is read-only, names its session and exactly one admin.
            AccessClaims {
                imp_ro: false,
                ..impersonation.clone()
            },
            AccessClaims {
                imp_id: None,
                ..impersonation.clone()
            },
            AccessClaims {
                act: None,
                ..impersonation.clone()
            },
            AccessClaims {
                act: agent(),
                ..impersonation.clone()
            },
            AccessClaims {
                fid: Some(Uuid::from_u128(9)),
                ..impersonation.clone()
            },
            AccessClaims {
                act: Some(actor(6, ActKind::AdminImpersonation, admin())),
                ..impersonation
            },
            // A machine token has no session, no actor and says what it is.
            AccessClaims {
                nhi_kind: None,
                ..machine.clone()
            },
            AccessClaims {
                sv: Some(1),
                ..machine.clone()
            },
            AccessClaims {
                act: agent(),
                ..machine.clone()
            },
            AccessClaims {
                imp_ro: true,
                ..machine
            },
            // An exchanged token keeps its session, never impersonates, and is not too deep.
            AccessClaims {
                fid: None,
                ..exchanged.clone()
            },
            AccessClaims {
                act: admin(),
                ..exchanged.clone()
            },
            AccessClaims {
                imp_ro: true,
                ..exchanged.clone()
            },
            AccessClaims {
                act: four_deep,
                ..exchanged
            },
        ];
        for (n, claims) in broken.iter().enumerate() {
            assert_eq!(claims.binding(), None, "#{n}: {claims:?}");
        }
    }

    #[test]
    fn sensitive_values_are_never_printed() {
        let secret = Sensitive::new("eyJhbGciOiJFZERTQSJ9.payload.signature");
        for rendered in [format!("{secret:?}"), format!("{secret:#?}")] {
            assert_eq!(rendered, "[REDACTED]");
        }
        assert_eq!(secret.expose(), "eyJhbGciOiJFZERTQSJ9.payload.signature");
    }

    #[test]
    fn scope_list_rejects_empty_and_malformed_tokens() {
        assert!(parse_scope("openid  profile").is_none());
        assert!(parse_scope("openid \"x\"").is_none());
        assert_eq!(parse_scope("").map(|s| s.len()), Some(0));
    }
}
