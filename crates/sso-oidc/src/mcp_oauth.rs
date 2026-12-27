//! What an MCP deployment needs of its authorization server beyond OAuth 2.1:
//!
//! - RFC 8707 resource indicators. `resource` names the one API a token is for: an audience
//!   registered in the realm, compared as an exact string, that is the client's own or on
//!   its `allowed_exchange_auds` list. It becomes the `aud` of the access token and stays
//!   bound to the authorization code and the refresh token family.
//! - RFC 9728 protected resource metadata, for the resource server to publish.
//! - Client ID Metadata Documents, validated only. What is issued refers to registered
//!   clients by foreign key, so `/authorize` does not accept such a client id by itself,
//!   and discovery does not say it does.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use sso_domain::{Audience, RedirectUriValidator, Scope};

use crate::backchannel::{
    BackchannelLogoutDispatcher, LogoutTarget, PlainHttpTransport, parse_logout_uri,
};
use crate::client::RegisteredClient;
use crate::dpop_rar::is_sha256_base64url;
use crate::error::{ErrorCode, OAuthError};
use crate::params::Params;
use crate::state::OidcState;

pub(crate) fn invalid_target() -> OAuthError {
    OAuthError::new(
        ErrorCode::InvalidTarget,
        "the resource or audience is unknown or not allowed for this client",
    )
}

/// `uri` as a resource indicator: absolute, `https`, no fragment, no credentials.
/// `allow_loopback` also takes `http` to this machine
/// ([`OidcConfig::allow_loopback_resources`](crate::OidcConfig::allow_loopback_resources)).
pub(crate) fn parse_resource(uri: &str, allow_loopback: bool) -> Result<Audience, OAuthError> {
    let (https, host, _, path) = parse_logout_uri(uri).map_err(|_| invalid_target())?;
    if !is_path_and_query(&path) {
        return Err(invalid_target());
    }
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    if !(https || (allow_loopback && loopback)) {
        return Err(invalid_target());
    }
    Audience::new(uri).map_err(|_| invalid_target())
}

/// Whether `text` is made of what RFC 3986 allows in a path and query: `pchar`, `/` and `?`,
/// with every `%` followed by two hexadecimal digits.
fn is_path_and_query(text: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&b);
    let mut rest = text.bytes();
    while let Some(byte) = rest.next() {
        let mut hex = || rest.next().is_some_and(|b| b.is_ascii_hexdigit());
        if !(plain(byte) || (byte == b'%' && hex() && hex())) {
            return false;
        }
    }
    true
}

/// The `resource` of an authorization request, if `client` may ask for it.
pub(crate) fn authorized_resource(
    client: &RegisteredClient,
    params: &Params,
    allow_loopback: bool,
) -> Result<Option<Audience>, OAuthError> {
    let Some(uri) = params.get("resource") else {
        return Ok(None);
    };
    let resource = parse_resource(uri, allow_loopback)?;
    if client.may_target(&resource) {
        Ok(Some(resource))
    } else {
        Err(invalid_target())
    }
}

/// The resource of a token request on a grant that is bound to `bound`. The request may
/// repeat it and may not change it; a grant without one is for the client's own API.
pub(crate) fn granted_resource(
    client: &RegisteredClient,
    params: &Params,
    bound: Option<&Audience>,
    allow_loopback: bool,
) -> Result<Option<Audience>, OAuthError> {
    if let Some(uri) = params.get("resource")
        && parse_resource(uri, allow_loopback)? != *bound.unwrap_or(&client.audience)
    {
        return Err(invalid_target());
    }
    Ok(bound.cloned())
}

/// The one target of a token exchange or machine token request, named as `audience`, as
/// `resource`, or as both if they agree.
pub(crate) fn requested_audience(
    params: &Params,
    allow_loopback: bool,
) -> Result<&str, OAuthError> {
    let Some(uri) = params.get("resource") else {
        return params.require("audience");
    };
    parse_resource(uri, allow_loopback)?;
    match params.get("audience") {
        Some(audience) if audience != uri => Err(invalid_target()),
        _ => Ok(uri),
    }
}

/// An RFC 9728 document, for the resource server to serve at
/// `/.well-known/oauth-protected-resource`, followed by the path of `resource`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: [String; 1],
    scopes_supported: Vec<String>,
    bearer_methods_supported: [&'static str; 1],
    dpop_signing_alg_values_supported: [&'static str; 2],
}

impl OidcState {
    /// The metadata document of the API `resource`, whose tokens `realm` issues.
    ///
    /// # Errors
    /// `not_found` if the realm is not served, `invalid_target` if `resource` is not a
    /// resource indicator.
    pub fn protected_resource_metadata<'a>(
        &self,
        realm: &str,
        resource: &str,
        scopes: impl IntoIterator<Item = &'a Scope>,
    ) -> Result<ProtectedResourceMetadata, OAuthError> {
        self.realm(realm)?;
        let resource = parse_resource(resource, self.inner().allow_loopback_resources)?;
        Ok(ProtectedResourceMetadata {
            resource: resource.as_str().to_owned(),
            authorization_servers: [self.issuer(realm)],
            scopes_supported: scopes.into_iter().map(|s| s.as_str().to_owned()).collect(),
            bearer_methods_supported: ["header"],
            dpop_signing_alg_values_supported: ["EdDSA", "ES256"],
        })
    }
}

/// Largest client metadata document that is read.
pub const MAX_CLIENT_METADATA_BYTES: usize = 5 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a client id URL or its document is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientMetadataError {
    /// Not `https`, no path, or a query, fragment, credentials or dot segments.
    InvalidClientId,
    /// The host is, or resolves to, an address that is not public, or does not resolve.
    ForbiddenHost,
    /// No answer in time, or not a 200.
    Unavailable,
    TooLarge,
    /// Not a JSON object of the expected shape; a repeated member is one reason.
    Malformed,
    ClientIdMismatch,
    /// The client has a secret or an authentication method: only `none` is taken.
    NotPublicClient,
    /// No authorization code flow, or no usable redirect URI.
    UnsupportedFlow,
    RedirectUriNotListed,
    PkceRequired,
}

/// The future of one fetch: the body of a 200 answer.
pub type ClientMetadataFetch<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<u8>, ClientMetadataError>> + Send + 'a>>;

/// Carries one `GET` to `target.addr`, over TLS verified against `target.host`. It must not
/// resolve the name again, must not follow a redirect, and must stop reading after
/// [`MAX_CLIENT_METADATA_BYTES`] + 1 bytes.
pub trait ClientMetadataFetcher: Send + Sync + std::fmt::Debug {
    fn fetch<'a>(&'a self, target: &'a LogoutTarget) -> ClientMetadataFetch<'a>;
}

/// A public client described by a document at its own client id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientMetadata {
    pub client_id: String,
    /// For display only: nothing vouches for it.
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
}

#[derive(Deserialize)]
struct Document {
    client_id: String,
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    client_secret: Option<IgnoredAny>,
    client_secret_expires_at: Option<IgnoredAny>,
}

impl ClientMetadata {
    /// Fetches the document `client_id` names and validates it. The host is resolved here,
    /// every address must be public, and `fetcher` is given the one to connect to.
    ///
    /// # Errors
    /// The [`ClientMetadataError`] of the first check that fails.
    pub async fn resolve(
        fetcher: &dyn ClientMetadataFetcher,
        client_id: &str,
    ) -> Result<Self, ClientMetadataError> {
        check_client_id_url(client_id)?;
        // The one resolver for URLs others chose. Its transport is not used.
        let resolver = BackchannelLogoutDispatcher::new(Arc::new(PlainHttpTransport));
        let answer = tokio::time::timeout(FETCH_TIMEOUT, async {
            let target = resolver.resolve(client_id).await;
            let target = target.map_err(|_| ClientMetadataError::ForbiddenHost)?;
            fetcher.fetch(&target).await
        });
        let body = answer.await;
        Self::from_document(
            client_id,
            &body.map_err(|_| ClientMetadataError::Unavailable)??,
        )
    }

    /// Validates `body` as the document of `client_id`.
    ///
    /// # Errors
    /// The [`ClientMetadataError`] of the first check that fails.
    pub fn from_document(client_id: &str, body: &[u8]) -> Result<Self, ClientMetadataError> {
        use ClientMetadataError as E;
        check_client_id_url(client_id)?;
        if body.len() > MAX_CLIENT_METADATA_BYTES {
            return Err(E::TooLarge);
        }
        // serde refuses a repeated member of a struct, so no two parsers can disagree.
        let document: Document = serde_json::from_slice(body).map_err(|_| E::Malformed)?;
        if document.client_id != client_id {
            return Err(E::ClientIdMismatch);
        }
        // Without the member the method is `client_secret_basic` (RFC 7591 §2).
        if document.token_endpoint_auth_method.as_deref() != Some("none")
            || document.client_secret.is_some()
            || document.client_secret_expires_at.is_some()
        {
            return Err(E::NotPublicClient);
        }
        let lists = |values: &Option<Vec<String>>, wanted: &str| {
            (values.as_ref()).is_none_or(|values| values.iter().any(|value| value == wanted))
        };
        if !lists(&document.grant_types, "authorization_code")
            || !lists(&document.response_types, "code")
            || document.redirect_uris.is_empty()
            || (document.redirect_uris.iter())
                .any(|uri| RedirectUriValidator::validate_shape(uri).is_err())
        {
            return Err(E::UnsupportedFlow);
        }
        Ok(Self {
            client_id: document.client_id,
            client_name: document.client_name,
            redirect_uris: document.redirect_uris,
        })
    }

    /// Checks the parts of an authorization request that depend on the document: the exact
    /// redirect URI, and PKCE with `S256`, which such a client cannot do without.
    ///
    /// # Errors
    /// [`ClientMetadataError::RedirectUriNotListed`] (never redirect then) or
    /// [`ClientMetadataError::PkceRequired`].
    pub fn check_request(
        &self,
        redirect_uri: &str,
        code_challenge: Option<&str>,
        code_challenge_method: Option<&str>,
    ) -> Result<(), ClientMetadataError> {
        RedirectUriValidator::validate_exact(&self.redirect_uris, redirect_uri)
            .map_err(|_| ClientMetadataError::RedirectUriNotListed)?;
        if code_challenge_method == Some("S256") && code_challenge.is_some_and(is_sha256_base64url)
        {
            Ok(())
        } else {
            Err(ClientMetadataError::PkceRequired)
        }
    }
}

fn check_client_id_url(client_id: &str) -> Result<(), ClientMetadataError> {
    let invalid = ClientMetadataError::InvalidClientId;
    let (https, ..) = parse_logout_uri(client_id).map_err(|_| invalid)?;
    let lower = client_id.to_ascii_lowercase().replace("%2e", ".");
    let path = lower
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/'));
    let (_, path) = path.ok_or(invalid)?;
    if !https || lower.contains('?') || path.split('/').any(|part| part == "." || part == "..") {
        return Err(invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::json;
    use sso_domain::Scope;
    use time::OffsetDateTime;

    use super::{
        ClientMetadata, ClientMetadataError as E, ClientMetadataFetch, ClientMetadataFetcher,
        MAX_CLIENT_METADATA_BYTES, parse_resource, requested_audience,
    };
    use crate::LogoutTarget;
    use crate::error::ErrorCode;
    use crate::params::Params;

    #[test]
    fn a_resource_is_an_absolute_https_uri_without_fragment() {
        let good = "https://mcp.example.com https://mcp.example.com:8443/a?tenant=1 \
            https://[2001:db8::1]:8443/v1 https://mcp.example.com/%7Ea/b%2Fc?d=%ED%95%9C";
        for good in good.split(' ') {
            assert_eq!(parse_resource(good, false).unwrap().as_str(), good);
        }
        let bad = "mcp.example.com /mcp api:orders http://mcp.example.com \
            http://127.0.0.1:9000/mcp https://mcp.example.com/mcp#part \
            https://user:pw@mcp.example.com/ https:///mcp https://*.example.com \
            https://[invalid]/v1 https://[]/v1 https://[::1/v1 https://::1]/v1 \
            https://[2001:db8::1%25en0]/v1 https://[127.0.0.1]/v1 https://a[::1]/v1 \
            https://mcp.example.com/%GG https://mcp.example.com/% \
            https://mcp.example.com/%2 https://mcp.example.com/a?b=%zz \
            https://mcp.example.com/%%41 https://mcp.example.com/[a] \
            https://mcp.example.com/{a} https://mcp.example.com/a|b \
            https://mcp.example.com:+443/ https://mcp.example.com:/";
        let long = format!("https://mcp.example.com/{}", "a".repeat(300));
        for bad in (bad.split(' ')).chain(["", "https://mcp.example.com/a b", &long]) {
            let error = parse_resource(bad, false).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidTarget, "{bad}");
        }
        assert!(parse_resource("http://127.0.0.1:9000/mcp", true).is_ok());
        assert!(parse_resource("http://127.0.0.1.example.com/", true).is_err());
        assert!(parse_resource("http://mcp.example.com/", true).is_err());
    }

    #[test]
    fn audience_and_resource_must_name_one_target() {
        let api = "https://mcp.example.com/mcp";
        let ask = |pairs: &[(&str, &str)]| {
            let owned = pairs.iter().map(|(k, v)| ((*k).into(), (*v).into()));
            let params = Params::from_pairs(owned.collect()).unwrap();
            let target = requested_audience(&params, false).map(str::to_owned);
            target.map_err(|error| error.code)
        };
        let (resource, other) = (("resource", api), ("audience", "api:x"));
        assert_eq!(ask(&[resource]), Ok(api.to_owned()));
        assert_eq!(ask(&[resource, ("audience", api)]), Ok(api.to_owned()));
        assert_eq!(ask(&[other]), Ok("api:x".to_owned()));
        assert_eq!(ask(&[resource, other]), Err(ErrorCode::InvalidTarget));
        assert_eq!(ask(&[]), Err(ErrorCode::InvalidRequest));
    }

    #[tokio::test]
    async fn protected_resource_metadata_points_at_the_realm_issuer() {
        let state = crate::tests::state(OffsetDateTime::now_utc());
        let scopes = [Scope::new("orders:read").unwrap()];
        let build = |resource| state.protected_resource_metadata("ecosystem", resource, &scopes);
        let expected = json!({
            "resource": "https://mcp.example.com/mcp",
            "authorization_servers": ["https://auth.example.com/realms/ecosystem"],
            "scopes_supported": ["orders:read"],
            "bearer_methods_supported": ["header"],
            "dpop_signing_alg_values_supported": ["EdDSA", "ES256"],
        });
        let metadata = build("https://mcp.example.com/mcp").unwrap();
        assert_eq!(serde_json::to_value(&metadata).unwrap(), expected);
        assert!(build("http://mcp.example.com").is_err());
    }

    const CLIENT_ID: &str = "https://client.example.com/oauth/client.json";
    const CALLBACK: &str = "http://127.0.0.1:33418/callback";

    /// A valid document with the members of `overrides` (JSON) in place of its own.
    fn document(overrides: &str) -> Vec<u8> {
        let mut document = json!({
            "client_id": CLIENT_ID,
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
        });
        let overrides: serde_json::Map<_, _> = serde_json::from_str(overrides).unwrap();
        document.as_object_mut().unwrap().extend(overrides);
        serde_json::to_vec(&document).unwrap()
    }

    #[test]
    fn a_metadata_document_must_describe_a_public_client_at_its_own_url() {
        let long = format!(r#"{{"x":"{}"}}"#, "n".repeat(MAX_CLIENT_METADATA_BYTES));
        let private = r#"{"token_endpoint_auth_method":"client_secret_post"}
            {"token_endpoint_auth_method":null}
            {"client_secret":"s"}"#;
        let unsupported = r#"{"grant_types":["client_credentials"]}
            {"response_types":["token"]}
            {"redirect_uris":[]}
            {"redirect_uris":["http://evil.example/cb"]}"#;
        let elsewhere = r#"{"client_id":"https://client.example.com/"}"#;
        for (overrides, error) in [
            (elsewhere, E::ClientIdMismatch),
            (private, E::NotPublicClient),
            (unsupported, E::UnsupportedFlow),
            (r#"{"redirect_uris":"x"}"#, E::Malformed),
            (&long, E::TooLarge),
        ] {
            for overrides in overrides.lines() {
                let refused = ClientMetadata::from_document(CLIENT_ID, &document(overrides));
                assert_eq!(refused, Err(error), "{overrides:.60}");
            }
        }
        // Two members of one name: which one counts would depend on the parser.
        let text = String::from_utf8(document("{}")).unwrap();
        let twice = text.replacen('{', "{\"client_id\":\"https://evil.example/c\",", 1);
        let refused = ClientMetadata::from_document(CLIENT_ID, twice.as_bytes());
        assert_eq!(refused, Err(E::Malformed));

        let client = ClientMetadata::from_document(CLIENT_ID, &document("{}")).unwrap();
        let challenge = Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let check = |uri, challenge, method| client.check_request(uri, challenge, method);
        assert_eq!(check(CALLBACK, challenge, Some("S256")), Ok(()));
        let elsewhere = check("http://127.0.0.1:1/callback", challenge, Some("S256"));
        assert_eq!(elsewhere, Err(E::RedirectUriNotListed));
        for method in [None, Some("plain")] {
            assert_eq!(check(CALLBACK, challenge, method), Err(E::PkceRequired));
        }
        assert_eq!(check(CALLBACK, None, Some("S256")), Err(E::PkceRequired));
    }

    #[derive(Debug, Default)]
    struct Recorder(Mutex<Vec<LogoutTarget>>, Vec<u8>);

    impl ClientMetadataFetcher for Recorder {
        fn fetch<'a>(&'a self, target: &'a LogoutTarget) -> ClientMetadataFetch<'a> {
            self.0.lock().unwrap().push(target.clone());
            Box::pin(std::future::ready(Ok(self.1.clone())))
        }
    }

    #[tokio::test]
    async fn only_public_https_hosts_are_ever_fetched_and_the_address_is_pinned() {
        let fetcher = Recorder::default();
        let malformed = "miniapp-commerce http://a.example.com/c https://a.example.com \
            https://a.example.com?x=/a https://a.example.com/c?x=1 https://a.example.com/c#f \
            https://u:p@a.example.com/c https://a.example.com/a/../c \
            https://a.example.com/a/%2E%2e/c";
        let internal = "https://127.0.0.1/c https://localhost/c https://10.0.0.8/c \
            https://169.254.169.254/latest/meta-data https://[::1]/c https://[fd00::1]/c \
            https://[::ffff:10.0.0.8]/c";
        let malformed = malformed.split(' ').map(|url| (url, E::InvalidClientId));
        for (url, error) in malformed.chain(internal.split(' ').map(|url| (url, E::ForbiddenHost)))
        {
            let resolved = ClientMetadata::resolve(&fetcher, url).await;
            assert_eq!(resolved, Err(error), "{url}");
        }
        assert!(fetcher.0.lock().unwrap().is_empty(), "nothing was fetched");

        // A literal public address needs no DNS; the fetcher never opens a connection here.
        let client_id = "https://8.8.8.8/client.json";
        let body = document(&format!(r#"{{"client_id":"{client_id}"}}"#));
        let fetcher = Recorder(Mutex::default(), body);
        let client = ClientMetadata::resolve(&fetcher, client_id).await.unwrap();
        assert_eq!(client.client_id, client_id);
        let targets = fetcher.0.lock().unwrap();
        assert_eq!(targets[0].addr, "8.8.8.8:443".parse().unwrap());
        assert_eq!(targets[0].path, "/client.json");
        assert!(targets[0].https);
    }
}
