//! Resource servers for `serve`: who may ask `/oauth2/introspect` about a token, and about
//! which tokens.
//!
//! Off unless `serve` is told where the registry is ([`ENV_RESOURCE_SERVERS_DIR`]). Then the
//! directory holds one file, [`RESOURCE_SERVERS_FILE`], a JSON list with one entry per
//! credential:
//!
//! ```json
//! [{"realm": "ecosystem",
//!   "audience": "api:orders",
//!   "secret_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}]
//! ```
//!
//! A resource server authenticates with `Authorization: Bearer <secret>` (RFC 7662 §2.1).
//! Its secret is 32 to 512 bytes it generated at random (`openssl rand -base64 32`); the
//! file holds only the SHA-256 of it, in hex, so reading the file gives nobody a credential.
//! A secret that is not random is not protected by that: the digest is unsalted.
//!
//! Whoever presents the secret is the resource server of that entry: introspection answers
//! for its `realm` only, and only about access tokens whose `aud` is its `audience`. Nothing
//! else in a request says who the caller is, and no header or parameter is read for it. Two
//! entries may share an audience (a secret being rotated); no two may share a digest.
//!
//! The file is read once at startup under the rules of the machine identity keys
//! ([`super::nhi`]): a regular file only its owner can reach (`0600` or `0400`), at most
//! 64 KiB, with no symbolic link in it, its directory or any directory above. A change
//! takes effect at the next start.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use axum::middleware::Next;
use axum::response::Response;
use serde::Deserialize;
use sso_crypto::hash::{constant_time_eq, sha256};
use sso_domain::{Audience, RealmId};
use sso_oidc::{IntrospectCaller, IntrospectCallerKind};

use super::ServeError;
use super::keyfile::UNREADABLE;
use crate::nofollow::{self, Missing};

/// Environment variable naming the directory that holds [`RESOURCE_SERVERS_FILE`]. Unset or
/// empty: nobody is authenticated for introspection.
pub const ENV_RESOURCE_SERVERS_DIR: &str = "RUSTSSO_RESOURCE_SERVERS_DIR";

/// Name of the registry file inside the directory.
pub const RESOURCE_SERVERS_FILE: &str = "resource-servers.json";

/// Largest registry file read.
const MAX_REGISTRY_BYTES: u64 = 64 * 1024;

/// Shortest and longest secret that is looked up at all.
const SECRET_BYTES: std::ops::RangeInclusive<usize> = 32..=512;

/// Reads [`RESOURCE_SERVERS_FILE`] in `dir`, which is reached from the root without
/// following a link ([`nofollow::open_dir`]); the file is opened relative to that handle
/// with `O_NOFOLLOW`, and checked on the handle it is then read from: a regular file whose
/// mode has no bit beyond read and write for its owner.
#[cfg(unix)]
fn read_registry(dir: &Path) -> Result<Vec<u8>, &'static str> {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;

    use rustix::fs::{Mode, OFlags, openat};
    use rustix::io::Errno;

    let handle = nofollow::open_dir(dir, Missing::Refuse).map_err(|err| match err.kind() {
        std::io::ErrorKind::InvalidInput => {
            "the path goes through a symbolic link or something that is not a directory"
        }
        _ => UNREADABLE,
    })?;
    // NONBLOCK: a FIFO somebody planted must not hang the start; it is refused below.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let opened =
        openat(&handle, RESOURCE_SERVERS_FILE, flags, Mode::empty()).map_err(|err| match err {
            Errno::LOOP | Errno::MLINK => "the file is a symbolic link",
            _ => UNREADABLE,
        })?;
    let file = std::fs::File::from(opened);
    let metadata = file.metadata().map_err(|_| UNREADABLE)?;
    if !metadata.file_type().is_file() {
        return Err("the file is not a regular file");
    }
    if metadata.permissions().mode() & 0o177 != 0 {
        return Err(
            "the file is executable or accessible to group or others (its mode must be 0600 or 0400)",
        );
    }
    if metadata.len() > MAX_REGISTRY_BYTES {
        return Err("the file is too large to be a resource server registry");
    }
    let mut content = Vec::new();
    let read = file.take(MAX_REGISTRY_BYTES).read_to_end(&mut content);
    read.map(|_| content).map_err(|_| UNREADABLE)
}

/// Without a way to check who can read the file, it is not used.
#[cfg(not(unix))]
fn read_registry(_dir: &Path) -> Result<Vec<u8>, &'static str> {
    Err("this platform cannot check who may read a key file")
}

/// The bytes of a SHA-256 written as 64 hex digits.
fn digest_from_hex(hex: &str) -> Option<[u8; 32]> {
    let nibble = |digit: u8| char::from(digit).to_digit(16);
    let mut digest = [0u8; 32];
    let (pairs, []) = hex.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != digest.len() {
        return None;
    }
    for (byte, [high, low]) in digest.iter_mut().zip(pairs) {
        *byte = u8::try_from(nibble(*high)? << 4 | nibble(*low)?).ok()?;
    }
    Some(digest)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    realm: String,
    audience: String,
    secret_sha256: String,
}

struct ResourceServer {
    realm: RealmId,
    audience: Audience,
    secret_sha256: [u8; 32],
}

/// The resource servers that may introspect, as loaded at startup: what each credential is
/// bound to.
#[derive(Clone)]
pub struct ResourceServerRegistry {
    servers: Arc<[ResourceServer]>,
}

/// How many credentials each realm has; neither a digest nor the audience it is bound to.
impl fmt::Debug for ResourceServerRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut credentials: BTreeMap<&str, usize> = BTreeMap::new();
        for server in self.servers.iter() {
            *credentials.entry(server.realm.as_str()).or_default() += 1;
        }
        f.debug_struct("ResourceServerRegistry")
            .field("credentials", &credentials)
            .finish()
    }
}

impl ResourceServerRegistry {
    /// Reads [`RESOURCE_SERVERS_FILE`] in `dir` for a server of `realms`.
    ///
    /// # Errors
    ///
    /// [`ServeError::InvalidSetting`] if `dir` has a `..` component. [`ServeError::Secret`]
    /// if a component of `dir` is a symbolic link, if the file is missing, a link, larger
    /// than 64 KiB, executable or reachable by group or others, or if it is not a list of
    /// `{realm, audience, secret_sha256}` in which every realm is one of `realms`, every
    /// audience is a valid `aud`, and every digest is 64 hex digits listed once.
    pub fn load(dir: &Path, realms: &BTreeSet<String>) -> Result<Self, ServeError> {
        nofollow::components_from_root(dir).map_err(|_| {
            let reason = "it must not contain a `..` component";
            ServeError::InvalidSetting(ENV_RESOURCE_SERVERS_DIR, reason)
        })?;
        let unusable = |reason| ServeError::Secret {
            file: RESOURCE_SERVERS_FILE.to_owned(),
            reason,
        };
        let raw = read_registry(dir).map_err(unusable)?;
        let entries: Vec<Entry> = serde_json::from_slice(&raw)
            .map_err(|_| unusable("it is not a JSON list of {realm, audience, secret_sha256}"))?;
        let mut servers: Vec<ResourceServer> = Vec::with_capacity(entries.len());
        for entry in entries {
            let realm = RealmId::new(entry.realm)
                .ok()
                .filter(|realm| realms.contains(realm.as_str()))
                .ok_or(unusable("an entry names a realm that is not served"))?;
            let audience = Audience::new(entry.audience)
                .map_err(|_| unusable("an audience is not a valid `aud`"))?;
            let secret_sha256 = digest_from_hex(&entry.secret_sha256)
                .ok_or(unusable("a secret_sha256 is not a SHA-256 in hex"))?;
            if servers
                .iter()
                .any(|other| other.secret_sha256 == secret_sha256)
            {
                return Err(unusable("a secret_sha256 is listed twice"));
            }
            servers.push(ResourceServer {
                realm,
                audience,
                secret_sha256,
            });
        }
        Ok(Self {
            servers: servers.into(),
        })
    }

    /// The registry [`ENV_RESOURCE_SERVERS_DIR`] names, or `None` if it is unset or empty.
    ///
    /// # Errors
    ///
    /// Those of [`Self::load`]: a directory that is named must be usable.
    pub fn from_env(realms: &BTreeSet<String>) -> Result<Option<Self>, ServeError> {
        std::env::var_os(ENV_RESOURCE_SERVERS_DIR)
            .filter(|dir| !dir.is_empty())
            .map(|dir| Self::load(Path::new(&dir), realms))
            .transpose()
    }

    /// The realm and the audience of every credential, for the admin API. Nothing of a secret.
    pub(super) fn audiences(&self) -> impl Iterator<Item = (&str, &str)> {
        let servers = self.servers.iter();
        servers.map(|server| (server.realm.as_str(), server.audience.as_str()))
    }

    /// The resource server `headers` authenticate: exactly one `Authorization` header, of
    /// the `Bearer` scheme, carrying a registered secret. Its digest is compared with every
    /// registered one, each in constant time, whether or not one has matched already.
    fn authenticate(&self, headers: &HeaderMap) -> Option<IntrospectCaller> {
        let mut presented = headers.get_all(AUTHORIZATION).iter();
        let (Some(value), None) = (presented.next(), presented.next()) else {
            return None;
        };
        let (scheme, secret) = value.to_str().ok()?.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("Bearer") || !SECRET_BYTES.contains(&secret.len()) {
            return None;
        }
        let digest = sha256(secret.as_bytes());
        let mut found = None;
        for server in self.servers.iter() {
            if constant_time_eq(&server.secret_sha256, &digest) {
                found = Some(server);
            }
        }
        found.map(|server| IntrospectCaller {
            realm: server.realm.clone(),
            kind: IntrospectCallerKind::ResourceServer {
                audience: server.audience.clone(),
            },
        })
    }
}

/// Whether `path` is `/realms/{realm}/oauth2/introspect`.
fn is_introspection(path: &str) -> bool {
    path.strip_prefix("/realms/")
        .and_then(|rest| rest.strip_suffix("/oauth2/introspect"))
        .is_some_and(|realm| !realm.contains('/'))
}

/// The layer that speaks for the caller of an introspection request: the resource server
/// its credential authenticates, or nobody, in which case the endpoint answers 401. The
/// realm the caller is bound to is checked by the endpoint against the one it is asked for.
pub(super) async fn layer(
    State(registry): State<ResourceServerRegistry>,
    mut request: Request,
    next: Next,
) -> Response {
    if is_introspection(request.uri().path()) {
        let caller = registry.authenticate(request.headers());
        let extensions = request.extensions_mut();
        // Whatever a layer outside this one put there is not this layer's finding.
        extensions.remove::<IntrospectCaller>();
        if let Some(caller) = caller {
            extensions.insert(caller);
        }
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_introspection_endpoint_of_a_realm_is_authenticated() {
        assert!(is_introspection("/realms/ecosystem/oauth2/introspect"));
        for path in [
            "/realms/ecosystem/oauth2/token",
            "/realms/ecosystem/oauth2/introspect/",
            "/realms/a/b/oauth2/introspect",
            "/realms/oauth2/introspect",
            "/oauth2/introspect",
        ] {
            assert!(!is_introspection(path), "{path}");
        }
    }

    #[test]
    fn a_digest_is_exactly_sixty_four_hex_digits() {
        let hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        assert_eq!(digest_from_hex(hex), Some(sha256(b"test")));
        assert_eq!(digest_from_hex(&hex.to_uppercase()), Some(sha256(b"test")));
        for malformed in [
            hex[..62].to_owned(),
            format!("{hex}00"),
            hex.replace('9', "+"),
        ] {
            assert_eq!(digest_from_hex(&malformed), None, "{malformed}");
        }
    }
}
