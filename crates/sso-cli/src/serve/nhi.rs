//! Machine identities for `serve`: whose public keys authenticate `client_credentials`
//! (`private_key_jwt`), and where an assertion's `jti` is claimed.
//!
//! Off unless `serve` is told where the keys are ([`ENV_NHI_KEYS_DIR`]). Then the directory
//! holds one file, [`NHI_KEYS_FILE`], a JSON list with one entry per identity:
//!
//! ```json
//! [{"realm": "ecosystem",
//!   "nhi_id": "0193b6f0-7c1e-7a52-9d3b-2f4c8e6a1b05",
//!   "keys": [{"kty": "OKP", "crv": "Ed25519", "x": "..."}]}]
//! ```
//!
//! Only public keys go in it; the private halves never leave their identities. It is read
//! once at startup: a regular file only its owner can reach (`0600` or `0400`), at most
//! 64 KiB, which is a few hundred identities. Neither the file nor the directory nor any
//! directory above it, up to the root, may be a symbolic link: the path is walked one
//! component at a time and nothing is followed. A change takes effect at the next start.
//!
//! With keys comes the [`PgJtiReplayStore`]: claims are rows in the database, so an
//! assertion spent on one instance, or before a restart, stays spent.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;
use sso_crypto::VerifyingKey;
use sso_oidc::{NhiKeyResolver, OidcConfig, PgJtiReplayStore};
use uuid::Uuid;

use super::ServeError;
use super::keyfile::UNREADABLE;
use crate::nofollow::{self, Missing};

/// Environment variable naming the directory that holds [`NHI_KEYS_FILE`]. Unset or empty:
/// no machine identity can authenticate.
pub const ENV_NHI_KEYS_DIR: &str = "RUSTSSO_NHI_KEYS_DIR";

/// Name of the registry file inside the directory.
pub const NHI_KEYS_FILE: &str = "nhi-keys.json";

/// Most keys one identity may have at a time: enough to rotate, with one to spare.
const MAX_KEYS_PER_IDENTITY: usize = 4;

/// Largest registry file read.
const MAX_REGISTRY_BYTES: u64 = 64 * 1024;

/// Reads [`NHI_KEYS_FILE`] in `dir`, which is reached from the root without following a
/// link ([`nofollow::open_dir`]); the file is opened relative to that handle with
/// `O_NOFOLLOW`, and checked on the handle it is then read from: a regular file whose mode
/// has no bit beyond read and write for its owner.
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
    let opened = openat(&handle, NHI_KEYS_FILE, flags, Mode::empty()).map_err(|err| match err {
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
        return Err("the file is too large to be a key registry");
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    realm: String,
    nhi_id: String,
    keys: Vec<Value>,
}

/// The public keys of the machine identities of each realm, as loaded at startup.
#[derive(Clone, Default)]
pub struct NhiKeyRegistry {
    realms: BTreeMap<String, HashMap<Uuid, Vec<VerifyingKey>>>,
}

/// How many identities each realm has; neither who they are nor anything of a key.
impl fmt::Debug for NhiKeyRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let identities: BTreeMap<&str, usize> = self
            .realms
            .iter()
            .map(|(realm, identities)| (realm.as_str(), identities.len()))
            .collect();
        f.debug_struct("NhiKeyRegistry")
            .field("identities", &identities)
            .finish()
    }
}

impl NhiKeyRegistry {
    /// Reads [`NHI_KEYS_FILE`] in `dir` for a server of `realms`.
    ///
    /// # Errors
    ///
    /// [`ServeError::InvalidSetting`] if `dir` has a `..` component. [`ServeError::Secret`]
    /// if a component of `dir` is a symbolic link, if the file is missing, a link,
    /// executable or reachable by group or others, or if it is not a list of
    /// `{realm, nhi_id, keys}` in which every realm is one of `realms`, every `nhi_id` is a
    /// UUID in its canonical spelling listed once, and every identity has one to four
    /// distinct public Ed25519 or P-256 JWKs. A JWK with a private member is refused.
    pub fn load(dir: &Path, realms: &BTreeSet<String>) -> Result<Self, ServeError> {
        nofollow::components_from_root(dir).map_err(|_| {
            ServeError::InvalidSetting(ENV_NHI_KEYS_DIR, "it must not contain a `..` component")
        })?;
        let unusable = |reason| ServeError::Secret {
            file: NHI_KEYS_FILE.to_owned(),
            reason,
        };
        let raw = read_registry(dir).map_err(unusable)?;
        let entries: Vec<Entry> = serde_json::from_slice(&raw)
            .map_err(|_| unusable("it is not a JSON list of {realm, nhi_id, keys}"))?;
        let mut loaded = Self::default();
        for entry in entries {
            if !realms.contains(&entry.realm) {
                return Err(unusable("an entry names a realm that is not served"));
            }
            let nhi_id = Uuid::try_parse(&entry.nhi_id)
                .ok()
                .filter(|id| id.as_hyphenated().to_string() == entry.nhi_id)
                .ok_or(unusable(
                    "an nhi_id is not a UUID in its canonical spelling",
                ))?;
            if entry.keys.is_empty() || entry.keys.len() > MAX_KEYS_PER_IDENTITY {
                return Err(unusable("an identity must have one to four keys"));
            }
            let mut keys: Vec<VerifyingKey> = Vec::with_capacity(entry.keys.len());
            for jwk in &entry.keys {
                let key = VerifyingKey::from_public_jwk(jwk)
                    .map_err(|_| unusable("a key is not a public Ed25519 or P-256 JWK"))?;
                if keys.iter().any(|other| other.kid() == key.kid()) {
                    return Err(unusable("two keys of one identity share a kid"));
                }
                keys.push(key);
            }
            let identities = loaded.realms.entry(entry.realm).or_default();
            if identities.insert(nhi_id, keys).is_some() {
                return Err(unusable("an identity is listed twice"));
            }
        }
        Ok(loaded)
    }

    /// The registry [`ENV_NHI_KEYS_DIR`] names, or `None` if it is unset or empty.
    ///
    /// # Errors
    ///
    /// Those of [`Self::load`]: a directory that is named must be usable.
    pub fn from_env(realms: &BTreeSet<String>) -> Result<Option<Self>, ServeError> {
        std::env::var_os(ENV_NHI_KEYS_DIR)
            .filter(|dir| !dir.is_empty())
            .map(|dir| Self::load(Path::new(&dir), realms))
            .transpose()
    }

    /// How many identities of each realm have keys, for the admin API. Nothing of a key.
    pub(super) fn identities(&self) -> impl Iterator<Item = (&str, usize)> {
        let realms = self.realms.iter();
        realms.map(|(realm, identities)| (realm.as_str(), identities.len()))
    }
}

impl NhiKeyResolver for NhiKeyRegistry {
    fn keys(&self, realm: &str, nhi_id: Uuid) -> Vec<VerifyingKey> {
        let identities = self.realms.get(realm);
        identities
            .and_then(|identities| identities.get(&nhi_id))
            .cloned()
            .unwrap_or_default()
    }
}

/// Gives `config` the keys of `registry` and, with them, the replay store in the database,
/// on the `rustsso_realm_admin` pool: the request-handling role cannot reach its table.
///
/// # Errors
///
/// [`ServeError::NhiReplayStore`] if the table is not installed, `realm_admin` cannot claim
/// in it, or `rustsso_app` can reach it. Machine identities are not served without it.
pub(super) async fn connect(
    config: &mut OidcConfig,
    registry: NhiKeyRegistry,
    realm_admin: &PgPool,
) -> Result<(), ServeError> {
    let replays = PgJtiReplayStore::open(realm_admin.clone())
        .await
        .map_err(ServeError::NhiReplayStore)?;
    config.jti_replay_store = Some(Arc::new(replays));
    config.nhi_keys = Some(Arc::new(registry));
    Ok(())
}
