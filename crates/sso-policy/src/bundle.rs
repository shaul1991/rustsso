//! Directory loader, deterministic fingerprints and plan/diff.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

use aws_lc_rs::digest;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::model::{AppConfig, NhiConfig, PartnerConfig, RealmConfig, SCHEMA_VERSION};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Realm,
    App,
    Partner,
    Nhi,
}

impl ResourceKind {
    /// Sub-directory of the config root that holds this kind.
    #[must_use]
    pub const fn dir(self) -> &'static str {
        match self {
            Self::Realm => "realms",
            Self::App => "apps",
            Self::Partner => "partners",
            Self::Nhi => "nhi",
        }
    }
}

/// Identifies one declared resource; displayed as `apps/miniapp-commerce`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResourceKey {
    pub kind: ResourceKind,
    pub id: String,
}

impl ResourceKey {
    pub fn new(kind: ResourceKind, id: impl Into<String>) -> Self {
        Self {
            kind,
            id: id.into(),
        }
    }
}

impl fmt::Display for ResourceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.kind.dir(), self.id)
    }
}

trait Resource: Serialize + DeserializeOwned {
    const KIND: ResourceKind;
    fn id(&self) -> &str;
    fn schema_version(&self) -> u32;
    /// Realm this resource belongs to; `None` for realms themselves.
    fn realm(&self) -> Option<&str>;
}

macro_rules! resource {
    ($ty:ty, $kind:ident, $id:ident, $realm:expr) => {
        impl Resource for $ty {
            const KIND: ResourceKind = ResourceKind::$kind;
            fn id(&self) -> &str {
                &self.$id
            }
            fn schema_version(&self) -> u32 {
                self.schema_version
            }
            fn realm(&self) -> Option<&str> {
                let realm: fn(&Self) -> Option<&str> = $realm;
                realm(self)
            }
        }
    };
}

resource!(RealmConfig, Realm, realm_id, |_| None);
resource!(AppConfig, App, app_id, |r| Some(&r.realm));
resource!(PartnerConfig, Partner, partner_id, |r| Some(&r.realm));
resource!(NhiConfig, Nhi, nhi_id, |r| Some(&r.realm));

/// Everything declared under one config root, keyed by resource id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ConfigBundle {
    pub realms: BTreeMap<String, RealmConfig>,
    pub apps: BTreeMap<String, AppConfig>,
    pub partners: BTreeMap<String, PartnerConfig>,
    pub nhi: BTreeMap<String, NhiConfig>,
}

impl ConfigBundle {
    /// Loads `realms/`, `apps/`, `partners/` and `nhi/` under `root` (`*.yaml` / `*.yml`, one
    /// document per file, file stem equal to the resource id) and validates the result.
    ///
    /// # Errors
    /// Unreadable or unparsable files, a file stem that differs from the declared id, duplicate
    /// ids, and everything [`ConfigBundle::validate`] rejects.
    pub fn load_dir(root: impl AsRef<Path>) -> Result<Self, Error> {
        let root = root.as_ref();
        // A wrong path must not look like an empty, trivially passing configuration.
        fs::read_dir(root).map_err(|source| Error::io(root, source))?;
        let bundle = Self {
            realms: load_kind(root)?,
            apps: load_kind(root)?,
            partners: load_kind(root)?,
            nhi: load_kind(root)?,
        };
        bundle.validate()?;
        Ok(bundle)
    }

    /// Structural checks the policy relies on: map keys match ids, supported `schema_version`,
    /// every `realm` reference resolves, US profiles are complete, and audiences are unique.
    ///
    /// # Errors
    /// The first inconsistency found.
    pub fn validate(&self) -> Result<(), Error> {
        self.validate_kind(&self.realms)?;
        self.validate_kind(&self.apps)?;
        self.validate_kind(&self.partners)?;
        self.validate_kind(&self.nhi)?;

        let mut audiences = BTreeMap::new();
        for (id, app) in &self.apps {
            if app.region_policy.supported_regions.contains("US")
                && !app.verification_requirements.get("US").is_some_and(|us| {
                    us.min_age.is_some_and(|age| age > 0)
                        && us
                            .terms_version
                            .as_deref()
                            .is_some_and(|v| !v.trim().is_empty())
                })
            {
                return Err(Error::InvalidUsProfile { app_id: id.clone() });
            }
            if let Some(first) = audiences.insert(app.oidc.audience.as_str(), id) {
                return Err(Error::DuplicateAudience {
                    audience: app.oidc.audience.clone(),
                    first: first.clone(),
                    second: id.clone(),
                });
            }
        }
        Ok(())
    }

    fn validate_kind<T: Resource>(&self, items: &BTreeMap<String, T>) -> Result<(), Error> {
        for (key, item) in items {
            let resource = ResourceKey::new(T::KIND, key.clone());
            if item.id() != key {
                return Err(Error::IdMismatch {
                    resource,
                    id: item.id().to_owned(),
                });
            }
            if item.schema_version() != SCHEMA_VERSION {
                return Err(Error::UnsupportedSchemaVersion {
                    resource,
                    found: item.schema_version(),
                });
            }
            if let Some(realm) = item.realm()
                && !self.realms.contains_key(realm)
            {
                return Err(Error::UnknownRealm {
                    resource,
                    realm: realm.to_owned(),
                });
            }
        }
        Ok(())
    }

    /// SHA-256 fingerprint of every resource (the `config_sha256` stored next to the applied
    /// row). It covers the parsed values, so comments, key order, list order of set-like fields
    /// and spelled-out defaults do not change it.
    ///
    /// # Errors
    /// Only if a resource cannot be represented as JSON.
    pub fn fingerprints(&self) -> Result<BTreeMap<ResourceKey, String>, Error> {
        let mut out = BTreeMap::new();
        fingerprint_kind(&self.realms, &mut out)?;
        fingerprint_kind(&self.apps, &mut out)?;
        fingerprint_kind(&self.partners, &mut out)?;
        fingerprint_kind(&self.nhi, &mut out)?;
        Ok(out)
    }

    /// Fingerprint of the whole bundle, derived from [`ConfigBundle::fingerprints`].
    ///
    /// # Errors
    /// See [`ConfigBundle::fingerprints`].
    pub fn config_sha256(&self) -> Result<String, Error> {
        let lines: Vec<String> = self
            .fingerprints()?
            .iter()
            .map(|(key, sha)| format!("{key} {sha}\n"))
            .collect();
        let text = lines.concat();
        Ok(sha256_hex(text.as_bytes()))
    }
}

fn load_kind<T: Resource>(root: &Path) -> Result<BTreeMap<String, T>, Error> {
    let dir = root.join(T::KIND.dir());
    if !dir.exists() {
        return Ok(BTreeMap::new());
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|source| Error::io(&dir, source))? {
        let path = entry.map_err(|source| Error::io(&dir, source))?.path();
        let is_yaml = path
            .extension()
            .is_some_and(|ext| ext == "yaml" || ext == "yml");
        if is_yaml && path.is_file() {
            paths.push(path);
        }
    }
    paths.sort();

    let mut items = BTreeMap::new();
    for path in paths {
        let text = fs::read_to_string(&path).map_err(|source| Error::io(&path, source))?;
        let item: T = serde_yaml_ng::from_str(&text).map_err(|source| Error::Parse {
            path: path.clone(),
            source,
        })?;
        let id = item.id().to_owned();
        let resource = ResourceKey::new(T::KIND, id.clone());
        if path.file_stem().and_then(|stem| stem.to_str()) != Some(id.as_str()) {
            return Err(Error::FileNameMismatch { path, resource });
        }
        if items.insert(id, item).is_some() {
            return Err(Error::Duplicate { resource });
        }
    }
    Ok(items)
}

fn fingerprint_kind<T: Resource>(
    items: &BTreeMap<String, T>,
    out: &mut BTreeMap<ResourceKey, String>,
) -> Result<(), Error> {
    for (id, item) in items {
        let mut text = format!("{}\n", T::KIND.dir());
        write_canonical(&serde_json::to_value(item)?, &mut text);
        out.insert(
            ResourceKey::new(T::KIND, id.clone()),
            sha256_hex(text.as_bytes()),
        );
    }
    Ok(())
}

/// Compact JSON with object keys in byte order, independent of `serde_json`'s map backend.
fn write_canonical(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::from(key.as_str()).to_string());
                out.push(':');
                write_canonical(item, out);
            }
            out.push('}');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let digest = digest::digest(&digest::SHA256, bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest.as_ref() {
        // Writing to a String cannot fail.
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    Create,
    Update,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub resource: ResourceKey,
    pub action: ChangeAction,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
}

/// What applying the desired bundle would change, ordered by resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// Fingerprint of the desired bundle this plan was computed for.
    pub config_sha256: String,
    pub changes: Vec<Change>,
}

impl Plan {
    /// `true` when the applied state already matches the desired bundle (no drift).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}

/// Compares applied fingerprints (e.g. the `config_sha256` columns read from the database)
/// with the desired bundle.
///
/// This is the raw comparison and does not evaluate policy; a plan that may be approved or
/// applied must come from [`crate::plan_checked`].
///
/// # Errors
/// See [`ConfigBundle::fingerprints`].
pub fn plan(
    applied: &BTreeMap<ResourceKey, String>,
    desired: &ConfigBundle,
) -> Result<Plan, Error> {
    let wanted = desired.fingerprints()?;
    let keys: BTreeSet<&ResourceKey> = applied.keys().chain(wanted.keys()).collect();
    let mut changes = Vec::new();
    for key in keys {
        let (before, after) = (applied.get(key), wanted.get(key));
        let action = match (before, after) {
            (None, Some(_)) => ChangeAction::Create,
            (Some(_), None) => ChangeAction::Delete,
            (Some(b), Some(a)) if a != b => ChangeAction::Update,
            _ => continue,
        };
        changes.push(Change {
            resource: key.clone(),
            action,
            before_sha256: before.cloned(),
            after_sha256: after.cloned(),
        });
    }
    Ok(Plan {
        config_sha256: desired.config_sha256()?,
        changes,
    })
}

/// Compares two bundles; shorthand for [`plan`] against `current`'s fingerprints.
///
/// # Errors
/// See [`ConfigBundle::fingerprints`].
pub fn diff(current: &ConfigBundle, desired: &ConfigBundle) -> Result<Plan, Error> {
    plan(&current.fingerprints()?, desired)
}
