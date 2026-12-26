//! The bytes of a configuration bundle, held in memory after one read.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use sso_crypto::hash::sha256;
use sso_policy::model::{AppConfig, NhiConfig, PartnerConfig, RealmConfig};
use sso_policy::{ConfigBundle, ResourceKey, ResourceKind};

use crate::Error;

pub(crate) const KINDS: [ResourceKind; 4] = [
    ResourceKind::Realm,
    ResourceKind::App,
    ResourceKind::Partner,
    ResourceKind::Nhi,
];

/// Largest document read.
pub const MAX_FILE_BYTES: usize = 256 * 1024;
/// Most documents in one bundle.
pub const MAX_FILES: usize = 2000;
/// Largest bundle read, all documents together.
pub const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;

/// Every document of a bundle as it was on disk at the one moment it was read.
///
/// Parsing, policy evaluation, the `diff_sha256` and the execution all work on these bytes;
/// the directory they came from is not opened again.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedBundleSnapshot {
    files: BTreeMap<String, Vec<u8>>,
    manifest_sha256: String,
}

impl std::fmt::Debug for VerifiedBundleSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedBundleSnapshot")
            .field("files", &self.files.keys())
            .field("manifest_sha256", &self.manifest_sha256)
            .finish()
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

impl VerifiedBundleSnapshot {
    /// `files` maps `<kind dir>/<file name>` to the document's bytes.
    pub(crate) fn from_files(files: BTreeMap<String, Vec<u8>>) -> Self {
        // Length-prefixed, so no two different sets of files give the same input.
        let mut manifest = b"rustsso.bundle.manifest.v1".to_vec();
        for (path, bytes) in &files {
            manifest.extend_from_slice(&(path.len() as u64).to_be_bytes());
            manifest.extend_from_slice(path.as_bytes());
            manifest.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            manifest.extend_from_slice(bytes);
        }
        Self {
            manifest_sha256: hex(&sha256(&manifest)),
            files,
        }
    }

    /// SHA-256 over the sorted relative paths and the full bytes of every document. One
    /// changed, added or removed byte anywhere in the bundle changes it.
    #[must_use]
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    /// Relative paths of the documents, sorted.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    /// Parses the documents and validates the bundle, as `ConfigBundle::load_dir` does for a
    /// directory: one document per file, file stem equal to the resource id, no duplicates.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] with what `sso-policy` would report for the same content.
    pub fn parse(&self) -> Result<ConfigBundle, Error> {
        let mut bundle = ConfigBundle::default();
        for (path, bytes) in &self.files {
            let (dir, file) = path.split_once('/').unwrap_or(("", path));
            let stem = Path::new(file).file_stem().and_then(|stem| stem.to_str());
            match dir {
                "realms" => insert(
                    &mut bundle.realms,
                    path,
                    stem,
                    bytes,
                    ResourceKind::Realm,
                    |r: &RealmConfig| &r.realm_id,
                )?,
                "apps" => insert(
                    &mut bundle.apps,
                    path,
                    stem,
                    bytes,
                    ResourceKind::App,
                    |r: &AppConfig| &r.app_id,
                )?,
                "partners" => insert(
                    &mut bundle.partners,
                    path,
                    stem,
                    bytes,
                    ResourceKind::Partner,
                    |r: &PartnerConfig| &r.partner_id,
                )?,
                "nhi" => insert(
                    &mut bundle.nhi,
                    path,
                    stem,
                    bytes,
                    ResourceKind::Nhi,
                    |r: &NhiConfig| &r.nhi_id,
                )?,
                _ => return Err(Error::PathNotAllowed),
            }
        }
        bundle.validate()?;
        Ok(bundle)
    }
}

fn insert<T: DeserializeOwned>(
    items: &mut BTreeMap<String, T>,
    path: &str,
    stem: Option<&str>,
    bytes: &[u8],
    kind: ResourceKind,
    id: fn(&T) -> &String,
) -> Result<(), Error> {
    let path = PathBuf::from(path);
    let item: T = serde_yaml_ng::from_slice(bytes).map_err(|source| sso_policy::Error::Parse {
        path: path.clone(),
        source,
    })?;
    let declared = id(&item).clone();
    let resource = ResourceKey::new(kind, declared.clone());
    if stem != Some(declared.as_str()) {
        return Err(sso_policy::Error::FileNameMismatch { path, resource }.into());
    }
    if items.insert(declared, item).is_some() {
        return Err(sso_policy::Error::Duplicate { resource }.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(files: &[(&str, &str)]) -> VerifiedBundleSnapshot {
        let files = files
            .iter()
            .map(|(path, text)| ((*path).to_owned(), text.as_bytes().to_vec()))
            .collect();
        VerifiedBundleSnapshot::from_files(files)
    }

    const REALM: &str = "schema_version: 1\nrealm_id: admin\nkind: workforce_admin\n\
        mfa_policy: required_passkey\nsession_idle_sec: 900\nprevent_email_merge: true\n";

    // SEC-24: the manifest covers the bytes, not what they parse to.
    #[test]
    fn one_byte_anywhere_changes_the_manifest() {
        let base = snapshot(&[("realms/admin.yaml", REALM)]);
        assert_eq!(
            base.manifest_sha256(),
            snapshot(&[("realms/admin.yaml", REALM)]).manifest_sha256()
        );
        let commented = format!("{REALM}# reviewed\n");
        let spaced = format!("{REALM} ");
        let variants = [
            snapshot(&[("realms/admin.yaml", &commented)]),
            snapshot(&[("realms/admin.yaml", &spaced)]),
            snapshot(&[("realms/admin.yml", REALM)]),
            snapshot(&[("realms/admin.yaml", REALM), ("nhi/x.yaml", "")]),
            snapshot(&[]),
        ];
        for other in &variants {
            assert_ne!(base.manifest_sha256(), other.manifest_sha256(), "{other:?}");
        }
        // Same parsed value, different bytes.
        assert_eq!(base.parse().unwrap(), variants[0].parse().unwrap());
        // Moving bytes between a path and a document does not collide.
        let a = snapshot(&[("apps/ab", "c")]);
        let b = snapshot(&[("apps/a", "bc")]);
        assert_ne!(a.manifest_sha256(), b.manifest_sha256());
    }

    #[test]
    fn parsing_matches_the_directory_loader() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config");
        let mut files = BTreeMap::new();
        for kind in KINDS {
            let Ok(entries) = std::fs::read_dir(dir.join(kind.dir())) else {
                continue;
            };
            for entry in entries {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                files.insert(
                    format!("{}/{name}", kind.dir()),
                    std::fs::read(entry.path()).unwrap(),
                );
            }
        }
        let parsed = VerifiedBundleSnapshot::from_files(files).parse().unwrap();
        assert_eq!(parsed, ConfigBundle::load_dir(dir).unwrap());
    }

    #[test]
    fn malformed_bundles_are_config_errors() {
        let wrong_name = snapshot(&[("realms/other.yaml", REALM)]);
        let duplicate = snapshot(&[("realms/admin.yaml", REALM), ("realms/admin.yml", REALM)]);
        let garbage = snapshot(&[("realms/admin.yaml", "realm_id: [")]);
        let unknown_key = format!("{REALM}pkce_requried: true\n");
        let unknown_key = snapshot(&[("realms/admin.yaml", &unknown_key)]);
        for bad in [wrong_name, duplicate, garbage, unknown_key] {
            assert!(matches!(bad.parse(), Err(Error::Config(_))), "{bad:?}");
        }
        // Debug lists paths, never document content.
        let debug = format!("{:?}", snapshot(&[("realms/admin.yaml", REALM)]));
        assert!(debug.contains("realms/admin.yaml") && !debug.contains("workforce_admin"));
    }
}
