//! `rustsso schema`, `rustsso plan` and `rustsso drift`: the declarative configuration against
//! what `reconcile_snapshots` says is applied. All three are read-only.
//!
//! The bundle is read from disk exactly once, without following symbolic links
//! (`sso_mcp::AllowedRoots`), and everything is computed from those bytes. `plan` goes through
//! `sso_policy::plan_checked`, so no plan and no digest comes back while any rule denies. The
//! `diff_sha256` it prints is the digest `sso-mcp` binds a human approval to.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use sso_crypto::hash::sha256;
use sso_domain::Sha256Hex;
use sso_mcp::{AllowedRoots, VerifiedBundleSnapshot, diff_sha256, required_approvals};
use sso_policy::{
    Change, ConfigBundle, PolicyEvaluator, ResourceKey, ResourceKind, Violation, export_schemas,
    plan, plan_checked,
};
use uuid::Uuid;

const KINDS: [ResourceKind; 4] = [
    ResourceKind::Realm,
    ResourceKind::App,
    ResourceKind::Partner,
    ResourceKind::Nhi,
];

/// The JSON Schema of every document kind as one JSON object keyed by directory name.
#[must_use]
pub fn schemas_json() -> Value {
    export_schemas()
        .into_iter()
        .map(|(kind, schema)| (kind.to_owned(), schema))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// Writes `<kind>.schema.json` for every document kind into `out_dir`, creating the directory
/// if needed, and returns the files written.
///
/// Nothing that exists is touched and no symbolic link is followed. The path of `out_dir`
/// is walked from the root, each component opened relative to the handle of the one before
/// it with `O_DIRECTORY | O_NOFOLLOW` (and made that way if it is missing), so a link in
/// any position, the directory itself or any directory above it, is an error, and so is a
/// `..` anywhere in the path: no component is taken out before the walk. Every file
/// is then created relative to the handle that walk ends with, with
/// `O_CREAT | O_EXCL | O_NOFOLLOW`: a file of that name that is already there, or a link
/// somebody put in its place, is neither overwritten nor followed. If one of the names is
/// taken, none of the files is written.
///
/// # Errors
///
/// A fixed description of the step that failed; never the path or the content.
#[cfg(unix)]
pub fn write_schemas(out_dir: &Path) -> Result<Vec<PathBuf>, String> {
    use std::io::Write as _;

    use rustix::fs::{AtFlags, Mode, OFlags, openat, statat};
    use rustix::io::Errno;

    use crate::nofollow::{Missing, open_dir};

    const TAKEN: &str = "a schema file already exists there; nothing is overwritten";
    let mut documents = Vec::new();
    for (kind, schema) in export_schemas() {
        let mut text = serde_json::to_string_pretty(&schema)
            .map_err(|_| "a schema could not be encoded".to_owned())?;
        text.push('\n');
        documents.push((format!("{kind}.schema.json"), text));
    }

    let dir = open_dir(out_dir, Missing::Create).map_err(|err| match err.kind() {
        std::io::ErrorKind::InvalidInput => {
            "the output directory cannot be used: no part of its path may be `..` or a symbolic link, and every part must be a directory"
                .to_owned()
        }
        kind => format!("the output directory cannot be opened or created: {kind}"),
    })?;
    // Checked for all of them first, so that a taken name does not leave half of the files.
    // `O_EXCL` below is what actually guarantees that nothing is overwritten.
    for (name, _) in &documents {
        match statat(&dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => {}
            Ok(_) => return Err(TAKEN.to_owned()),
            Err(_) => return Err("the output directory cannot be inspected".to_owned()),
        }
    }
    let file_flags =
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH;
    let mut written = Vec::new();
    for (name, text) in documents {
        let fd = openat(&dir, name.as_str(), file_flags, mode).map_err(|err| match err {
            Errno::EXIST | Errno::LOOP | Errno::MLINK => TAKEN.to_owned(),
            other => format!(
                "a schema file cannot be created: {}",
                std::io::Error::from(other).kind()
            ),
        })?;
        let mut file = fs::File::from(fd);
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|err| format!("a schema file cannot be written: {}", err.kind()))?;
        written.push(out_dir.join(name));
    }
    Ok(written)
}

/// Without `O_EXCL | O_NOFOLLOW` relative to a directory handle, no file is written.
///
/// # Errors
///
/// Always.
#[cfg(not(unix))]
pub fn write_schemas(_out_dir: &Path) -> Result<Vec<PathBuf>, String> {
    Err("this platform cannot create the schema files without following links".to_owned())
}

/// The configuration the latest `applied` snapshot recorded; empty before the first apply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppliedState {
    /// The snapshot this was read from.
    pub snapshot_id: Option<Uuid>,
    /// Its bundle fingerprint.
    pub config_sha256: Option<String>,
    /// Its per-resource fingerprints.
    pub fingerprints: BTreeMap<ResourceKey, String>,
}

/// Why a command of this module could not answer. Never a pass, and never "no drift".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GitopsError {
    /// The directory is missing, is not a bundle, or contains something that is not a
    /// regular document (a symbolic link, an oversized file).
    #[error("the configuration directory cannot be read as a bundle")]
    BundleUnreadable,
    /// The documents do not form a consistent bundle, or a policy could not be evaluated.
    #[error("the configuration is invalid: {0}")]
    Config(String),
    /// The database did not answer.
    #[error("the database cannot be queried")]
    Database,
    /// The latest applied snapshot does not hash to its own `config_sha256`.
    #[error("the recorded applied configuration is unreadable")]
    AppliedStateUnreadable,
}

/// Reads the bundle in `config_dir` once.
pub(crate) fn read_bundle(
    config_dir: &Path,
) -> Result<(VerifiedBundleSnapshot, ConfigBundle), GitopsError> {
    let root = fs::canonicalize(config_dir).map_err(|_| GitopsError::BundleUnreadable)?;
    let roots = AllowedRoots::new([&root]).map_err(|_| GitopsError::BundleUnreadable)?;
    let snapshot = root
        .to_str()
        .and_then(|root| roots.read_bundle(root).ok())
        .ok_or(GitopsError::BundleUnreadable)?;
    let bundle = snapshot
        .parse()
        .map_err(|err| GitopsError::Config(err.to_string()))?;
    Ok((snapshot, bundle))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Same derivation as `ConfigBundle::config_sha256`, from fingerprints alone.
pub(crate) fn bundle_sha256(fingerprints: &BTreeMap<ResourceKey, String>) -> String {
    let mut text = String::new();
    for (key, sha) in fingerprints {
        let _ = writeln!(text, "{key} {sha}");
    }
    hex(&sha256(text.as_bytes()))
}

fn parse_fingerprints(summary: &Value) -> Option<BTreeMap<ResourceKey, String>> {
    let mut out = BTreeMap::new();
    for (key, sha) in summary.get("fingerprints")?.as_object()? {
        let (dir, id) = key.split_once('/')?;
        let kind = KINDS.into_iter().find(|kind| kind.dir() == dir)?;
        let sha = Sha256Hex::new(sha.as_str()?).ok()?;
        out.insert(ResourceKey::new(kind, id), sha.as_str().to_owned());
    }
    Some(out)
}

/// Reads the latest applied snapshot, the way `sso-mcp` does: its per-resource fingerprints
/// (`summary.fingerprints`) must hash to its `config_sha256`.
///
/// # Errors
///
/// [`GitopsError::Database`], or [`GitopsError::AppliedStateUnreadable`] for a snapshot that
/// does not describe itself consistently.
pub async fn read_applied(pool: &PgPool) -> Result<AppliedState, GitopsError> {
    let mut conn = pool.acquire().await.map_err(|_| GitopsError::Database)?;
    let latest = latest_applied(&mut conn).await?;
    Ok(latest.map(|(applied, _)| applied).unwrap_or_default())
}

/// [`read_applied`] on `conn`, with the whole `summary` of the snapshot; `None` before the
/// first apply.
pub(crate) async fn latest_applied(
    conn: &mut PgConnection,
) -> Result<Option<(AppliedState, Value)>, GitopsError> {
    let row: Option<(Uuid, String, Value)> = sqlx::query_as(
        "SELECT snapshot_id, config_sha256, summary FROM reconcile_snapshots \
         WHERE status = 'applied' ORDER BY applied_at DESC, snapshot_id DESC LIMIT 1",
    )
    .fetch_optional(conn)
    .await
    .map_err(|_| GitopsError::Database)?;
    let Some((snapshot_id, config_sha256, summary)) = row else {
        return Ok(None);
    };
    let fingerprints = parse_fingerprints(&summary).ok_or(GitopsError::AppliedStateUnreadable)?;
    if bundle_sha256(&fingerprints) != config_sha256 {
        return Err(GitopsError::AppliedStateUnreadable);
    }
    let applied = AppliedState {
        snapshot_id: Some(snapshot_id),
        config_sha256: Some(config_sha256),
        fingerprints,
    };
    Ok(Some((applied, summary)))
}

/// A plan that passed every policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanReport {
    /// Fingerprint of the bundle.
    pub config_sha256: String,
    /// The digest an approval of exactly this change is bound to.
    pub diff_sha256: String,
    /// SHA-256 over the paths and raw bytes of every document of the bundle.
    pub raw_manifest_sha256: String,
    /// Fingerprint of the latest applied snapshot; `None` without a database or before the
    /// first apply.
    pub applied_config_sha256: Option<String>,
    /// Distinct human approvers the change needs.
    pub required_approvals: usize,
    /// What applying the bundle would change, ordered by resource.
    pub changes: Vec<Change>,
}

/// What `plan` found.
#[derive(Debug)]
pub enum PlanOutcome {
    /// Every rule passed.
    Planned(PlanReport),
    /// At least one rule denied: there is no plan.
    Violations(Vec<Violation>),
    /// The bundle or the applied state could not be read. Never a plan.
    Failed(GitopsError),
}

impl PlanOutcome {
    /// Process exit code: `0` only for a plan, `1` for violations, `2` otherwise.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Planned(_) => 0,
            Self::Violations(_) => 1,
            Self::Failed(_) => 2,
        }
    }
}

/// Evaluates the bundle in `config_dir` against `OPA-01`..`OPA-12` and the extension
/// policies, and plans it against `applied` as of `now_epoch_sec`.
#[must_use]
pub fn plan_dir(
    config_dir: &Path,
    policy_files: &[PathBuf],
    applied: &AppliedState,
    now_epoch_sec: i64,
) -> PlanOutcome {
    let (snapshot, bundle) = match read_bundle(config_dir) {
        Ok(read) => read,
        Err(err) => return PlanOutcome::Failed(err),
    };
    let planned = PolicyEvaluator::new().and_then(|mut evaluator| {
        for file in policy_files {
            evaluator.add_policy_file(file)?;
        }
        plan_checked(&applied.fingerprints, &bundle, &evaluator, now_epoch_sec)
    });
    match planned {
        Ok(plan) => PlanOutcome::Planned(PlanReport {
            diff_sha256: diff_sha256(&plan, snapshot.manifest_sha256())
                .as_str()
                .to_owned(),
            raw_manifest_sha256: snapshot.manifest_sha256().to_owned(),
            applied_config_sha256: applied.config_sha256.clone(),
            required_approvals: required_approvals(&plan),
            config_sha256: plan.config_sha256,
            changes: plan.changes,
        }),
        Err(sso_policy::Error::PolicyViolations { violations }) => {
            PlanOutcome::Violations(violations)
        }
        Err(err) => PlanOutcome::Failed(GitopsError::Config(err.to_string())),
    }
}

/// The bundle compared with the latest applied snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DriftReport {
    /// `true` when the bundle differs from what was last applied, or nothing was applied yet.
    pub drift: bool,
    /// Fingerprint of the bundle.
    pub desired_config_sha256: String,
    /// Fingerprint of the latest applied snapshot, if anything was ever applied.
    pub applied_config_sha256: Option<String>,
    /// That snapshot.
    pub applied_snapshot_id: Option<Uuid>,
    /// What differs, by resource.
    pub changes: Vec<Change>,
}

impl DriftReport {
    /// Process exit code: `0` without drift, `2` with.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.drift { 2 } else { 0 }
    }
}

/// Compares the bundle in `config_dir` with `applied`.
///
/// # Errors
///
/// [`GitopsError`] if the bundle cannot be read. An error is never "no drift".
pub fn drift_dir(config_dir: &Path, applied: &AppliedState) -> Result<DriftReport, GitopsError> {
    let (_, bundle) = read_bundle(config_dir)?;
    let plan =
        plan(&applied.fingerprints, &bundle).map_err(|err| GitopsError::Config(err.to_string()))?;
    Ok(DriftReport {
        // The fingerprints decide; the bundle digest is compared as well so that the two can
        // never disagree silently.
        drift: !plan.is_empty() || applied.config_sha256.as_deref() != Some(&plan.config_sha256),
        desired_config_sha256: plan.config_sha256,
        applied_config_sha256: applied.config_sha256.clone(),
        applied_snapshot_id: applied.snapshot_id,
        changes: plan.changes,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn examples() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config")
    }

    fn now() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    fn applied_examples() -> AppliedState {
        let bundle = ConfigBundle::load_dir(examples()).unwrap();
        AppliedState {
            snapshot_id: Some(Uuid::nil()),
            config_sha256: Some(bundle.config_sha256().unwrap()),
            fingerprints: bundle.fingerprints().unwrap(),
        }
    }

    #[test]
    fn bundle_digest_matches_the_policy_crate() {
        let bundle = ConfigBundle::load_dir(examples()).unwrap();
        assert_eq!(
            bundle_sha256(&bundle.fingerprints().unwrap()),
            bundle.config_sha256().unwrap()
        );
    }

    #[test]
    fn plan_against_nothing_creates_everything_and_is_deterministic() {
        let PlanOutcome::Planned(first) =
            plan_dir(&examples(), &[], &AppliedState::default(), now())
        else {
            panic!("the reference configuration must plan");
        };
        assert_eq!(first.changes.len(), 7);
        assert_eq!(first.required_approvals, 2);
        assert_eq!(first.applied_config_sha256, None);
        for digest in [
            &first.config_sha256,
            &first.diff_sha256,
            &first.raw_manifest_sha256,
        ] {
            assert!(Sha256Hex::new(digest).is_ok());
        }
        let PlanOutcome::Planned(second) =
            plan_dir(&examples(), &[], &AppliedState::default(), now())
        else {
            panic!("the reference configuration must plan");
        };
        assert_eq!(first, second);
    }

    #[test]
    fn plan_against_the_applied_bundle_is_empty_and_has_another_digest() {
        let empty = plan_dir(&examples(), &[], &AppliedState::default(), now());
        let same = plan_dir(&examples(), &[], &applied_examples(), now());
        let (PlanOutcome::Planned(empty), PlanOutcome::Planned(same)) = (empty, same) else {
            panic!("the reference configuration must plan");
        };
        assert_eq!(same.changes, []);
        assert_eq!(same.config_sha256, empty.config_sha256);
        assert_ne!(same.diff_sha256, empty.diff_sha256);
    }

    #[test]
    fn a_missing_directory_is_a_failure_and_never_an_empty_plan() {
        let missing = examples().join("does-not-exist");
        let outcome = plan_dir(&missing, &[], &AppliedState::default(), now());
        assert_eq!(outcome.exit_code(), 2);
        assert_eq!(
            drift_dir(&missing, &AppliedState::default()),
            Err(GitopsError::BundleUnreadable)
        );
    }

    #[test]
    fn drift_is_reported_until_exactly_this_bundle_is_applied() {
        let never = drift_dir(&examples(), &AppliedState::default()).unwrap();
        assert!(never.drift);
        assert_eq!(never.exit_code(), 2);

        let same = drift_dir(&examples(), &applied_examples()).unwrap();
        assert!(!same.drift && same.changes.is_empty());
        assert_eq!(same.exit_code(), 0);

        let mut other = applied_examples();
        other
            .fingerprints
            .insert(ResourceKey::new(ResourceKind::App, "gone"), "a".repeat(64));
        let drifted = drift_dir(&examples(), &other).unwrap();
        assert!(drifted.drift);
        assert_eq!(drifted.changes.len(), 1);
    }

    #[test]
    fn snapshot_fingerprints_reject_garbage() {
        for bad in [
            json!({}),
            json!({ "fingerprints": [] }),
            json!({ "fingerprints": { "apps/a": "nothex" } }),
            json!({ "fingerprints": { "unknown/a": "1".repeat(64) } }),
            json!({ "fingerprints": { "noslash": "1".repeat(64) } }),
        ] {
            assert_eq!(parse_fingerprints(&bad), None, "{bad}");
        }
    }

    #[test]
    fn schemas_cover_the_four_document_kinds() {
        let schemas = schemas_json();
        let kinds: Vec<&str> = schemas
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(kinds, ["apps", "nhi", "partners", "realms"]);
    }

    #[cfg(unix)]
    mod schema_files {
        use std::os::unix::fs::symlink;

        use super::super::*;

        struct Dir(PathBuf);

        impl Dir {
            fn new() -> Self {
                let base = std::env::temp_dir().join(format!("rustsso-schema-{}", Uuid::new_v4()));
                fs::create_dir_all(&base).unwrap();
                Self(fs::canonicalize(base).unwrap())
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        const NAMES: [&str; 4] = [
            "apps.schema.json",
            "nhi.schema.json",
            "partners.schema.json",
            "realms.schema.json",
        ];

        fn written(dir: &Path) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }

        #[test]
        fn schemas_are_created_and_never_written_over() {
            let dir = Dir::new();
            let out = dir.0.join("new/schemas");
            let files = write_schemas(&out).unwrap();
            assert_eq!(files.len(), 4);
            assert_eq!(written(&out), NAMES);
            let first = fs::read(out.join("apps.schema.json")).unwrap();
            assert!(serde_json::from_slice::<Value>(&first).is_ok());

            // A second run finds the names taken and changes nothing.
            fs::write(out.join("apps.schema.json"), b"edited by hand").unwrap();
            let again = write_schemas(&out).unwrap_err();
            assert!(again.contains("already exists"), "{again}");
            assert_eq!(
                fs::read(out.join("apps.schema.json")).unwrap(),
                b"edited by hand"
            );

            // One taken name is enough, and then none of the others is written.
            let partial = dir.0.join("partial");
            fs::create_dir(&partial).unwrap();
            fs::write(partial.join("realms.schema.json"), b"mine").unwrap();
            assert!(write_schemas(&partial).is_err());
            assert_eq!(written(&partial), ["realms.schema.json"]);
            assert_eq!(
                fs::read(partial.join("realms.schema.json")).unwrap(),
                b"mine"
            );
        }

        #[test]
        fn a_symbolic_link_is_neither_followed_nor_replaced() {
            let dir = Dir::new();
            let victim = dir.0.join("victim");
            fs::write(&victim, b"untouched").unwrap();

            // A link where a schema file would go, to a file and to nothing.
            for (case, target) in [("to-file", victim.clone()), ("dangling", dir.0.join("no"))] {
                let out = dir.0.join(case);
                fs::create_dir(&out).unwrap();
                symlink(&target, out.join("nhi.schema.json")).unwrap();
                let err = write_schemas(&out).unwrap_err();
                assert!(err.contains("already exists"), "{case}: {err}");
                assert_eq!(written(&out), ["nhi.schema.json"], "{case}");
                assert!(
                    fs::symlink_metadata(out.join("nhi.schema.json"))
                        .unwrap()
                        .file_type()
                        .is_symlink(),
                    "{case}"
                );
            }
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");
            assert!(!dir.0.join("no").exists());

            // A link where the directory would be.
            let real = dir.0.join("real");
            fs::create_dir(&real).unwrap();
            let alias = dir.0.join("alias");
            symlink(&real, &alias).unwrap();
            let err = write_schemas(&alias).unwrap_err();
            assert!(err.contains("symbolic link"), "{err}");
            assert_eq!(written(&real), [] as [String; 0]);

            // A link anywhere above the directory, whether or not the directory exists.
            fs::create_dir(real.join("below")).unwrap();
            for through in ["alias/below", "alias/new", "alias/below/new/deeper"] {
                let err = write_schemas(&dir.0.join(through)).unwrap_err();
                assert!(err.contains("symbolic link"), "{through}: {err}");
            }
            assert_eq!(written(&real), ["below"]);
            assert_eq!(written(&real.join("below")), [] as [String; 0]);
            // The same directories by their own path are fine.
            assert_eq!(write_schemas(&real.join("below/new")).unwrap().len(), 4);
        }
    }
}
