//! Declarative YAML config loading, OPA policy evaluation, plan/diff/drift.
//!
//! - [`ConfigBundle::load_dir`] reads `realms/`, `apps/`, `partners/` and `nhi/`.
//! - [`ConfigBundle::fingerprints`] / [`plan`] / [`diff`] detect drift by `config_sha256`.
//! - [`check_dir`] / [`plan_checked`] are the gated entry points: no bundle or plan comes back
//!   while any policy denies.
//! - [`PolicyEvaluator`] runs the built-in `OPA-01`..`OPA-12` guardrails (fail-closed).
//! - [`delegation_policy`] decides AI delegation and `authorization_details` requests.
//! - [`conditional_access`] decides logins, step-ups and token issuance from their context.
//! - [`attestation_policy`] decides which `WebAuthn` authenticators a realm or client accepts.
//! - [`export_schemas`] emits the JSON Schema of each document kind.

pub mod attestation_policy;
mod bundle;
pub mod conditional_access;
pub mod delegation_policy;
mod engine;
mod evaluator;
pub mod model;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub use bundle::{Change, ChangeAction, ConfigBundle, Plan, ResourceKey, ResourceKind, diff, plan};
pub use engine::{Decision, PolicyDocument, PolicyEngine, RuleEffect, RuleTrace};
pub use evaluator::{PolicyEvaluator, PolicyReport, Violation, check_dir, plan_checked};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_yaml_ng::Error,
    },
    #[error("{path}: file name must match the declared id of {resource}")]
    FileNameMismatch {
        path: PathBuf,
        resource: ResourceKey,
    },
    #[error("{resource}: declared more than once")]
    Duplicate { resource: ResourceKey },
    #[error("{resource}: bundle key does not match declared id {id:?}")]
    IdMismatch { resource: ResourceKey, id: String },
    #[error("{resource}: unsupported schema_version {found}")]
    UnsupportedSchemaVersion { resource: ResourceKey, found: u32 },
    #[error("{resource}: unknown realm {realm:?}")]
    UnknownRealm {
        resource: ResourceKey,
        realm: String,
    },
    #[error("audience {audience:?} is declared by both apps/{first} and apps/{second}")]
    DuplicateAudience {
        audience: String,
        first: String,
        second: String,
    },
    #[error("apps/{app_id}: US support requires a positive min_age and a non-blank terms_version")]
    InvalidUsProfile { app_id: String },
    #[error("policy {policy}: {reason}")]
    Policy { policy: String, reason: String },
    /// The configuration was evaluated and denied; it must not be planned or applied.
    #[error("policy check failed: {}", rule_id_list(.violations))]
    PolicyViolations { violations: Vec<Violation> },
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

fn rule_id_list(violations: &[Violation]) -> String {
    let ids: std::collections::BTreeSet<&str> =
        violations.iter().map(|v| v.rule_id.as_str()).collect();
    let ids: Vec<&str> = ids.into_iter().collect();
    format!("{} ({} violations)", ids.join(", "), violations.len())
}

impl Error {
    fn io(path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.to_owned(),
            source,
        }
    }

    fn policy(policy: &str, err: &dyn std::fmt::Display) -> Self {
        Self::Policy {
            policy: policy.to_owned(),
            reason: err.to_string(),
        }
    }
}

/// JSON Schema (draft 2020-12) of each document kind, keyed by its directory name
/// (`realms`, `apps`, `partners`, `nhi`).
#[must_use]
pub fn export_schemas() -> BTreeMap<&'static str, serde_json::Value> {
    BTreeMap::from([
        (
            ResourceKind::Realm.dir(),
            schemars::schema_for!(model::RealmConfig).to_value(),
        ),
        (
            ResourceKind::App.dir(),
            schemars::schema_for!(model::AppConfig).to_value(),
        ),
        (
            ResourceKind::Partner.dir(),
            schemars::schema_for!(model::PartnerConfig).to_value(),
        ),
        (
            ResourceKind::Nhi.dir(),
            schemars::schema_for!(model::NhiConfig).to_value(),
        ),
    ])
}
