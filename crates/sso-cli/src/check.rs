//! `rustsso check`: load a configuration directory and evaluate the guardrails.

use std::path::{Path, PathBuf};

use sso_policy::{PolicyEvaluator, Violation, check_dir};

/// What `check` found.
#[derive(Debug)]
pub enum CheckOutcome {
    /// Every rule passed.
    Pass {
        /// Fingerprint of the checked bundle.
        config_sha256: String,
        /// Number of declared resources.
        resources: usize,
    },
    /// At least one rule denied.
    Violations(Vec<Violation>),
    /// The directory could not be loaded or a policy could not be evaluated. Never a pass.
    Failed(String),
}

impl CheckOutcome {
    /// Process exit code: `0` only for a pass, `1` for violations, `2` otherwise.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Pass { .. } => 0,
            Self::Violations(_) => 1,
            Self::Failed(_) => 2,
        }
    }
}

/// Checks the bundle in `config_dir` against the built-in `OPA-01`..`OPA-12` rules and the
/// extension policies in `policy_files`, as of `now_epoch_sec`.
#[must_use]
pub fn run(config_dir: &Path, policy_files: &[PathBuf], now_epoch_sec: i64) -> CheckOutcome {
    let checked = PolicyEvaluator::new().and_then(|mut evaluator| {
        for file in policy_files {
            evaluator.add_policy_file(file)?;
        }
        let bundle = check_dir(config_dir, &evaluator, now_epoch_sec)?;
        Ok((bundle.config_sha256()?, bundle.fingerprints()?.len()))
    });
    match checked {
        Ok((config_sha256, resources)) => CheckOutcome::Pass {
            config_sha256,
            resources,
        },
        Err(sso_policy::Error::PolicyViolations { violations }) => {
            CheckOutcome::Violations(violations)
        }
        Err(err) => CheckOutcome::Failed(err.to_string()),
    }
}
