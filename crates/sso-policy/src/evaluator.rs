//! `regorus` wrapper that evaluates a [`ConfigBundle`] against the guardrail policies.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use regorus::Engine;
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::bundle::{ConfigBundle, Plan, ResourceKey, plan};
use crate::engine::{RuleEffect, Trace};

const BUILTIN_NAME: &str = "policies/oidc_guardrails.rego";
const BUILTIN_REGO: &str = include_str!("../../../policies/oidc_guardrails.rego");
const BUILTIN_DENY: &str = "data.rustsso.guardrails.deny";
/// Extension policies live below this package and cannot redefine built-in rules or helpers.
const EXTENSION_PACKAGE_PREFIX: &str = "data.rustsso.extensions.";

/// One denied condition.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Violation {
    /// `OPA-01` .. `OPA-12` for the built-in bundle; extension policies choose their own ids.
    #[serde(rename = "rule")]
    pub rule_id: String,
    /// The offending resource, e.g. `apps/miniapp-commerce`.
    pub resource: String,
    #[serde(rename = "message")]
    pub reason: String,
}

/// Result of one evaluation; violations are sorted by rule id, resource and reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReport {
    pub violations: Vec<Violation>,
}

impl PolicyReport {
    /// `true` only when no rule denied.
    #[must_use]
    pub fn is_pass(&self) -> bool {
        self.violations.is_empty()
    }

    /// Turns a failed report into [`Error::PolicyViolations`].
    ///
    /// # Errors
    /// If any rule denied.
    pub fn require_pass(self) -> Result<(), Error> {
        if self.is_pass() {
            Ok(())
        } else {
            Err(Error::PolicyViolations {
                violations: self.violations,
            })
        }
    }
}

/// Holds the compiled policy set: the built-in guardrails plus any extension policies.
#[derive(Debug, Clone)]
pub struct PolicyEvaluator {
    engine: Engine,
    deny_rules: Vec<String>,
}

impl PolicyEvaluator {
    /// Creates an evaluator with the built-in `OPA-01`..`OPA-12` bundle.
    ///
    /// # Errors
    /// If the embedded policy does not compile.
    pub fn new() -> Result<Self, Error> {
        let mut evaluator = Self::extensions_only();
        evaluator
            .engine
            .add_policy(BUILTIN_NAME.to_owned(), BUILTIN_REGO.to_owned())
            .map_err(|err| Error::policy(BUILTIN_NAME, &err))?;
        evaluator.deny_rules.push(BUILTIN_DENY.to_owned());
        Ok(evaluator)
    }

    /// No built-in rules; the runtime engines use it for their extension policies.
    pub(crate) fn extensions_only() -> Self {
        let mut engine = Engine::new();
        // A failing builtin must abort the evaluation, not turn a deny rule undefined.
        engine.set_strict_builtin_errors(true);
        Self {
            engine,
            deny_rules: Vec::new(),
        }
    }

    /// Adds an extension policy. It must declare a package below `rustsso.extensions` and
    /// define `deny` as a set of `{"rule", "resource", "message"}` objects over the same input
    /// as the built-in bundle. Extensions can only add violations.
    ///
    /// # Errors
    /// If the policy does not compile, uses another package, or has no usable `deny` rule. The
    /// evaluator is left unchanged in that case.
    pub fn add_policy(&mut self, name: &str, rego: &str) -> Result<(), Error> {
        // Evaluate once against an empty bundle so a missing or malformed `deny` fails here.
        self.add_probed(name, rego, policy_input(&ConfigBundle::default(), 0)?)
    }

    /// [`PolicyEvaluator::add_policy`] for any input document; `probe` is a minimal one.
    pub(crate) fn add_probed(
        &mut self,
        name: &str,
        rego: &str,
        probe: serde_json::Value,
    ) -> Result<(), Error> {
        let mut engine = self.engine.clone();
        let package = engine
            .add_policy(name.to_owned(), rego.to_owned())
            .map_err(|err| Error::policy(name, &err))?;
        if !package.starts_with(EXTENSION_PACKAGE_PREFIX) {
            return Err(Error::Policy {
                policy: name.to_owned(),
                reason: format!("package must be below rustsso.extensions, found {package}"),
            });
        }
        let deny_rule = format!("{package}.deny");
        engine.set_input(probe.into());
        eval_deny(&mut engine, &deny_rule)?;

        self.engine = engine;
        if !self.deny_rules.contains(&deny_rule) {
            self.deny_rules.push(deny_rule);
        }
        Ok(())
    }

    /// Adds an extension policy from a `.rego` file; see [`PolicyEvaluator::add_policy`].
    ///
    /// # Errors
    /// If the file cannot be read, plus everything [`PolicyEvaluator::add_policy`] rejects.
    pub fn add_policy_file(&mut self, path: impl AsRef<Path>) -> Result<(), Error> {
        let path = path.as_ref();
        let rego = fs::read_to_string(path).map_err(|source| Error::io(path, source))?;
        self.add_policy(&path.display().to_string(), &rego)
    }

    /// Evaluates every loaded policy against `bundle`. `now_epoch_sec` is the caller's clock
    /// (Unix seconds); the policies never read wall-clock time themselves, so the same inputs
    /// always give the same report.
    ///
    /// # Errors
    /// If the bundle fails [`ConfigBundle::validate`] or a policy cannot be evaluated. An error
    /// is never a pass: callers must treat it as a failed check.
    pub fn evaluate(
        &self,
        bundle: &ConfigBundle,
        now_epoch_sec: i64,
    ) -> Result<PolicyReport, Error> {
        bundle.validate()?;
        let violations = self.eval_input(policy_input(bundle, now_epoch_sec)?)?;
        Ok(PolicyReport { violations })
    }

    fn eval_input(&self, input: serde_json::Value) -> Result<Vec<Violation>, Error> {
        let mut engine = self.engine.clone();
        engine.set_input(input.into());

        let mut violations = Vec::new();
        for rule in &self.deny_rules {
            violations.extend(eval_deny(&mut engine, rule)?);
        }
        violations.sort();
        violations.dedup();
        Ok(violations)
    }

    /// Records every violation as a denial; a failed evaluation denies as `error_rule_id`.
    pub(crate) fn trace_denials(
        &self,
        input: serde_json::Value,
        error_rule_id: &str,
        trace: &mut Trace,
    ) {
        match self.eval_input(input) {
            Ok(violations) => {
                for v in violations {
                    let reason = format!("{}: {}", v.resource, v.reason);
                    trace.push(v.rule_id, RuleEffect::Deny, reason);
                }
            }
            Err(err) => trace.push(error_rule_id, RuleEffect::Deny, err.to_string()),
        }
    }
}

fn policy_input(bundle: &ConfigBundle, now_epoch_sec: i64) -> Result<serde_json::Value, Error> {
    let mut input = serde_json::to_value(bundle)?;
    input["now_epoch_sec"] = now_epoch_sec.into();
    for (id, nhi) in &bundle.nhi {
        if let Some(expires_at) = nhi.expires_at {
            input["nhi"][id]["expires_at_epoch_sec"] = expires_at.unix_timestamp().into();
        }
    }
    Ok(input)
}

fn eval_deny(engine: &mut Engine, rule: &str) -> Result<Vec<Violation>, Error> {
    let value = engine
        .eval_rule(rule.to_owned())
        .map_err(|err| Error::policy(rule, &err))?;
    let json = value
        .to_json_str()
        .map_err(|err| Error::policy(rule, &err))?;
    serde_json::from_str(&json).map_err(|err| Error::Policy {
        policy: rule.to_owned(),
        reason: format!("deny must be a set of {{rule, resource, message}} objects: {err}"),
    })
}

/// `check`: loads the config root and evaluates it. The bundle is returned only when every
/// policy passes.
///
/// # Errors
/// Everything [`ConfigBundle::load_dir`] and [`PolicyEvaluator::evaluate`] reject, and
/// [`Error::PolicyViolations`] (carrying the rule ids) if any rule denies.
pub fn check_dir(
    root: impl AsRef<Path>,
    evaluator: &PolicyEvaluator,
    now_epoch_sec: i64,
) -> Result<ConfigBundle, Error> {
    let bundle = ConfigBundle::load_dir(root)?;
    evaluator.evaluate(&bundle, now_epoch_sec)?.require_pass()?;
    Ok(bundle)
}

/// `plan` with the policy gate: the plan is produced only for a desired bundle that passes
/// every policy. Use this, not [`plan`], for anything that may be approved or applied.
///
/// # Errors
/// Everything [`PolicyEvaluator::evaluate`] and [`plan`] reject, and
/// [`Error::PolicyViolations`] (carrying the rule ids) if any rule denies.
pub fn plan_checked(
    applied: &BTreeMap<ResourceKey, String>,
    desired: &ConfigBundle,
    evaluator: &PolicyEvaluator,
    now_epoch_sec: i64,
) -> Result<Plan, Error> {
    evaluator.evaluate(desired, now_epoch_sec)?.require_pass()?;
    plan(applied, desired)
}
