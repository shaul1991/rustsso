//! Loading, extension policies and audit trace shared by the runtime policy engines.

use std::collections::BTreeSet;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::evaluator::PolicyEvaluator;
use crate::model::SCHEMA_VERSION;

/// What one rule contributed to a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    /// The rule did not match the request.
    NotApplicable,
    /// The rule matched and is satisfied; any session or `DPoP` constraint it carries applies.
    Pass,
    RequireStepUp,
    RequireHumanApproval,
    Deny,
}

/// One evaluated rule. Every decision lists all of its rules, in a stable order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTrace {
    pub rule_id: String,
    pub effect: RuleEffect,
    pub reason: String,
}

/// A verdict and every rule that was evaluated for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision<V> {
    pub verdict: V,
    pub trace: Vec<RuleTrace>,
}

#[derive(Debug, Default)]
pub(crate) struct Trace(Vec<RuleTrace>);

impl Trace {
    pub(crate) fn push(
        &mut self,
        rule_id: impl Into<String>,
        effect: RuleEffect,
        reason: impl Into<String>,
    ) {
        self.0.push(RuleTrace {
            rule_id: rule_id.into(),
            effect,
            reason: reason.into(),
        });
    }

    /// Records one denial per failure, or a single pass when there is none.
    pub(crate) fn check(&mut self, rule_id: &str, failures: Vec<String>) {
        if failures.is_empty() {
            self.push(rule_id, RuleEffect::Pass, "satisfied");
        }
        for reason in failures {
            self.push(rule_id, RuleEffect::Deny, reason);
        }
    }

    pub(crate) fn deny_if(&mut self, rule_id: &str, failed: bool, reason: String) {
        self.check(rule_id, Vec::from_iter(failed.then_some(reason)));
    }

    /// Joined reasons of the entries with `effect`; `None` when there are none.
    pub(crate) fn reasons(&self, effect: RuleEffect) -> Option<String> {
        let entries = self.0.iter().filter(|entry| entry.effect == effect);
        let reasons: Vec<&str> = entries.map(|entry| entry.reason.as_str()).collect();
        (!reasons.is_empty()).then(|| reasons.join("; "))
    }

    pub(crate) fn decide<V>(self, verdict: V) -> Decision<V> {
        let trace = self.0;
        Decision { verdict, trace }
    }
}

/// A declarative policy that a [`PolicyEngine`] can load.
pub trait PolicyDocument: DeserializeOwned {
    /// Names the policy in error messages.
    const NAME: &'static str;

    /// # Errors
    /// The first inconsistency found.
    fn validate(&self) -> Result<(), String>;
}

/// A validated policy document plus its extension Rego policies.
#[derive(Debug, Clone)]
pub struct PolicyEngine<P> {
    pub(crate) policy: P,
    pub(crate) extensions: PolicyEvaluator,
}

impl<P: PolicyDocument> PolicyEngine<P> {
    /// # Errors
    /// Everything [`PolicyDocument::validate`] rejects.
    pub fn new(policy: P) -> Result<Self, Error> {
        policy
            .validate()
            .map_err(|reason| Error::policy(P::NAME, &reason))?;
        Ok(Self {
            policy,
            extensions: PolicyEvaluator::extensions_only(),
        })
    }

    /// Loads a policy document written in YAML or JSON.
    ///
    /// # Errors
    /// If it does not parse or validate.
    pub fn from_yaml(text: &str) -> Result<Self, Error> {
        Self::new(serde_yaml_ng::from_str(text).map_err(|err| Error::policy(P::NAME, &err))?)
    }

    /// Adds a Rego policy below `rustsso.extensions`. Its `deny` set can only add denials; the
    /// `evaluate` method documents the input it sees.
    ///
    /// # Errors
    /// See [`PolicyEvaluator::add_policy`].
    pub fn add_policy(&mut self, name: &str, rego: &str) -> Result<(), Error> {
        self.extensions
            .add_probed(name, rego, serde_json::json!({}))
    }
}

pub(crate) fn check_version(found: u32) -> Result<(), String> {
    let error = || format!("unsupported schema_version {found}");
    (found == SCHEMA_VERSION).then_some(()).ok_or_else(error)
}

/// Configured rule ids must be unique and must not pose as built-in ones in the trace.
pub(crate) fn check_rule_id<'a>(
    id: &'a str,
    reserved_prefix: &str,
    seen: &mut BTreeSet<&'a str>,
) -> Result<(), String> {
    if id.trim().is_empty() || id.starts_with(reserved_prefix) || !seen.insert(id) {
        return Err(format!("rule id {id:?} is blank, reserved or duplicated"));
    }
    Ok(())
}

/// Serde string conversions for a type with `FromStr<Err = String>` and `Display`.
macro_rules! string_serde {
    ($ty:ty) => {
        impl TryFrom<String> for $ty {
            type Error = String;
            fn try_from(text: String) -> Result<Self, String> {
                text.parse()
            }
        }
        impl From<$ty> for String {
            fn from(value: $ty) -> Self {
                value.to_string()
            }
        }
    };
}
pub(crate) use string_serde;
