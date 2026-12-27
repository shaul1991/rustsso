//! AI delegation and Rich Authorization Requests (`authorization_details`, RFC 9396).
//!
//! Everything is an allowlist: an unknown agent, tool, action, resource or detail type is
//! denied. An allowed request then runs autonomously only if each action is listed in
//! `autonomous_actions` or stays below the limit of a [`HighRiskRule`]; anything else needs a
//! step-up or a human approval. Extension Rego policies can only add denials.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::Error;
use crate::engine::{
    Decision, PolicyDocument, PolicyEngine, RuleEffect, Trace, check_rule_id, check_version,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationPolicy {
    pub schema_version: u32,
    /// Longest accepted actor chain; a user delegating directly to one agent is depth 1.
    pub max_delegation_depth: u32,
    pub max_delegation_ttl_sec: u32,
    /// How recent user verification must be to satisfy a `step_up` rule.
    pub step_up_max_age_sec: u64,
    /// Accepted `authorization_details[].type` values.
    pub authorization_detail_types: BTreeSet<String>,
    /// Low-risk actions an agent may perform without a human.
    #[serde(default)]
    pub autonomous_actions: BTreeSet<String>,
    /// Resources that always need a sender-constrained (`DPoP`) token.
    #[serde(default)]
    pub require_dpop_resource_prefixes: BTreeSet<String>,
    #[serde(default)]
    pub high_risk: Vec<HighRiskRule>,
    pub agents: BTreeMap<String, AgentRules>,
}

/// What one agent may do. Deny lists win over allowlists. Actions and tools match exactly on
/// allowlists, while a denied `write` also covers `write:prod`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentRules {
    pub allowed_tools: BTreeSet<String>,
    pub allowed_actions: BTreeSet<String>,
    /// Matched on `/` boundaries: `api/orders` covers `api/orders/1`, not `api/orders-old`.
    /// A prefix ending in `/` or `:` covers everything below it.
    pub allowed_resource_prefixes: BTreeSet<String>,
    pub denied_tools: BTreeSet<String>,
    pub denied_actions: BTreeSet<String>,
    pub denied_resource_prefixes: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HighRiskRule {
    pub id: String,
    /// Covers the action itself and its `:`-qualified forms (`delete` covers `delete:prod`).
    pub action: String,
    /// Empty means every resource.
    #[serde(default)]
    pub resource_prefixes: BTreeSet<String>,
    /// Currency -> largest amount (minor units) that stays autonomous, summed over the request.
    /// Empty means the action is always high-risk; a missing amount or an unlisted currency is
    /// treated as above the limit.
    #[serde(default)]
    pub autonomous_limit_minor: BTreeMap<String, u64>,
    pub oversight: Oversight,
    #[serde(default = "crate::model::default_true")]
    pub require_dpop: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Oversight {
    StepUp,
    HumanApproval,
}

/// One RFC 9396 authorization detail. Unknown fields are rejected, as the RFC requires,
/// and so is anything but a JSON object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthorizationDetail {
    #[serde(rename = "type")]
    pub kind: String,
    pub tool: String,
    pub actions: BTreeSet<String>,
    /// The resources the actions apply to.
    pub locations: BTreeSet<String>,
    pub amount: Option<Amount>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Amount {
    pub currency: String,
    pub minor_units: u64,
}

/// The members of an [`AuthorizationDetail`]. What `derive` makes of them would also take
/// their values by position, from an array.
#[derive(Deserialize)]
#[serde(remote = "AuthorizationDetail", deny_unknown_fields)]
struct DetailMembers {
    #[serde(rename = "type")]
    kind: String,
    tool: String,
    actions: BTreeSet<String>,
    locations: BTreeSet<String>,
    amount: Option<Amount>,
}

/// As [`DetailMembers`], of an [`Amount`].
#[derive(Deserialize)]
#[serde(remote = "Amount", deny_unknown_fields)]
struct AmountMembers {
    currency: String,
    minor_units: u64,
}

/// `Deserialize` for a type from a JSON object of its members and from nothing else.
macro_rules! from_object_only {
    ($name:ident, $members:ident) => {
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct Object;
                impl<'de> Visitor<'de> for Object {
                    type Value = $name;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(concat!("an object: ", stringify!($name)))
                    }

                    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<$name, A::Error> {
                        $members::deserialize(MapAccessDeserializer::new(map))
                    }
                }
                deserializer.deserialize_map(Object)
            }
        }
    };
}

from_object_only!(AuthorizationDetail, DetailMembers);
from_object_only!(Amount, AmountMembers);

/// Parses the `authorization_details` request parameter.
///
/// # Errors
/// If it is not a JSON array of [`AuthorizationDetail`] objects; the request must be refused.
pub fn parse_authorization_details(json: &str) -> Result<Vec<AuthorizationDetail>, Error> {
    Ok(serde_json::from_str(json)?)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRequest {
    /// Agents from the first delegate to the one acting now. Every one of them must be allowed
    /// to do what is requested, so delegating never widens an agent's authority.
    pub actor_chain: Vec<String>,
    pub authorization_details: Vec<AuthorizationDetail>,
    /// `None` asks for the longest lifetime the policy grants.
    pub requested_ttl_sec: Option<u32>,
    /// The caller verified a `DPoP` proof the issued token will be bound to.
    pub dpop_bound: bool,
    /// Seconds since the delegating user's last user verification.
    pub uv_age_sec: Option<u64>,
    /// The caller verified a human approval bound to exactly these `authorization_details`.
    pub human_approved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum DelegationVerdict {
    Allow { ttl_sec: u32, require_dpop: bool },
    RequireStepUp { max_uv_age_sec: u64, reason: String },
    RequireHumanApproval { reason: String },
    Deny { reason: String },
}

pub type DelegationDecision = Decision<DelegationVerdict>;
pub type DelegationEvaluator = PolicyEngine<DelegationPolicy>;

impl DelegationEvaluator {
    /// Decides one request. A policy that cannot be evaluated is a denial. Amount limits apply
    /// per request; limiting the rate of requests is up to the caller.
    ///
    /// Extension policies see `input.request` (the [`DelegationRequest`]) and `input.depth`.
    #[must_use]
    pub fn evaluate(&self, request: &DelegationRequest) -> DelegationDecision {
        let mut trace = Trace::default();
        let agents = self.check_chain(request, &mut trace);
        let cap = self.policy.max_delegation_ttl_sec;
        let ttl_sec = request.requested_ttl_sec.unwrap_or(cap);
        let reason = format!("ttl {ttl_sec}s is outside 1..={cap}s");
        trace.deny_if("DLG-TTL", ttl_sec == 0 || ttl_sec > cap, reason);
        self.check_details(request, &mut trace);
        check_agents(request, &agents, &mut trace);
        let require_dpop = self.check_risk(request, &mut trace);
        let reason = "a sender-constrained token is required".to_owned();
        trace.deny_if("DLG-DPOP", require_dpop && !request.dpop_bound, reason);
        let input = serde_json::json!({"request": request, "depth": request.actor_chain.len()});
        self.extensions
            .trace_denials(input, "DLG-EXTENSION", &mut trace);

        let verdict = if let Some(reason) = trace.reasons(RuleEffect::Deny) {
            DelegationVerdict::Deny { reason }
        } else if let Some(reason) = trace.reasons(RuleEffect::RequireHumanApproval) {
            DelegationVerdict::RequireHumanApproval { reason }
        } else if let Some(reason) = trace.reasons(RuleEffect::RequireStepUp) {
            let max_uv_age_sec = self.policy.step_up_max_age_sec;
            DelegationVerdict::RequireStepUp {
                max_uv_age_sec,
                reason,
            }
        } else {
            DelegationVerdict::Allow {
                ttl_sec,
                require_dpop,
            }
        };
        trace.decide(verdict)
    }

    fn check_chain<'a>(
        &'a self,
        request: &'a DelegationRequest,
        trace: &mut Trace,
    ) -> BTreeMap<&'a str, &'a AgentRules> {
        let mut agents = BTreeMap::new();
        let mut failures = Vec::new();
        if request.actor_chain.is_empty() {
            failures.push("the actor chain is empty".to_owned());
        }
        for id in &request.actor_chain {
            if let Some(rules) = self.policy.agents.get(id) {
                agents.insert(id.as_str(), rules);
            } else {
                failures.push(format!("unknown agent {id:?}"));
            }
        }
        trace.check("DLG-AGENT", failures);

        let limit = self.policy.max_delegation_depth;
        let depth = request.actor_chain.len();
        let too_deep = u32::try_from(depth).map_or(true, |depth| depth > limit);
        let reason = format!("delegation depth {depth} exceeds the limit {limit}");
        trace.deny_if("DLG-DEPTH", too_deep, reason);
        agents
    }

    fn check_details(&self, request: &DelegationRequest, trace: &mut Trace) {
        let mut failures = Vec::new();
        if request.authorization_details.is_empty() {
            failures.push("authorization_details is empty".to_owned());
        }
        for detail in &request.authorization_details {
            let known_types = &self.policy.authorization_detail_types;
            if !known_types.contains(&detail.kind) {
                failures.push(format!("unknown authorization detail {:?}", detail.kind));
            }
            if detail.actions.is_empty() || detail.locations.is_empty() {
                failures.push("a detail must name its actions and locations".to_owned());
            }
            for location in detail.locations.iter().filter(|l| !is_canonical(l)) {
                failures.push(format!("location {location:?} is not canonical"));
            }
        }
        trace.check("DLG-RAR", failures);
    }

    /// Classifies every action; returns whether the token must be sender-constrained.
    fn check_risk(&self, request: &DelegationRequest, trace: &mut Trace) -> bool {
        let details = &request.authorization_details;
        let mut require_dpop = details.iter().flat_map(|d| &d.locations).any(|location| {
            let mut prefixes = self.policy.require_dpop_resource_prefixes.iter();
            prefixes.any(|prefix| overlaps(prefix, location))
        });

        for rule in &self.policy.high_risk {
            let matched: Vec<_> = details.iter().filter(|d| rule.matches(d)).collect();
            if matched.is_empty() {
                trace.push(&rule.id, RuleEffect::NotApplicable, "no matching action");
                continue;
            }
            require_dpop |= rule.require_dpop;
            let (satisfied, effect, need) = match rule.oversight {
                Oversight::StepUp => {
                    let max_age = self.policy.step_up_max_age_sec;
                    let fresh = request.uv_age_sec.is_some_and(|age| age <= max_age);
                    (fresh, RuleEffect::RequireStepUp, "fresh user verification")
                }
                Oversight::HumanApproval => {
                    let effect = RuleEffect::RequireHumanApproval;
                    (request.human_approved, effect, "human approval")
                }
            };
            let (effect, reason) = if rule.within_limit(&matched) {
                (RuleEffect::Pass, "within the autonomous limit".to_owned())
            } else if satisfied {
                (RuleEffect::Pass, format!("{need} given"))
            } else {
                (effect, format!("action {:?} needs {need}", rule.action))
            };
            trace.push(&rule.id, effect, reason);
        }

        // An allowed action nobody classified is not assumed to be harmless.
        let autonomous = &self.policy.autonomous_actions;
        let is_unclassified = |detail: &AuthorizationDetail, action: &str| {
            !autonomous.contains(action)
                && detail.locations.iter().any(|location| {
                    let mut rules = self.policy.high_risk.iter();
                    !rules.any(|rule| rule.covers(action, location))
                })
        };
        let unclassified: BTreeSet<&String> = details
            .iter()
            .flat_map(|d| d.actions.iter().filter(|a| is_unclassified(d, a)))
            .collect();
        let (effect, reason) = if unclassified.is_empty() || request.human_approved {
            (RuleEffect::Pass, "classified or approved".to_owned())
        } else {
            let reason = format!("actions {unclassified:?} are not autonomous");
            (RuleEffect::RequireHumanApproval, reason)
        };
        trace.push("DLG-AUTONOMY", effect, reason);
        require_dpop
    }
}

impl HighRiskRule {
    fn covers(&self, action: &str, location: &str) -> bool {
        let mut prefixes = self.resource_prefixes.iter();
        covers_action(&self.action, action)
            && (self.resource_prefixes.is_empty() || prefixes.any(|p| overlaps(p, location)))
    }

    fn matches(&self, detail: &AuthorizationDetail) -> bool {
        let mut actions = detail.actions.iter();
        actions.any(|action| detail.locations.iter().any(|l| self.covers(action, l)))
    }

    /// Amounts are summed so that splitting one transfer over several details does not help.
    fn within_limit(&self, details: &[&AuthorizationDetail]) -> bool {
        let mut totals: BTreeMap<&str, u64> = BTreeMap::new();
        for detail in details {
            let Some(amount) = &detail.amount else {
                return false;
            };
            let total = totals.entry(&amount.currency).or_default();
            *total = total.saturating_add(amount.minor_units);
        }
        totals.iter().all(|(currency, total)| {
            let limit = self.autonomous_limit_minor.get(*currency);
            limit.is_some_and(|limit| total <= limit)
        })
    }
}

fn check_agents(
    request: &DelegationRequest,
    agents: &BTreeMap<&str, &AgentRules>,
    trace: &mut Trace,
) {
    let (mut tools, mut actions, mut resources) = (Vec::new(), Vec::new(), Vec::new());
    for (agent, rules) in agents {
        for detail in &request.authorization_details {
            let tool = &detail.tool;
            if rules.denied_tools.contains(tool) || !rules.allowed_tools.contains(tool) {
                tools.push(format!("agent {agent:?} may not use tool {tool:?}"));
            }
            for action in &detail.actions {
                let mut denied = rules.denied_actions.iter();
                if denied.any(|d| covers_action(d, action))
                    || !rules.allowed_actions.contains(action)
                {
                    actions.push(format!("agent {agent:?} may not perform {action:?}"));
                }
            }
            for location in &detail.locations {
                let mut denied = rules.denied_resource_prefixes.iter();
                let mut allowed = rules.allowed_resource_prefixes.iter();
                if denied.any(|p| overlaps(p, location))
                    || !allowed.any(|p| covers_resource(p, location))
                {
                    resources.push(format!("agent {agent:?} may not access {location:?}"));
                }
            }
        }
    }
    trace.check("DLG-TOOL", tools);
    trace.check("DLG-ACTION", actions);
    trace.check("DLG-RESOURCE", resources);
}

fn covers_action(rule: &str, action: &str) -> bool {
    let rest = action.strip_prefix(rule);
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
}

fn covers_resource(prefix: &str, resource: &str) -> bool {
    resource.strip_prefix(prefix).is_some_and(|rest| {
        rest.is_empty() || prefix.ends_with(['/', ':']) || rest.starts_with(['/', '?', '#'])
    })
}

/// For restrictions: `api/admin/` also restricts `api/admin?x`, and asking for its parent `api/`
/// reaches it too.
fn overlaps(prefix: &str, resource: &str) -> bool {
    let path = resource.split(['?', '#']).next().unwrap_or_default();
    covers_resource(prefix.strip_suffix('/').unwrap_or(prefix), resource)
        || covers_resource(path, prefix)
}

/// Rejects spellings another component could resolve to a different resource than the one the
/// prefix rules saw: dot segments, empty segments, backslashes and percent-encoding.
fn is_canonical(resource: &str) -> bool {
    let path = resource.split(['?', '#']).next().unwrap_or_default();
    let path = path.split_once("://").map_or(path, |(_, rest)| rest);
    let path = path.strip_prefix('/').unwrap_or(path);
    let path = path.strip_suffix('/').unwrap_or(path);
    let is_ambiguous = |c: char| c == '\\' || c == '%' || c.is_whitespace() || c.is_control();
    let mut segments = path.split('/');
    !resource.contains(is_ambiguous) && segments.all(|s| !matches!(s, "" | "." | ".."))
}

impl PolicyDocument for DelegationPolicy {
    const NAME: &'static str = "delegation_policy";

    fn validate(&self) -> Result<(), String> {
        check_version(self.schema_version)?;
        if self.max_delegation_ttl_sec == 0 || self.step_up_max_age_sec == 0 {
            return Err("time limits must be positive".to_owned());
        }
        let mut names = vec![&self.authorization_detail_types, &self.autonomous_actions];
        let mut prefixes = vec![&self.require_dpop_resource_prefixes];
        for agent in self.agents.values() {
            names.extend([&agent.allowed_tools, &agent.allowed_actions]);
            names.extend([&agent.denied_tools, &agent.denied_actions]);
            prefixes.push(&agent.allowed_resource_prefixes);
            prefixes.push(&agent.denied_resource_prefixes);
        }
        let mut ids = BTreeSet::new();
        for rule in &self.high_risk {
            check_rule_id(&rule.id, "DLG-", &mut ids)?;
            check_name(&rule.action)?;
            prefixes.push(&rule.resource_prefixes);
        }
        names
            .into_iter()
            .flatten()
            .try_for_each(|n| check_name(n))?;
        let mut prefixes = prefixes.into_iter().flatten();
        prefixes.try_for_each(|prefix| {
            check_name(prefix)?;
            let error = || format!("resource prefix {prefix:?} is not canonical");
            is_canonical(prefix).then_some(()).ok_or_else(error)
        })
    }
}

/// Matching is literal, so a wildcard would silently never match.
fn check_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty() || name.contains('*') {
        return Err(format!("blank or wildcard entry {name:?}"));
    }
    Ok(())
}
