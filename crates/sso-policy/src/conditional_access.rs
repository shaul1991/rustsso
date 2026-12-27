//! Conditional access: decides a login, step-up or token issuance from its context.
//!
//! Every matching rule applies and the strictest outcome wins (deny, then step-up, then the
//! shortest session), so the order rules are written in never matters. Extension Rego policies
//! can only add denials.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, Weekday};

use crate::engine::{
    Decision, PolicyDocument, PolicyEngine, RuleEffect, Trace, check_rule_id, check_version,
    string_serde,
};

/// An IPv4 or IPv6 network such as `10.0.0.0/8` or `2001:db8::/32`.
///
/// Parsing is strict: the prefix length is mandatory, host bits must be zero, and IPv4 networks
/// must be written as IPv4. A policy with an invalid network does not load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr {
    network: IpAddr,
    prefix_len: u8,
}

impl Cidr {
    /// IPv4-mapped IPv6 addresses (`::ffff:10.0.0.1`) are matched as the IPv4 address.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (width, network) = width_and_bits(self.network);
        let (ip_width, ip) = width_and_bits(ip.to_canonical());
        let host_bits = width - u32::from(self.prefix_len);
        width == ip_width && (network ^ ip).checked_shr(host_bits).unwrap_or(0) == 0
    }
}

fn width_and_bits(ip: IpAddr) -> (u32, u128) {
    match ip {
        IpAddr::V4(ip) => (32, ip.to_bits().into()),
        IpAddr::V6(ip) => (128, ip.to_bits()),
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let invalid = || format!("invalid CIDR {text:?}");
        let (address, len) = text.split_once('/').ok_or_else(invalid)?;
        let network: IpAddr = address.parse().map_err(|_| invalid())?;
        let prefix_len: u8 = len.parse().map_err(|_| invalid())?;
        let (width, bits) = width_and_bits(network);
        let host_bits = width.checked_sub(prefix_len.into()).ok_or_else(invalid)?;
        // `trailing_zeros` of zero is 128, so the all-zero network accepts every length.
        let has_host_bits = bits.trailing_zeros() < host_bits;
        // The length must be plain digits; `u8::from_str` also accepts `+8`.
        let is_plain = network.to_canonical() == network && prefix_len.to_string() == len;
        if has_host_bits || !is_plain {
            return Err(invalid());
        }
        Ok(Self {
            network,
            prefix_len,
        })
    }
}

string_serde!(Cidr);

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionalAccessPolicy {
    pub schema_version: u32,
    pub networks: NetworkPolicy,
    /// Baseline authentication per client sensitivity tier; `critical` must require something.
    pub tiers: TierRequirements,
    /// Session clamp per effective risk level.
    pub sessions: SessionPolicy,
    #[serde(default)]
    pub rules: Vec<AccessRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub trusted: BTreeSet<Cidr>,
    /// Always denied, even inside a trusted network. While this is non-empty, a request whose
    /// address is unknown is denied too.
    #[serde(default)]
    pub blocked: BTreeSet<Cidr>,
    /// Lowest risk level assumed outside the trusted networks.
    pub untrusted_risk: RiskLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierRequirements {
    pub standard: AuthRequirement,
    pub elevated: AuthRequirement,
    pub critical: AuthRequirement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPolicy {
    pub low: SessionLimits,
    pub medium: SessionLimits,
    pub high: SessionLimits,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLimits {
    pub max_session_secs: u32,
    pub idle_timeout_secs: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthRequirement {
    pub amr: BTreeSet<Amr>,
    /// Implies `passkey_uv`.
    pub fresh_uv_within_secs: Option<u64>,
}

impl AuthRequirement {
    fn is_empty(&self) -> bool {
        self.amr.is_empty() && self.fresh_uv_within_secs.is_none()
    }

    fn is_met(&self, context: &AccessContext) -> bool {
        let passkey = context.amr.contains(&Amr::PasskeyUv);
        // A user-verified passkey is two factors by itself.
        let amr_met = passkey || self.amr.is_subset(&context.amr);
        let is_fresh = |max| passkey && context.uv_age_secs.is_some_and(|age| age <= max);
        amr_met && self.fresh_uv_within_secs.is_none_or(is_fresh)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Amr {
    TwoFactor,
    PasskeyUv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityTier {
    Standard,
    Elevated,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessEvent {
    Login,
    StepUp,
    TokenIssuance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkZone {
    Trusted,
    Untrusted,
}

/// A rule applies when all of its conditions match; its effects are then all enforced.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessRule {
    /// Required: a blank id does not load.
    pub id: String,
    pub when: Conditions,
    pub deny: bool,
    /// Deny outside all of these windows; empty means any time.
    pub allowed_windows: Vec<TimeWindow>,
    pub require: AuthRequirement,
    pub session: Option<SessionLimits>,
    pub require_dpop: bool,
}

/// An empty or absent condition matches everything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Conditions {
    pub events: BTreeSet<AccessEvent>,
    pub tiers: BTreeSet<SensitivityTier>,
    pub any_group: BTreeSet<String>,
    pub any_role: BTreeSet<String>,
    pub network: Option<NetworkZone>,
    pub min_risk: Option<RiskLevel>,
}

impl Conditions {
    fn matches(&self, context: &AccessContext, zone: NetworkZone, risk: RiskLevel) -> bool {
        (self.events.is_empty() || self.events.contains(&context.event))
            && (self.tiers.is_empty() || self.tiers.contains(&context.client_tier))
            && (self.any_group.is_empty() || !self.any_group.is_disjoint(&context.groups))
            && (self.any_role.is_empty() || !self.any_role.is_disjoint(&context.roles))
            && self.network.is_none_or(|wanted| wanted == zone)
            && self.min_risk.is_none_or(|min| risk >= min)
    }
}

/// `start_hour` (inclusive) to `end_hour` (exclusive, up to 24) in UTC. A window does not cross
/// midnight; write an overnight window as two.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeWindow {
    /// `Monday` .. `Sunday`.
    pub days: BTreeSet<String>,
    pub start_hour: u8,
    pub end_hour: u8,
}

/// Facts about one request, all established by the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessContext {
    pub event: AccessEvent,
    pub now_epoch_sec: i64,
    /// Peer address after trusted-proxy handling; `None` counts as untrusted.
    pub client_ip: Option<IpAddr>,
    pub client_tier: SensitivityTier,
    pub groups: BTreeSet<String>,
    pub roles: BTreeSet<String>,
    /// Risk signal of the caller; the network can raise it but not lower it.
    pub risk: RiskLevel,
    pub amr: BTreeSet<Amr>,
    pub uv_age_secs: Option<u64>,
    /// Session lifetime the client would otherwise get; it is only ever shortened.
    pub requested_session_secs: Option<u32>,
    pub requested_idle_secs: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyCode {
    NetworkBlocked,
    InvalidClock,
    OutsideTimeWindow,
    RuleDenied,
    /// An extension Rego policy denied, or could not be evaluated.
    ExtensionDenied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum AccessDecision {
    Allow {
        max_session_secs: u32,
        idle_timeout_secs: u32,
        require_dpop: bool,
    },
    RequireStepUp {
        /// Everything the matching rules require, not only what is missing.
        required_amr: BTreeSet<Amr>,
        max_uv_age_secs: Option<u64>,
        reason: String,
    },
    Deny {
        /// The first denial in trace order.
        code: DenyCode,
        reason: String,
    },
}

pub type AccessOutcome = Decision<AccessDecision>;
pub type ConditionalAccessEngine = PolicyEngine<ConditionalAccessPolicy>;

/// Accumulates the strictest outcome while the rules run.
#[derive(Default)]
struct Evaluation {
    trace: Trace,
    deny: Option<DenyCode>,
    required: AuthRequirement,
    limits: SessionLimits,
    require_dpop: bool,
}

impl Evaluation {
    fn deny(&mut self, rule_id: &str, code: DenyCode, reason: &str) {
        self.deny.get_or_insert(code);
        self.trace.push(rule_id, RuleEffect::Deny, reason);
    }

    fn require(&mut self, rule_id: &str, wanted: &AuthRequirement, context: &AccessContext) {
        self.required.amr.extend(&wanted.amr);
        if let Some(max) = wanted.fresh_uv_within_secs {
            self.required.amr.insert(Amr::PasskeyUv);
            let current = self.required.fresh_uv_within_secs.unwrap_or(max);
            self.required.fresh_uv_within_secs = Some(current.min(max));
        }
        if wanted.is_met(context) {
            self.trace.push(rule_id, RuleEffect::Pass, "satisfied");
        } else {
            let reason = format!("{rule_id} requires stronger or fresher authentication");
            self.trace.push(rule_id, RuleEffect::RequireStepUp, reason);
        }
    }

    fn clamp(&mut self, limits: SessionLimits) {
        let current = &mut self.limits;
        current.max_session_secs = current.max_session_secs.min(limits.max_session_secs);
        current.idle_timeout_secs = current.idle_timeout_secs.min(limits.idle_timeout_secs);
    }

    fn finish(mut self, context: &AccessContext) -> AccessOutcome {
        self.clamp(SessionLimits {
            max_session_secs: context.requested_session_secs.unwrap_or(u32::MAX),
            idle_timeout_secs: context.requested_idle_secs.unwrap_or(u32::MAX),
        });
        let decision = if let Some(reason) = self.trace.reasons(RuleEffect::Deny) {
            // Only extension denials are recorded without a code.
            let code = self.deny.unwrap_or(DenyCode::ExtensionDenied);
            AccessDecision::Deny { code, reason }
        } else if let Some(reason) = self.trace.reasons(RuleEffect::RequireStepUp) {
            AccessDecision::RequireStepUp {
                required_amr: self.required.amr,
                max_uv_age_secs: self.required.fresh_uv_within_secs,
                reason,
            }
        } else {
            let max_session_secs = self.limits.max_session_secs;
            AccessDecision::Allow {
                max_session_secs,
                idle_timeout_secs: self.limits.idle_timeout_secs.min(max_session_secs),
                require_dpop: self.require_dpop,
            }
        };
        self.trace.decide(decision)
    }
}

impl ConditionalAccessEngine {
    /// Decides one request. A policy that cannot be evaluated is a denial.
    ///
    /// Extension policies see `input.context` (the [`AccessContext`]) and the derived
    /// `input.network`, `input.risk`, `input.utc_day` and `input.utc_hour`.
    #[must_use]
    pub fn evaluate(&self, context: &AccessContext) -> AccessOutcome {
        let networks = &self.policy.networks;
        let in_any = |set: &BTreeSet<Cidr>| {
            let ip = context.client_ip;
            ip.is_some_and(|ip| set.iter().any(|cidr| cidr.contains(ip)))
        };
        let (zone, risk) = if in_any(&networks.trusted) {
            (NetworkZone::Trusted, context.risk)
        } else {
            let risk = context.risk.max(networks.untrusted_risk);
            (NetworkZone::Untrusted, risk)
        };
        let (session_rule, limits) = match risk {
            RiskLevel::Low => ("CA-SESSION-LOW", self.policy.sessions.low),
            RiskLevel::Medium => ("CA-SESSION-MEDIUM", self.policy.sessions.medium),
            RiskLevel::High => ("CA-SESSION-HIGH", self.policy.sessions.high),
        };
        let mut eval = Evaluation {
            limits,
            ..Evaluation::default()
        };
        let unknown = context.client_ip.is_none() && !networks.blocked.is_empty();
        if unknown || in_any(&networks.blocked) {
            let reason = "client address is blocked or unknown";
            eval.deny("CA-NETWORK", DenyCode::NetworkBlocked, reason);
        } else {
            let reason = format!("{zone:?} network").to_lowercase();
            eval.trace.push("CA-NETWORK", RuleEffect::Pass, reason);
        }

        let now = OffsetDateTime::from_unix_timestamp(context.now_epoch_sec).ok();
        let now = now.map(|now| (now.weekday().to_string(), now.hour()));
        if now.is_none() {
            eval.deny("CA-CLOCK", DenyCode::InvalidClock, "clock is out of range");
        }

        let (tier_rule, tier) = match context.client_tier {
            SensitivityTier::Standard => ("CA-TIER-STANDARD", &self.policy.tiers.standard),
            SensitivityTier::Elevated => ("CA-TIER-ELEVATED", &self.policy.tiers.elevated),
            SensitivityTier::Critical => ("CA-TIER-CRITICAL", &self.policy.tiers.critical),
        };
        eval.require(tier_rule, tier, context);
        let reason = format!("{risk:?} risk session limits").to_lowercase();
        eval.trace.push(session_rule, RuleEffect::Pass, reason);

        for rule in &self.policy.rules {
            if !rule.when.matches(context, zone, risk) {
                let reason = "conditions do not match";
                eval.trace.push(&rule.id, RuleEffect::NotApplicable, reason);
                continue;
            }
            eval.require_dpop |= rule.require_dpop;
            if let Some(limits) = rule.session {
                eval.clamp(limits);
            }
            let in_window = rule.allowed_windows.is_empty()
                || now.as_ref().is_some_and(|(day, hour)| {
                    rule.allowed_windows.iter().any(|w| w.contains(day, *hour))
                });
            if rule.deny {
                eval.deny(&rule.id, DenyCode::RuleDenied, "denied by rule");
            } else if in_window {
                eval.require(&rule.id, &rule.require, context);
            } else {
                let reason = "outside the allowed time window";
                eval.deny(&rule.id, DenyCode::OutsideTimeWindow, reason);
            }
        }

        let input = serde_json::json!({
            "context": context,
            "network": zone,
            "risk": risk,
            "utc_day": now.as_ref().map(|(day, _)| day),
            "utc_hour": now.as_ref().map(|(_, hour)| hour),
        });
        self.extensions
            .trace_denials(input, "CA-EXTENSION", &mut eval.trace);
        eval.finish(context)
    }
}

impl TimeWindow {
    fn contains(&self, day: &str, hour: u8) -> bool {
        self.days.contains(day) && (self.start_hour..self.end_hour).contains(&hour)
    }

    fn is_valid(&self) -> bool {
        !self.days.is_empty()
            && self.days.iter().all(|day| Weekday::from_str(day).is_ok())
            && self.start_hour < self.end_hour
            && self.end_hour <= 24
    }
}

impl PolicyDocument for ConditionalAccessPolicy {
    const NAME: &'static str = "conditional_access";

    fn validate(&self) -> Result<(), String> {
        check_version(self.schema_version)?;
        if self.tiers.critical.is_empty() {
            return Err("critical clients must have an authentication requirement".to_owned());
        }
        let mut limits = vec![self.sessions.low, self.sessions.medium, self.sessions.high];
        limits.extend(self.rules.iter().filter_map(|rule| rule.session));
        let is_zero = |l: &SessionLimits| l.max_session_secs == 0 || l.idle_timeout_secs == 0;
        if limits.iter().any(is_zero) {
            return Err("session limits must be positive".to_owned());
        }
        let mut ids = BTreeSet::new();
        for rule in &self.rules {
            let id = &rule.id;
            check_rule_id(id, "CA-", &mut ids)?;
            if !rule.allowed_windows.iter().all(TimeWindow::is_valid) {
                return Err(format!("rule {id:?} has an invalid time window"));
            }
            let constrains = rule.require_dpop || rule.session.is_some();
            let demands = !rule.allowed_windows.is_empty() || !rule.require.is_empty();
            if !(rule.deny || constrains || demands) {
                return Err(format!("rule {id:?} has no effect"));
            }
        }
        Ok(())
    }
}
