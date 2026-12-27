//! Limits of RFC 8693 on-behalf-of delegation, applied by the exchange grant (`exchange`).

use sso_domain::ActorChain;
use time::{Duration, OffsetDateTime};

use crate::tokens::MAX_ACT_DEPTH;

/// How far, and for how long, a user's authority may be handed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationLimits {
    /// Most actors an `act` chain may name. The provider neither issues nor accepts more
    /// than three, so a larger value means three; `0` turns delegation off.
    pub max_delegation_depth: usize,
    /// Longest lifetime of a token that carries `act`.
    pub max_delegated_ttl: Duration,
}

impl Default for DelegationLimits {
    fn default() -> Self {
        Self {
            max_delegation_depth: MAX_ACT_DEPTH,
            max_delegated_ttl: Duration::minutes(5),
        }
    }
}

impl DelegationLimits {
    pub(crate) fn admits(&self, chain: &ActorChain) -> bool {
        chain.depth() <= self.max_delegation_depth.min(MAX_ACT_DEPTH)
    }

    /// `exp` of an exchanged token: the target's own token lifetime, cut to the delegated
    /// one if the token carries `act`, and never past any of the tokens it came from.
    /// `None` if that leaves nothing.
    pub(crate) fn expires_at(
        &self,
        now: OffsetDateTime,
        target_ttl_secs: i64,
        delegated: bool,
        inputs: impl IntoIterator<Item = i64>,
    ) -> Option<i64> {
        let ttl = if delegated {
            target_ttl_secs.min(self.max_delegated_ttl.whole_seconds())
        } else {
            target_ttl_secs
        };
        let issued_at = now.unix_timestamp();
        let latest = issued_at.saturating_add(ttl);
        let exp = inputs.into_iter().fold(latest, i64::min);
        (exp > issued_at).then_some(exp)
    }
}

#[cfg(test)]
mod tests {
    use sso_domain::{Actor, ActorChain, ActorKind};
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use super::DelegationLimits;

    fn chain(depth: u128) -> ActorChain {
        let actor = |n| Actor {
            sub: Uuid::from_u128(n),
            kind: ActorKind::AiAgent,
        };
        ActorChain::new((1..=depth).map(actor).collect()).unwrap()
    }

    #[test]
    fn depth_can_be_lowered_and_never_raised_past_three() {
        let limits = |max_delegation_depth| DelegationLimits {
            max_delegation_depth,
            ..DelegationLimits::default()
        };
        assert!(DelegationLimits::default().admits(&chain(3)));
        assert!(!DelegationLimits::default().admits(&chain(4)));
        assert!(!limits(8).admits(&chain(4)));
        assert!(limits(1).admits(&chain(1)));
        assert!(!limits(1).admits(&chain(2)));
        assert!(!limits(0).admits(&chain(1)));
    }

    #[test]
    fn a_delegated_token_is_short_and_never_outlives_what_it_came_from() {
        let limits = DelegationLimits {
            max_delegated_ttl: Duration::seconds(120),
            ..DelegationLimits::default()
        };
        let now = OffsetDateTime::from_unix_timestamp(1_000).unwrap();
        let exp = |delegated, inputs: &[i64]| {
            limits.expires_at(now, 900, delegated, inputs.iter().copied())
        };
        assert_eq!(exp(true, &[5_000, 5_000]), Some(1_120));
        assert_eq!(exp(false, &[5_000]), Some(1_900));
        // The subject token, then the actor token, is the first to run out.
        assert_eq!(exp(true, &[1_030, 5_000]), Some(1_030));
        assert_eq!(exp(true, &[5_000, 1_010]), Some(1_010));
        assert_eq!(exp(true, &[1_000]), None);
        let none = DelegationLimits {
            max_delegated_ttl: Duration::ZERO,
            ..limits
        };
        assert_eq!(none.expires_at(now, 900, true, [5_000]), None);
    }
}
