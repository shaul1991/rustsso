//! The single normalised caller identity (`REQ-04`, `REQ-07`, `REQ-09`).

use std::collections::BTreeSet;

use thiserror::Error;
use uuid::Uuid;

use crate::{Audience, Permission, RealmId, Scope, TenantId};

/// Deepest allowed nesting of `act` claims.
pub const MAX_ACT_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActorKind {
    AdminImpersonation,
    AiAgent,
    Service,
}

/// Whoever is acting on behalf of the principal's `sub`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Actor {
    pub sub: Uuid,
    pub kind: ActorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ActorChainError {
    #[error("actor chain is empty")]
    Empty,
    #[error("actor chain is deeper than {MAX_ACT_DEPTH}")]
    DepthExceeded,
    #[error("the same actor appears twice in the chain")]
    DuplicateActor,
}

/// Nested `act` claims, current actor first. Always holds 1..=[`MAX_ACT_DEPTH`] actors, each
/// with a distinct `sub`: a repeated actor means a delegation cycle or a forged chain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ActorChain(Vec<Actor>);

impl ActorChain {
    /// # Errors
    /// Returns [`ActorChainError`] when `actors` is empty, deeper than [`MAX_ACT_DEPTH`], or
    /// names the same `sub` twice (whatever the actor kinds).
    pub fn new(actors: Vec<Actor>) -> Result<Self, ActorChainError> {
        match actors.len() {
            0 => return Err(ActorChainError::Empty),
            1..=MAX_ACT_DEPTH => {}
            _ => return Err(ActorChainError::DepthExceeded),
        }
        let distinct: BTreeSet<Uuid> = actors.iter().map(|actor| actor.sub).collect();
        if distinct.len() != actors.len() {
            return Err(ActorChainError::DuplicateActor);
        }
        Ok(Self(actors))
    }

    /// The chain with `actor` as the new current actor and `self` nested beneath it.
    ///
    /// # Errors
    /// Returns [`ActorChainError`] when the chain is already full or already contains `actor`.
    pub fn delegated_to(&self, actor: Actor) -> Result<Self, ActorChainError> {
        let mut actors = Vec::with_capacity(self.0.len() + 1);
        actors.push(actor);
        actors.extend_from_slice(&self.0);
        Self::new(actors)
    }

    #[must_use]
    pub fn current(&self) -> Actor {
        self.0[0]
    }

    #[must_use]
    pub fn depth(&self) -> usize {
        self.0.len()
    }

    /// Actors from the current one outwards to the original delegator.
    #[must_use]
    pub fn actors(&self) -> &[Actor] {
        &self.0
    }

    /// `true` when `sub` is one of the actors.
    #[must_use]
    pub fn contains(&self, sub: Uuid) -> bool {
        self.0.iter().any(|actor| actor.sub == sub)
    }
}

/// How the caller authenticated; recorded verbatim in the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthMethod {
    OidcJwt,
    Passkey,
    LegacyApiKey,
    WorkloadOidc,
    BreakGlass,
}

/// What every inbound credential (JWT or legacy API key) is normalised into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub sub: Uuid,
    /// Present when someone other than `sub` is driving: an impersonating admin or an AI agent.
    pub act: Option<ActorChain>,
    pub realm: RealmId,
    pub tenant_id: Option<TenantId>,
    pub aud: Audience,
    pub scopes: BTreeSet<Scope>,
    pub auth_method: AuthMethod,
    /// Read-only impersonation flag.
    pub imp_ro: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ActionDenied {
    #[error("sensitive actions cannot be performed on someone's behalf")]
    ActorPresent,
    #[error("read-only impersonation cannot perform sensitive actions")]
    ReadOnlyImpersonation,
}

impl Principal {
    /// Refuses payments, payouts, deletions (passkey, account, anything) and permission or auth
    /// policy changes whenever the caller is not the subject themselves.
    ///
    /// Passing this check is not an authorisation; it only removes delegated callers from
    /// actions that need the real user (or a HITL approval).
    ///
    /// # Errors
    /// Returns [`ActionDenied`] for a sensitive `action` under delegation.
    pub fn check_sensitive_action(&self, action: &Permission) -> Result<(), ActionDenied> {
        if !is_sensitive_action(action) {
            Ok(())
        } else if self.act.is_some() {
            Err(ActionDenied::ActorPresent)
        } else if self.imp_ro {
            Err(ActionDenied::ReadOnlyImpersonation)
        } else {
            Ok(())
        }
    }
}

/// Classifies `action` as one a delegated caller must never perform.
///
/// Sensitive, at any position so an app prefix (`<app>:role:grant`) cannot hide it: a `payout`,
/// `payment`, `delete`, `role(s)` or `permission(s)` segment; `auth` followed by `policy` or by
/// nothing; and any wildcard action, since it could expand to one of those.
#[must_use]
pub fn is_sensitive_action(action: &Permission) -> bool {
    let mut segments = action.segments().peekable();
    while let Some(segment) = segments.next() {
        let sensitive = match segment {
            "*" | "payout" | "payment" | "delete" | "role" | "roles" | "permission"
            | "permissions" => true,
            "auth" => segments.peek().is_none_or(|next| *next == "policy"),
            _ => false,
        };
        if sensitive {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(n: u128, kind: ActorKind) -> Actor {
        Actor {
            sub: Uuid::from_u128(n),
            kind,
        }
    }

    fn principal(act: Option<ActorChain>, imp_ro: bool) -> Principal {
        Principal {
            sub: Uuid::from_u128(7),
            act,
            realm: RealmId::new("ecosystem").unwrap(),
            tenant_id: None,
            aud: Audience::new("api:app-a").unwrap(),
            scopes: BTreeSet::new(),
            auth_method: AuthMethod::OidcJwt,
            imp_ro,
        }
    }

    fn perm(s: &str) -> Permission {
        Permission::new(s).unwrap()
    }

    #[test]
    fn actor_chain_bounds() {
        assert_eq!(ActorChain::new(vec![]), Err(ActorChainError::Empty));
        let distinct =
            |n: u128| -> Vec<Actor> { (0..n).map(|i| actor(i, ActorKind::Service)).collect() };
        let full = ActorChain::new(distinct(8)).unwrap();
        assert_eq!(full.depth(), MAX_ACT_DEPTH);
        assert_eq!(
            ActorChain::new(distinct(9)),
            Err(ActorChainError::DepthExceeded)
        );
        assert_eq!(
            full.delegated_to(actor(99, ActorKind::AiAgent)),
            Err(ActorChainError::DepthExceeded)
        );
    }

    #[test]
    fn duplicate_actors_are_rejected() {
        // The same sub under a different kind is still the same actor.
        let twice = vec![
            actor(1, ActorKind::Service),
            actor(2, ActorKind::AiAgent),
            actor(1, ActorKind::AiAgent),
        ];
        assert_eq!(ActorChain::new(twice), Err(ActorChainError::DuplicateActor));

        let chain = ActorChain::new(vec![
            actor(1, ActorKind::Service),
            actor(2, ActorKind::AiAgent),
        ])
        .unwrap();
        for cyclic in [1, 2] {
            assert_eq!(
                chain.delegated_to(actor(cyclic, ActorKind::AdminImpersonation)),
                Err(ActorChainError::DuplicateActor)
            );
        }
        assert!(chain.contains(Uuid::from_u128(2)));
        assert!(!chain.contains(Uuid::from_u128(3)));
    }

    #[test]
    fn delegation_puts_the_new_actor_first_and_keeps_history() {
        let chain = ActorChain::new(vec![actor(1, ActorKind::Service)]).unwrap();
        let next = chain.delegated_to(actor(2, ActorKind::AiAgent)).unwrap();
        assert_eq!(next.current(), actor(2, ActorKind::AiAgent));
        assert_eq!(
            next.actors(),
            [actor(2, ActorKind::AiAgent), actor(1, ActorKind::Service)]
        );
    }

    #[test]
    fn sensitive_action_classification() {
        for sensitive in [
            "payout:execute",
            "payment:charge",
            "delete:account",
            "passkey:delete",
            "account:delete",
            "commerce:orders:delete",
            "commerce:payout:execute",
            "role:grant",
            "permission:update",
            "auth:policy:update",
            "auth",
            "commerce:role:grant",
            "commerce:roles:assign",
            "commerce:permission:update",
            "commerce:tenant:permissions:revoke",
            "commerce:auth:policy:update",
            "commerce:auth",
            "roles:read",
            "payout",
            "commerce:*",
            "*",
        ] {
            assert!(is_sensitive_action(&perm(sensitive)), "{sensitive}");
        }
        for harmless in [
            "commerce:orders:read",
            "passkey:list",
            "auth:session:read",
            "commerce:auth:session:read",
            "commerce:policy:read",
            "commerce:roleplay:read",
        ] {
            assert!(!is_sensitive_action(&perm(harmless)), "{harmless}");
        }
    }

    // SEC-10 / SEC-20.
    #[test]
    fn delegated_callers_cannot_perform_sensitive_actions() {
        for kind in [
            ActorKind::AdminImpersonation,
            ActorKind::AiAgent,
            ActorKind::Service,
        ] {
            let chain = ActorChain::new(vec![actor(1, kind)]).unwrap();
            let p = principal(Some(chain), false);
            assert_eq!(
                p.check_sensitive_action(&perm("payout:execute")),
                Err(ActionDenied::ActorPresent)
            );
            assert_eq!(
                p.check_sensitive_action(&perm("commerce:orders:read")),
                Ok(())
            );
        }
        assert_eq!(
            principal(None, true).check_sensitive_action(&perm("passkey:delete")),
            Err(ActionDenied::ReadOnlyImpersonation)
        );
        assert_eq!(
            principal(None, false).check_sensitive_action(&perm("passkey:delete")),
            Ok(())
        );
    }
}
