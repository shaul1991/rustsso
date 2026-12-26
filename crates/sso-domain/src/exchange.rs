//! RFC 8693 token exchange rules (`REQ-06`).

use std::collections::BTreeSet;

use thiserror::Error;

use crate::{Actor, ActorChain, ActorChainError, Client, Principal, Scope};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExchangeError {
    #[error("subject token, source client and target client must share one realm")]
    CrossRealm,
    #[error("subject token was not issued for the exchanging client")]
    SubjectAudienceMismatch,
    /// Maps to OAuth `invalid_target`.
    #[error("target audience is not on the client's exchange allow-list")]
    InvalidTarget,
    /// Maps to OAuth `invalid_scope`.
    #[error("requested scope {scope} is not held by the subject token")]
    InvalidScope { scope: Scope },
    #[error("nested act chain would exceed the maximum depth")]
    ActDepthExceeded,
    #[error("act chain would repeat an actor or name the subject as its own actor")]
    InvalidActorChain,
}

pub struct TokenExchangePolicy;

impl TokenExchangePolicy {
    /// Decides a token exchange and returns the principal the new token must carry.
    ///
    /// The result can only be narrower than `subject`: same `sub`, realm and tenant, an
    /// allow-listed audience, a subset of the scopes, and the existing `act` chain kept intact
    /// with `actor` (if any) put in front. Read-only impersonation stays read-only. The caller
    /// must not issue a refresh token for it.
    ///
    /// # Errors
    /// Returns [`ExchangeError`] when the exchange would cross a realm or audience boundary,
    /// widen scopes, nest `act` too deeply, repeat an actor, or make the subject its own actor.
    pub fn validate_exchange(
        source: &Client,
        subject: &Principal,
        target: &Client,
        requested_scopes: &BTreeSet<Scope>,
        actor: Option<Actor>,
    ) -> Result<Principal, ExchangeError> {
        // Realm first: an allow-listed audience from another realm is still refused.
        if subject.realm != source.realm_id || target.realm_id != source.realm_id {
            return Err(ExchangeError::CrossRealm);
        }
        if subject.aud != source.audience {
            return Err(ExchangeError::SubjectAudienceMismatch);
        }
        if !source.allowed_exchange_auds.contains(&target.audience) {
            return Err(ExchangeError::InvalidTarget);
        }
        if let Some(scope) = requested_scopes.difference(&subject.scopes).next() {
            return Err(ExchangeError::InvalidScope {
                scope: scope.clone(),
            });
        }
        let act = match (&subject.act, actor) {
            (Some(chain), Some(actor)) => Some(chain.delegated_to(actor)),
            (None, Some(actor)) => Some(ActorChain::new(vec![actor])),
            (chain, None) => chain.clone().map(Ok),
        }
        .transpose()
        .map_err(|error| match error {
            ActorChainError::DepthExceeded => ExchangeError::ActDepthExceeded,
            ActorChainError::Empty | ActorChainError::DuplicateActor => {
                ExchangeError::InvalidActorChain
            }
        })?;
        // Checked on the resulting chain, so a subject token that already arrived naming its
        // own subject as an actor is refused too.
        if act
            .as_ref()
            .is_some_and(|chain| chain.contains(subject.sub))
        {
            return Err(ExchangeError::InvalidActorChain);
        }

        Ok(Principal {
            sub: subject.sub,
            act,
            realm: subject.realm.clone(),
            tenant_id: subject.tenant_id,
            aud: target.audience.clone(),
            scopes: requested_scopes.clone(),
            auth_method: subject.auth_method,
            imp_ro: subject.imp_ro,
        })
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::{
        ActorKind, Audience, AuthMethod, ClientId, ClientTier, CrossRegionAccess, MAX_ACT_DEPTH,
        RealmId, RegionPolicy,
    };

    fn scopes(list: &[&str]) -> BTreeSet<Scope> {
        list.iter().map(|s| Scope::new(*s).unwrap()).collect()
    }

    fn client(id: &str, realm: &str, exchange_auds: &[&str]) -> Client {
        Client {
            client_id: ClientId::new(id).unwrap(),
            realm_id: RealmId::new(realm).unwrap(),
            tier: ClientTier::FirstParty,
            audience: Audience::new(format!("api:{id}")).unwrap(),
            redirect_uris: vec![],
            allowed_scopes: BTreeSet::new(),
            region_policy: RegionPolicy {
                supported_regions: BTreeSet::new(),
                allowed_countries: BTreeSet::new(),
                cross_region_access: CrossRegionAccess::Deny,
            },
            allowed_exchange_auds: exchange_auds
                .iter()
                .map(|a| Audience::new(*a).unwrap())
                .collect(),
            pairwise_sector: None,
            authoritative_actions: BTreeSet::new(),
            legacy_sunset_at: None,
        }
    }

    fn subject() -> Principal {
        Principal {
            sub: Uuid::from_u128(1),
            act: None,
            realm: RealmId::new("ecosystem").unwrap(),
            tenant_id: None,
            aud: Audience::new("api:superapp").unwrap(),
            scopes: scopes(&["openid", "orders:read", "orders:write"]),
            auth_method: AuthMethod::OidcJwt,
            imp_ro: false,
        }
    }

    fn agent(n: u128) -> Actor {
        Actor {
            sub: Uuid::from_u128(n),
            kind: ActorKind::AiAgent,
        }
    }

    fn superapp() -> Client {
        client(
            "superapp",
            "ecosystem",
            &["api:settlement", "api:admin-console"],
        )
    }

    #[test]
    fn narrowing_exchange_succeeds() {
        let target = client("settlement", "ecosystem", &[]);
        let out = TokenExchangePolicy::validate_exchange(
            &superapp(),
            &subject(),
            &target,
            &scopes(&["orders:read"]),
            Some(agent(9)),
        )
        .unwrap();
        assert_eq!(out.sub, subject().sub);
        assert_eq!(out.aud, target.audience);
        assert_eq!(out.scopes, scopes(&["orders:read"]));
        assert_eq!(out.act.unwrap().current(), agent(9));
    }

    // SEC-14.
    #[test]
    fn rejects_unlisted_audience_and_wider_scope() {
        let unlisted = client("shipping", "ecosystem", &[]);
        assert_eq!(
            TokenExchangePolicy::validate_exchange(
                &superapp(),
                &subject(),
                &unlisted,
                &scopes(&[]),
                None
            ),
            Err(ExchangeError::InvalidTarget)
        );
        let target = client("settlement", "ecosystem", &[]);
        assert_eq!(
            TokenExchangePolicy::validate_exchange(
                &superapp(),
                &subject(),
                &target,
                &scopes(&["orders:read", "payout:execute"]),
                None
            ),
            Err(ExchangeError::InvalidScope {
                scope: Scope::new("payout:execute").unwrap()
            })
        );
    }

    #[test]
    fn rejects_cross_realm_even_when_allow_listed() {
        let admin_target = client("admin-console", "admin", &[]);
        assert_eq!(
            TokenExchangePolicy::validate_exchange(
                &superapp(),
                &subject(),
                &admin_target,
                &scopes(&[]),
                None
            ),
            Err(ExchangeError::CrossRealm)
        );
        let foreign_subject = Principal {
            realm: RealmId::new("admin").unwrap(),
            ..subject()
        };
        let target = client("settlement", "ecosystem", &[]);
        assert_eq!(
            TokenExchangePolicy::validate_exchange(
                &superapp(),
                &foreign_subject,
                &target,
                &scopes(&[]),
                None
            ),
            Err(ExchangeError::CrossRealm)
        );
    }

    #[test]
    fn rejects_a_token_issued_for_another_client() {
        let other = Principal {
            aud: Audience::new("api:other").unwrap(),
            ..subject()
        };
        let target = client("settlement", "ecosystem", &[]);
        assert_eq!(
            TokenExchangePolicy::validate_exchange(
                &superapp(),
                &other,
                &target,
                &scopes(&[]),
                None
            ),
            Err(ExchangeError::SubjectAudienceMismatch)
        );
    }

    #[test]
    fn act_chain_is_capped_and_never_dropped() {
        let target = client("settlement", "ecosystem", &[]);
        let full = ActorChain::new((100..108).map(agent).collect()).unwrap();
        assert_eq!(full.depth(), MAX_ACT_DEPTH);
        let delegated = Principal {
            act: Some(full.clone()),
            imp_ro: true,
            ..subject()
        };
        assert_eq!(
            TokenExchangePolicy::validate_exchange(
                &superapp(),
                &delegated,
                &target,
                &scopes(&[]),
                Some(agent(2))
            ),
            Err(ExchangeError::ActDepthExceeded)
        );
        let kept = TokenExchangePolicy::validate_exchange(
            &superapp(),
            &delegated,
            &target,
            &scopes(&[]),
            None,
        )
        .unwrap();
        assert_eq!(kept.act, Some(full));
        assert!(kept.imp_ro);
    }

    #[test]
    fn rejects_duplicate_and_self_referencing_actors() {
        let target = client("settlement", "ecosystem", &[]);
        let exchange = |subject: &Principal, actor| {
            TokenExchangePolicy::validate_exchange(
                &superapp(),
                subject,
                &target,
                &scopes(&[]),
                actor,
            )
        };
        let delegated = Principal {
            act: Some(ActorChain::new(vec![agent(5), agent(6)]).unwrap()),
            ..subject()
        };
        // An actor already in the chain, at either end, under any kind.
        for repeated in [5, 6] {
            let service = Actor {
                sub: Uuid::from_u128(repeated),
                kind: ActorKind::Service,
            };
            assert_eq!(
                exchange(&delegated, Some(service)),
                Err(ExchangeError::InvalidActorChain)
            );
        }
        // The subject acting on its own behalf.
        let me = Actor {
            sub: subject().sub,
            kind: ActorKind::AiAgent,
        };
        assert_eq!(
            exchange(&subject(), Some(me)),
            Err(ExchangeError::InvalidActorChain)
        );
        assert_eq!(
            exchange(&delegated, Some(me)),
            Err(ExchangeError::InvalidActorChain)
        );
        // A subject token that already carries its own subject as an actor is refused as-is.
        let cyclic = Principal {
            act: Some(ActorChain::new(vec![agent(5), me]).unwrap()),
            ..subject()
        };
        assert_eq!(
            exchange(&cyclic, None),
            Err(ExchangeError::InvalidActorChain)
        );
        assert!(exchange(&delegated, Some(agent(7))).is_ok());
    }
}
