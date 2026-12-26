//! Who a caller is and what it may do: identity labels, the human-only rule, operator
//! permissions and the audit events of this crate.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sqlx::PgConnection;
use sso_domain::{ActorKind, AuthMethod, Permission, Principal};
use sso_storage::{AuditOutcome, NewAuditEvent, append_audit_event};
use uuid::Uuid;

use crate::Error;

/// Permission an operator needs, in a live tenant membership of the admin realm, to approve
/// a configuration change.
pub const PERMISSION_POLICY_APPLY_APPROVE: &str = "admin:policy_apply:approve";
/// Permission an operator needs, in a live tenant membership of the admin realm, to execute
/// an approved configuration change.
pub const PERMISSION_POLICY_APPLY_EXECUTE: &str = "admin:policy_apply:execute";

/// `requested_by` / `applied_by` / audit `actor_sub` label of a caller.
pub(crate) fn caller_label(caller: &Principal) -> String {
    match &caller.act {
        Some(chain) => {
            let actor = chain.current();
            let kind = match actor.kind {
                ActorKind::AdminImpersonation => "admin_impersonation",
                ActorKind::AiAgent => "ai_agent",
                ActorKind::Service => "service",
            };
            format!("{kind}:{}/sub:{}", actor.sub, caller.sub)
        }
        None => format!("sub:{}", caller.sub),
    }
}

/// Every identity behind a caller: its subject and all actors of its delegation chain.
pub(crate) fn caller_subs(caller: &Principal) -> BTreeSet<Uuid> {
    let mut subs = BTreeSet::from([caller.sub]);
    if let Some(chain) = &caller.act {
        subs.extend(chain.actors().iter().map(|actor| actor.sub));
    }
    subs
}

fn auth_method(caller: &Principal) -> &'static str {
    match caller.auth_method {
        AuthMethod::OidcJwt => "oidc_jwt",
        AuthMethod::Passkey => "passkey",
        AuthMethod::LegacyApiKey => "legacy_api_key",
        AuthMethod::WorkloadOidc => "workload_oidc",
        AuthMethod::BreakGlass => "break_glass",
    }
}

/// Passes only for a person acting for themselves: no `act` chain (AI agent, service or
/// impersonating admin), no read-only impersonation, and a credential only people hold.
///
/// Whether the subject really is a person of the realm is checked against the database by
/// the caller of this function; this is the part that needs no I/O.
pub(crate) fn require_direct_human(caller: &Principal) -> Result<(), Error> {
    if caller.act.is_some() {
        return Err(Error::Forbidden(
            "a delegated caller (AI agent, service or impersonation) cannot approve or execute",
        ));
    }
    if caller.imp_ro {
        return Err(Error::Forbidden(
            "a read-only impersonation session cannot approve or execute",
        ));
    }
    match caller.auth_method {
        AuthMethod::Passkey | AuthMethod::OidcJwt => Ok(()),
        AuthMethod::LegacyApiKey | AuthMethod::WorkloadOidc | AuthMethod::BreakGlass => Err(
            Error::Forbidden("a non-human credential cannot approve or execute"),
        ),
    }
}

/// Configuration changes are global, so only the workforce admin realm files, approves and
/// executes them: a tenant admin of an ecosystem realm can grant permissions inside its own
/// tenant and must not gain a say over the configuration that way.
pub(crate) async fn require_admin_realm(conn: &mut PgConnection) -> Result<(), Error> {
    let kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM realms WHERE realm_id = app_realm_id()")
            .fetch_optional(conn)
            .await?;
    if kind.as_deref() == Some("workforce_admin") {
        Ok(())
    } else {
        Err(Error::Forbidden(
            "configuration changes belong to the workforce admin realm",
        ))
    }
}

/// Locks the `subjects` rows of `subs` in the realm of the transaction `FOR SHARE`, in
/// ascending order, so that none of them can be suspended or deleted before it ends.
pub(crate) async fn lock_subjects(
    conn: &mut PgConnection,
    subs: &BTreeSet<Uuid>,
) -> Result<(), Error> {
    for sub in subs {
        sqlx::query(
            "SELECT 1 FROM subjects WHERE realm_id = app_realm_id() AND sub = $1 FOR SHARE",
        )
        .bind(sub)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// What each of `subs` may do as a person of the realm.
#[derive(Debug, Default)]
pub(crate) struct Operators {
    permissions: BTreeMap<Uuid, Vec<Permission>>,
    non_human: BTreeSet<Uuid>,
}

impl Operators {
    /// Reads the permissions of every one of `subs` that is an active subject of the realm,
    /// from its live memberships in active tenants, and which of `subs` are registered
    /// non-human identities. The memberships and tenants read are locked `FOR SHARE`.
    ///
    /// `conn` must be an all-tenants transaction of a member of `rustsso_realm_admin`.
    pub(crate) async fn load(
        conn: &mut PgConnection,
        subs: &BTreeSet<Uuid>,
    ) -> Result<Self, Error> {
        let subs: Vec<Uuid> = subs.iter().copied().collect();
        let rows: Vec<(Uuid, Vec<String>)> = sqlx::query_as(
            "SELECT m.sub, m.permissions FROM tenant_memberships m \
             JOIN tenants t ON t.realm_id = m.realm_id AND t.tenant_id = m.tenant_id \
                  AND t.status = 'active' \
             JOIN subjects s ON s.realm_id = m.realm_id AND s.sub = m.sub AND s.status = 'active' \
             WHERE m.realm_id = app_realm_id() AND m.sub = ANY($1) AND m.revoked_at IS NULL \
             FOR SHARE OF m, t",
        )
        .bind(&subs)
        .fetch_all(&mut *conn)
        .await?;
        let mut permissions: BTreeMap<Uuid, Vec<Permission>> = BTreeMap::new();
        for (sub, granted) in rows {
            let granted = granted
                .iter()
                .filter_map(|p| Permission::new(p.as_str()).ok());
            permissions.entry(sub).or_default().extend(granted);
        }
        let non_human: Vec<Uuid> = sqlx::query_scalar(
            "SELECT nhi_id FROM nhi_principals WHERE realm_id = app_realm_id() AND nhi_id = ANY($1)",
        )
        .bind(&subs)
        .fetch_all(conn)
        .await?;
        Ok(Self {
            permissions,
            non_human: non_human.into_iter().collect(),
        })
    }

    /// `true` if `sub` is an active person of the realm holding `permission`.
    pub(crate) fn holds(&self, sub: Uuid, permission: &str) -> bool {
        let Ok(wanted) = Permission::new(permission) else {
            return false;
        };
        !self.non_human.contains(&sub)
            && self
                .permissions
                .get(&sub)
                .is_some_and(|granted| granted.iter().any(|p| p.covers(&wanted)))
    }
}

/// Appends an audit event about `caller`'s action to the realm of the transaction.
pub(crate) async fn audit(
    conn: &mut PgConnection,
    caller: &Principal,
    event_type: &str,
    outcome: AuditOutcome,
    metadata: Value,
) -> Result<(), Error> {
    let actor = caller_label(caller);
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: None,
        actor_sub: Some(&actor),
        auth_method: auth_method(caller),
        event_type,
        outcome,
        ip_country: None,
        metadata,
    };
    append_audit_event(conn, &event).await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use sso_domain::{Actor, ActorChain, Audience, RealmId};

    use super::*;

    pub(crate) fn human(sub: u128) -> Principal {
        Principal {
            sub: Uuid::from_u128(sub),
            act: None,
            realm: RealmId::new("admin").unwrap(),
            tenant_id: None,
            aud: Audience::new("api:sso").unwrap(),
            scopes: BTreeSet::new(),
            auth_method: AuthMethod::Passkey,
            imp_ro: false,
        }
    }

    pub(crate) fn delegated(sub: u128, actor: u128, kind: ActorKind) -> Principal {
        let actor = Actor {
            sub: Uuid::from_u128(actor),
            kind,
        };
        Principal {
            act: Some(ActorChain::new(vec![actor]).unwrap()),
            auth_method: AuthMethod::OidcJwt,
            ..human(sub)
        }
    }

    // SEC-24: nothing but a person acting for themselves gets past the approval gate.
    #[test]
    fn only_a_direct_human_passes() {
        assert!(require_direct_human(&human(1)).is_ok());
        let oidc = Principal {
            auth_method: AuthMethod::OidcJwt,
            ..human(1)
        };
        assert!(require_direct_human(&oidc).is_ok());

        let mut refused = vec![Principal {
            imp_ro: true,
            ..human(1)
        }];
        for kind in [
            ActorKind::AiAgent,
            ActorKind::Service,
            ActorKind::AdminImpersonation,
        ] {
            refused.push(delegated(1, 2, kind));
        }
        for method in [
            AuthMethod::LegacyApiKey,
            AuthMethod::WorkloadOidc,
            AuthMethod::BreakGlass,
        ] {
            refused.push(Principal {
                auth_method: method,
                ..human(1)
            });
        }
        for caller in refused {
            let err = require_direct_human(&caller).unwrap_err();
            assert_eq!(err.status_code(), 403, "{caller:?}");
        }
    }

    #[test]
    fn labels_name_the_actor_and_the_subject() {
        assert_eq!(
            caller_label(&human(1)),
            "sub:00000000-0000-0000-0000-000000000001"
        );
        let agent = delegated(1, 2, ActorKind::AiAgent);
        assert_eq!(
            caller_label(&agent),
            "ai_agent:00000000-0000-0000-0000-000000000002/sub:00000000-0000-0000-0000-000000000001"
        );
        assert_eq!(
            caller_subs(&agent),
            BTreeSet::from([Uuid::from_u128(1), Uuid::from_u128(2)])
        );
    }

    #[test]
    fn a_registered_non_human_identity_holds_nothing() {
        let sub = Uuid::from_u128(9);
        let granted = vec![Permission::new(PERMISSION_POLICY_APPLY_APPROVE).unwrap()];
        let mut operators = Operators {
            permissions: BTreeMap::from([(sub, granted)]),
            non_human: BTreeSet::new(),
        };
        assert!(operators.holds(sub, PERMISSION_POLICY_APPLY_APPROVE));
        assert!(!operators.holds(sub, PERMISSION_POLICY_APPLY_EXECUTE));
        assert!(!operators.holds(Uuid::from_u128(8), PERMISSION_POLICY_APPLY_APPROVE));
        operators.non_human.insert(sub);
        assert!(!operators.holds(sub, PERMISSION_POLICY_APPLY_APPROVE));
    }
}
