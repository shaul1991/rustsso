//! Delegated administration: granting and revoking memberships under the permission ceiling
//! (`SEC-17`).

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use sso_domain::{CeilingError, GranterAuthority, Permission, PermissionCeiling, TenantId};
use sso_storage::{AuditOutcome, begin_tenant_tx};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::evaluate::{begin_callers_tx, describe_target};
use crate::invalidation::{Invalidation, SubjectDigestKey};
use crate::policy::{
    ActionPolicy, PdpCaller, Snapshot, TargetTenant, check_boundary, check_name, decide, has_scope,
    held_permissions, parse_action,
};
use crate::{DenyReason, Error, store};

/// Audit event of a grant that was made.
pub const EVENT_GRANTED: &str = "delegation.granted";
/// Audit event of a grant that was refused.
pub const EVENT_GRANT_DENIED: &str = "delegation.grant_denied";
/// Audit event of a revocation that was made.
pub const EVENT_REVOKED: &str = "delegation.revoked";
/// Audit event of a revocation that was refused.
pub const EVENT_REVOKE_DENIED: &str = "delegation.revoke_denied";

/// The permission, and scope, a caller needs in an app to grant in it.
pub const PERMISSION_DELEGATION_GRANT: &str = "delegation:grant";
/// The permission, and scope, a caller needs in an app to revoke in it.
pub const PERMISSION_DELEGATION_REVOKE: &str = "delegation:revoke";

/// Most permissions one grant may name.
pub const MAX_PERMISSIONS_PER_GRANT: usize = 64;

/// A grant: the grantee gets a membership `(app_id, role_key)` in the tenant holding
/// `permissions`, or has them added to the live one it already has.
#[derive(Clone, PartialEq, Eq)]
pub struct GrantRequest {
    /// Who receives the permissions.
    pub grantee_sub: Uuid,
    /// App the role belongs to.
    pub app_id: String,
    /// Role within the app.
    pub role_key: String,
    /// The permissions to grant.
    pub permissions: Vec<String>,
}

/// A revocation: the grantee's live membership `(app_id, role_key)` in the tenant ends.
#[derive(Clone, PartialEq, Eq)]
pub struct RevokeRequest {
    /// Whose membership ends.
    pub grantee_sub: Uuid,
    /// App the role belongs to.
    pub app_id: String,
    /// Role within the app.
    pub role_key: String,
    /// Also end every session of the grantee by advancing its `session_version`.
    pub end_sessions: bool,
}

/// The membership after a grant.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct GrantReceipt {
    /// The membership that was created or extended.
    pub membership_id: Uuid,
    /// Everything the membership now holds.
    pub permissions: Vec<String>,
}

/// The membership after a revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevokeReceipt {
    /// The membership that ended.
    pub membership_id: Uuid,
    /// When it ended (database time).
    #[serde(with = "time::serde::timestamp")]
    pub revoked_at: OffsetDateTime,
    /// The grantee's `session_version` after the revocation.
    pub session_version: i64,
}

/// These print nothing they hold: subject ids, and names and permissions as the caller sent
/// them.
macro_rules! opaque_debug {
    ($($name:ident),+) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )+};
}
opaque_debug!(GrantRequest, RevokeRequest, GrantReceipt);

/// The request fields both directions share, validated.
struct Target<'a> {
    realm: &'a str,
    tenant_id: Uuid,
    grantee_sub: Uuid,
    app_id: &'a str,
    role_key: &'a str,
}

/// What the grantor holds in the app, and the grantee's `session_version`.
struct Authorised {
    authority: GranterAuthority,
    grantee_session_version: i64,
}

/// Grants and revokes tenant memberships on behalf of a tenant's own administrators.
///
/// Being a member of the tenant is not enough. In the app concerned the caller needs the
/// permission [`PERMISSION_DELEGATION_GRANT`] or [`PERMISSION_DELEGATION_REVOKE`], and its
/// credential needs the same as a scope. Both are high-risk actions: a delegated caller
/// (`act`, `imp_ro`), a caller inside a recovery cooldown and a caller without a recent
/// step-up are refused.
///
/// What may then be handed out or taken away is bounded by the permission ceiling, which is
/// computed per app, never across apps:
///
/// - a grant: each permission must be covered by one the caller holds in that app
///   (`sso_domain::PermissionCeiling`) and be carried by its credential as a scope;
/// - a revocation: each permission of the membership must be covered by one the caller
///   holds in that app.
///
/// The internal `admin` namespace is outside of it altogether, and the grantee must already
/// be a member of the tenant: this service does not admit anyone to a tenant.
#[derive(Debug, Clone)]
pub struct DelegatedAdminService {
    pool: PgPool,
    policy: Arc<ActionPolicy>,
    digest_key: SubjectDigestKey,
}

impl DelegatedAdminService {
    /// `pool` must be connected as the application role. `digest_key` must be the key of
    /// the caches that are to hear about the changes.
    #[must_use]
    pub fn new(pool: PgPool, digest_key: SubjectDigestKey) -> Self {
        Self {
            pool,
            policy: Arc::default(),
            digest_key,
        }
    }

    /// Replaces the policy that holds the step-up window.
    #[must_use]
    pub fn with_policy(mut self, policy: ActionPolicy) -> Self {
        self.policy = Arc::new(policy);
        self
    }

    /// Grants `request.permissions` to the grantee inside `tenant_id` of `realm`.
    ///
    /// The caller's realm and tenant are checked first, then the request's form. Then, in
    /// one transaction: the tenant is active; grantor and grantee are active subjects of
    /// the realm, locked in id order; the grantor's session is current, it may delegate in
    /// the app (see [`DelegatedAdminService`]) and the grantee is a member of the tenant;
    /// and every requested permission is within the ceiling. Then the membership is created
    /// or extended, the change is announced for cache invalidation and [`EVENT_GRANTED`]
    /// is written, all committed together.
    ///
    /// A grant only ever adds: permissions a live membership already holds are kept.
    ///
    /// Uses one connection of the pool at a time.
    ///
    /// # Errors
    ///
    /// [`Error::Denied`] (HTTP 403), after [`EVENT_GRANT_DENIED`] was written, if one of
    /// the checks fails. [`Error::InvalidInput`] for a malformed request from a caller of
    /// the right realm and tenant. A storage error otherwise; nothing is granted then.
    pub async fn grant_permissions(
        &self,
        caller: &PdpCaller,
        realm: &str,
        tenant_id: Uuid,
        request: &GrantRequest,
    ) -> Result<GrantReceipt, Error> {
        let tenant = TargetTenant::Id(tenant_id);
        self.grant_checked(caller, realm, tenant, Some(request))
            .await
    }

    /// [`Self::grant_permissions`] for a request as it arrives: the tenant may be
    /// unreadable, and `request` is `None` if the body could not be read.
    pub(crate) async fn grant_checked(
        &self,
        caller: &PdpCaller,
        realm: &str,
        tenant: TargetTenant,
        request: Option<&GrantRequest>,
    ) -> Result<GrantReceipt, Error> {
        let mut metadata = json!({});
        describe_target(&mut metadata, realm, tenant.id());
        let outcome = self
            .try_grant(caller, realm, tenant, request, &mut metadata)
            .await;
        let grantee = request.map(|request| request.grantee_sub);
        self.refused(caller, grantee, EVENT_GRANT_DENIED, metadata, outcome)
            .await
    }

    async fn try_grant(
        &self,
        caller: &PdpCaller,
        realm: &str,
        tenant: TargetTenant,
        request: Option<&GrantRequest>,
        metadata: &mut Value,
    ) -> Result<GrantReceipt, Error> {
        let tenant_id = check_boundary(&caller.principal, realm, tenant)?;
        let request = request.ok_or(Error::InvalidInput("body"))?;
        let target = Target {
            realm,
            tenant_id,
            grantee_sub: request.grantee_sub,
            app_id: &request.app_id,
            role_key: &request.role_key,
        };
        target.check(metadata)?;
        let requested = parse_permissions(&request.permissions)?;
        metadata["permissions"] = json!(request.permissions);
        if caller.principal.sub == request.grantee_sub {
            return Err(Error::Denied(DenyReason::SelfDelegation));
        }

        let mut tx = begin_tenant_tx(&self.pool, realm, tenant_id).await?;
        match self
            .grant(&mut tx, caller, &target, &requested, metadata)
            .await
        {
            Ok(receipt) => {
                tx.commit().await?;
                Ok(receipt)
            }
            Err(err) => {
                // Nothing a refused request did may stay.
                tx.rollback().await?;
                Err(err)
            }
        }
    }

    /// Ends the grantee's live membership `(app_id, role_key)` inside `tenant_id` of `realm`.
    ///
    /// The checks are those of [`Self::grant_permissions`], with the membership's own
    /// permissions as the ones that must be within the caller's ceiling, and without
    /// requiring the grantee to be active. Then `revoked_at` is set, the grantee's
    /// `session_version` is advanced if `end_sessions` is set, the change is announced for
    /// cache invalidation and [`EVENT_REVOKED`] is written, all committed together.
    ///
    /// Advancing the `session_version` ends the grantee's sessions in every tenant, so it is
    /// announced for the whole realm.
    ///
    /// Uses one connection of the pool at a time.
    ///
    /// # Errors
    ///
    /// [`Error::Denied`] (HTTP 403), after [`EVENT_REVOKE_DENIED`] was written, as for a
    /// grant. [`Error::MembershipNotFound`] if the grantee is a member of the tenant but
    /// has no such live membership.
    pub async fn revoke_permissions(
        &self,
        caller: &PdpCaller,
        realm: &str,
        tenant_id: Uuid,
        request: &RevokeRequest,
    ) -> Result<RevokeReceipt, Error> {
        let tenant = TargetTenant::Id(tenant_id);
        self.revoke_checked(caller, realm, tenant, Some(request))
            .await
    }

    /// [`Self::revoke_permissions`] for a request as it arrives.
    pub(crate) async fn revoke_checked(
        &self,
        caller: &PdpCaller,
        realm: &str,
        tenant: TargetTenant,
        request: Option<&RevokeRequest>,
    ) -> Result<RevokeReceipt, Error> {
        let mut metadata = json!({});
        describe_target(&mut metadata, realm, tenant.id());
        let outcome = self
            .try_revoke(caller, realm, tenant, request, &mut metadata)
            .await;
        let grantee = request.map(|request| request.grantee_sub);
        self.refused(caller, grantee, EVENT_REVOKE_DENIED, metadata, outcome)
            .await
    }

    async fn try_revoke(
        &self,
        caller: &PdpCaller,
        realm: &str,
        tenant: TargetTenant,
        request: Option<&RevokeRequest>,
        metadata: &mut Value,
    ) -> Result<RevokeReceipt, Error> {
        let tenant_id = check_boundary(&caller.principal, realm, tenant)?;
        let request = request.ok_or(Error::InvalidInput("body"))?;
        let target = Target {
            realm,
            tenant_id,
            grantee_sub: request.grantee_sub,
            app_id: &request.app_id,
            role_key: &request.role_key,
        };
        target.check(metadata)?;
        if caller.principal.sub == request.grantee_sub {
            return Err(Error::Denied(DenyReason::SelfDelegation));
        }

        let mut tx = begin_tenant_tx(&self.pool, realm, tenant_id).await?;
        match self
            .revoke(&mut tx, caller, &target, request.end_sessions, metadata)
            .await
        {
            Ok(receipt) => {
                tx.commit().await?;
                Ok(receipt)
            }
            Err(err) => {
                tx.rollback().await?;
                Err(err)
            }
        }
    }

    /// Writes the audit event of a refusal and returns `outcome`. Called with no transaction
    /// open: the event is written where the caller is signed in, which for a caller that
    /// passed the boundary check is the target tenant. `metadata` holds only what was
    /// validated by the time the request was refused.
    async fn refused<T>(
        &self,
        caller: &PdpCaller,
        grantee: Option<Uuid>,
        event_type: &str,
        mut metadata: Value,
        outcome: Result<T, Error>,
    ) -> Result<T, Error> {
        if let Err(Error::Denied(reason)) = &outcome {
            let described = reason.describe();
            metadata["reason"] = described["reason"].clone();
            if let Some(locked_until) = described.get("locked_until") {
                metadata["locked_until"] = locked_until.clone();
            }
            let grantor = caller.principal.sub;
            let mut tx = begin_callers_tx(&self.pool, caller).await?;
            store::audit(
                &mut tx,
                caller,
                grantee.unwrap_or(grantor),
                Some(grantor),
                event_type,
                AuditOutcome::Deny,
                metadata,
            )
            .await?;
            tx.commit().await?;
        }
        outcome
    }

    /// Establishes, and holds until the transaction ends, everything a delegation depends
    /// on. `action` is the delegation permission the caller needs. A revocation does not
    /// need the grantee to be active, and takes its row exclusively when it is going to
    /// advance its `session_version`.
    async fn authorise(
        &self,
        tx: &mut PgConnection,
        caller: &PdpCaller,
        target: &Target<'_>,
        action: &str,
        grantee_must_be_active: bool,
        lock_grantee_exclusively: bool,
    ) -> Result<Authorised, Error> {
        let deny = |reason| Err(Error::Denied(reason));
        let grantor_sub = caller.principal.sub;
        let action = parse_action(action).map_err(|_| Error::InvalidConfig("delegation action"))?;

        store::lock_tenant_delegations(tx, target.tenant_id).await?;
        let tenant_status = store::lock_tenant(tx, target.tenant_id).await?;

        // Subject rows are always locked in id order, so two delegations cannot deadlock on
        // them.
        let mut order = [
            (grantor_sub, false),
            (target.grantee_sub, lock_grantee_exclusively),
        ];
        order.sort_unstable();
        let mut grantor = None;
        let mut grantee = None;
        for (sub, exclusive) in order {
            let row = store::lock_subject(tx, sub, exclusive).await?;
            if sub == grantor_sub {
                grantor = row;
            } else {
                grantee = row;
            }
        }
        let locked_until = store::active_cooldown(tx, grantor_sub).await?;

        // The grantor's standing is decided exactly as any other high-risk action of its
        // own would be, from rows that are now locked, and from this app's memberships only.
        let held: Vec<Vec<String>> =
            store::lock_live_memberships(tx, target.tenant_id, grantor_sub)
                .await?
                .into_iter()
                .filter(|(app_id, _)| app_id == target.app_id)
                .map(|(_, permissions)| permissions)
                .collect();
        let snapshot = Snapshot {
            tenant_status,
            subject_status: grantor.as_ref().map(|(status, _)| status.clone()),
            session_version: grantor.as_ref().map(|(_, version)| *version),
            locked_until,
            memberships: i64::try_from(held.len()).unwrap_or(i64::MAX),
            permissions: held.concat(),
        };
        let now = OffsetDateTime::now_utc();
        decide(caller, &action, &snapshot, &self.policy, now).map_err(Error::Denied)?;

        let grantee_session_version = match grantee {
            Some((status, version)) if status == "active" || !grantee_must_be_active => version,
            _ => return deny(DenyReason::GranteeInactive),
        };
        let grantee_memberships =
            store::lock_live_memberships(tx, target.tenant_id, target.grantee_sub).await?;
        if grantee_memberships.is_empty() {
            return deny(DenyReason::GranteeNotMember);
        }

        Ok(Authorised {
            authority: GranterAuthority {
                sub: grantor_sub,
                tenant_id: TenantId(target.tenant_id),
                permissions: held_permissions(&snapshot.permissions).collect(),
            },
            grantee_session_version,
        })
    }

    async fn grant(
        &self,
        tx: &mut PgConnection,
        caller: &PdpCaller,
        target: &Target<'_>,
        requested: &BTreeSet<Permission>,
        metadata: &Value,
    ) -> Result<GrantReceipt, Error> {
        let authorised = self
            .authorise(tx, caller, target, PERMISSION_DELEGATION_GRANT, true, false)
            .await?;
        // The ceiling is what the grantor holds in the app and its credential carries:
        // a permission that is only in the database cannot be passed on with this session.
        check_ceiling(&authorised.authority, target.tenant_id, requested)?;
        if !requested
            .iter()
            .all(|permission| has_scope(&caller.principal, permission))
        {
            return Err(Error::Denied(DenyReason::ExceedsCeiling));
        }

        let requested: Vec<&str> = requested.iter().map(Permission::as_str).collect();
        let (membership_id, permissions): (Uuid, Vec<String>) = sqlx::query_as(
            "INSERT INTO tenant_memberships \
                 (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions, \
                  granted_by_sub) \
             VALUES ($1, app_realm_id(), $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (tenant_id, sub, app_id, role_key) WHERE revoked_at IS NULL \
             DO UPDATE SET \
                 permissions = ARRAY(SELECT DISTINCT permission \
                                       FROM unnest(tenant_memberships.permissions \
                                                   || EXCLUDED.permissions) AS permission \
                                      ORDER BY permission), \
                 granted_by_sub = EXCLUDED.granted_by_sub \
             RETURNING membership_id, permissions",
        )
        .bind(Uuid::now_v7())
        .bind(target.tenant_id)
        .bind(target.grantee_sub)
        .bind(target.app_id)
        .bind(target.role_key)
        .bind(&requested)
        .bind(caller.principal.sub)
        .fetch_one(&mut *tx)
        .await?;

        Invalidation::subject_in_tenant(
            &self.digest_key,
            target.realm,
            target.tenant_id,
            target.grantee_sub,
        )
        .publish(tx)
        .await?;
        let mut metadata = metadata.clone();
        metadata["membership_id"] = json!(membership_id);
        store::audit(
            tx,
            caller,
            target.grantee_sub,
            Some(caller.principal.sub),
            EVENT_GRANTED,
            AuditOutcome::Allow,
            metadata,
        )
        .await?;
        Ok(GrantReceipt {
            membership_id,
            permissions,
        })
    }

    async fn revoke(
        &self,
        tx: &mut PgConnection,
        caller: &PdpCaller,
        target: &Target<'_>,
        end_sessions: bool,
        metadata: &Value,
    ) -> Result<RevokeReceipt, Error> {
        let action = PERMISSION_DELEGATION_REVOKE;
        let authorised = self
            .authorise(tx, caller, target, action, false, end_sessions)
            .await?;

        let membership: Option<(Uuid, Vec<String>)> = sqlx::query_as(
            "SELECT membership_id, permissions FROM tenant_memberships \
             WHERE realm_id = app_realm_id() AND tenant_id = $1 AND sub = $2 AND app_id = $3 \
               AND role_key = $4 AND revoked_at IS NULL FOR UPDATE",
        )
        .bind(target.tenant_id)
        .bind(target.grantee_sub)
        .bind(target.app_id)
        .bind(target.role_key)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((membership_id, stored)) = membership else {
            return Err(Error::MembershipNotFound);
        };
        // A caller takes away only what it could have given. A stored permission that does
        // not parse is covered by nothing.
        let held: BTreeSet<Permission> = held_permissions(&stored).collect();
        if held.len() != stored.iter().collect::<BTreeSet<_>>().len() {
            return Err(Error::Denied(DenyReason::ExceedsCeiling));
        }
        check_ceiling(&authorised.authority, target.tenant_id, &held)?;

        let revoked_at: OffsetDateTime = sqlx::query_scalar(
            "UPDATE tenant_memberships SET revoked_at = clock_timestamp() \
             WHERE membership_id = $1 RETURNING revoked_at",
        )
        .bind(membership_id)
        .fetch_one(&mut *tx)
        .await?;

        let (realm, grantee) = (target.realm, target.grantee_sub);
        let (session_version, invalidation) = if end_sessions {
            let advanced = sqlx::query_scalar(
                "UPDATE subjects SET session_version = session_version + 1 \
                 WHERE realm_id = app_realm_id() AND sub = $1 RETURNING session_version",
            )
            .bind(grantee)
            .fetch_one(&mut *tx)
            .await?;
            // The sessions end in every tenant, so the cached allows must go in every tenant.
            let everywhere = Invalidation::subject_everywhere(&self.digest_key, realm, grantee);
            (advanced, everywhere)
        } else {
            let here =
                Invalidation::subject_in_tenant(&self.digest_key, realm, target.tenant_id, grantee);
            (authorised.grantee_session_version, here)
        };
        invalidation.publish(tx).await?;

        let mut metadata = metadata.clone();
        metadata["membership_id"] = json!(membership_id);
        metadata["permissions"] = json!(stored);
        metadata["sessions_ended"] = json!(end_sessions);
        store::audit(
            tx,
            caller,
            grantee,
            Some(caller.principal.sub),
            EVENT_REVOKED,
            AuditOutcome::Allow,
            metadata,
        )
        .await?;
        Ok(RevokeReceipt {
            membership_id,
            revoked_at,
            session_version,
        })
    }
}

impl Target<'_> {
    /// Validates app and role, and records them once they are known to be well-formed.
    fn check(&self, metadata: &mut Value) -> Result<(), Error> {
        check_name(self.app_id, "app_id")?;
        check_name(self.role_key, "role_key")?;
        metadata["app_id"] = json!(self.app_id);
        metadata["role_key"] = json!(self.role_key);
        Ok(())
    }
}

fn parse_permissions(permissions: &[String]) -> Result<BTreeSet<Permission>, Error> {
    if permissions.is_empty() || permissions.len() > MAX_PERMISSIONS_PER_GRANT {
        return Err(Error::InvalidInput("permissions"));
    }
    permissions
        .iter()
        .map(|permission| Permission::new(permission.as_str()))
        .collect::<Result<_, _>>()
        .map_err(|_| Error::InvalidInput("permissions"))
}

fn check_ceiling(
    authority: &GranterAuthority,
    tenant_id: Uuid,
    permissions: &BTreeSet<Permission>,
) -> Result<(), Error> {
    PermissionCeiling::check_grant(authority, TenantId(tenant_id), permissions).map_err(|err| {
        Error::Denied(match err {
            CeilingError::CrossTenant => DenyReason::CrossTenant,
            CeilingError::InternalAdminDelegation { .. } => DenyReason::InternalAdminDelegation,
            CeilingError::ExceedsCeiling { .. } => DenyReason::ExceedsCeiling,
        })
    })
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{
        GrantReceipt, GrantRequest, MAX_PERMISSIONS_PER_GRANT, RevokeReceipt, RevokeRequest,
        parse_permissions,
    };
    use crate::Error;

    #[test]
    fn a_grant_names_between_one_and_sixty_four_well_formed_permissions() {
        let list = |n: usize| (0..n).map(|i| format!("orders:p{i}")).collect::<Vec<_>>();
        assert_eq!(parse_permissions(&list(1)).unwrap().len(), 1);
        assert!(parse_permissions(&list(MAX_PERMISSIONS_PER_GRANT)).is_ok());
        let bad = [
            list(0),
            list(MAX_PERMISSIONS_PER_GRANT + 1),
            vec!["Orders:Read".to_owned()],
            vec!["orders:read".to_owned(), "a:*:b".to_owned()],
        ];
        for permissions in bad {
            assert!(matches!(
                parse_permissions(&permissions),
                Err(Error::InvalidInput("permissions"))
            ));
        }
    }

    // Blocker 10.
    #[test]
    fn debug_prints_no_subject_name_or_permission() {
        let sub = Uuid::from_u128(0xFEED);
        let grant = GrantRequest {
            grantee_sub: sub,
            app_id: "app-from-the-body".into(),
            role_key: "role-from-the-body".into(),
            permissions: vec!["payout:execute".into()],
        };
        let revoke = RevokeRequest {
            grantee_sub: sub,
            app_id: "app-from-the-body".into(),
            role_key: "role-from-the-body".into(),
            end_sessions: true,
        };
        let granted = GrantReceipt {
            membership_id: sub,
            permissions: vec!["payout:execute".into()],
        };
        let rendered = format!("{grant:?} {grant:#?} {revoke:?} {granted:?}");
        for leak in ["feed", "from-the-body", "payout"] {
            assert!(!rendered.contains(leak), "{leak}: {rendered}");
        }
        // The receipt of a revocation holds ids and a time only.
        let revoked = RevokeReceipt {
            membership_id: sub,
            revoked_at: OffsetDateTime::UNIX_EPOCH,
            session_version: 2,
        };
        assert!(format!("{revoked:?}").contains("session_version: 2"));
    }
}
