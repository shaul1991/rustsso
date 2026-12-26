//! The decision itself: pure functions over the caller and the facts read from the database.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use sso_domain::{AuthMethod, Permission, Principal, is_sensitive_action};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DenyReason, Error};

/// How far in the future an `auth_time` may lie (clock difference between issuer and PDP).
const AUTH_TIME_SKEW: time::Duration = time::Duration::seconds(60);

/// Proof of how and when the session's user was last authenticated, as verified by the
/// layer that verified the session (`amr` and `auth_time` of the credential).
#[derive(Clone, PartialEq, Eq)]
pub struct StepUp {
    /// Authentication method references (RFC 8176), e.g. `hwk`, `uv`, `mfa`.
    pub amr: BTreeSet<String>,
    /// When the user was authenticated.
    pub auth_time: OffsetDateTime,
}

impl StepUp {
    /// `true` when the authentication was strong (`mfa`, or `hwk` with `uv`: a passkey with
    /// user verification) and happened within `max_age` before `now`.
    #[must_use]
    pub fn satisfies(&self, now: OffsetDateTime, max_age: Duration) -> bool {
        let has = |method: &str| self.amr.contains(method);
        let strong = has("mfa") || (has("hwk") && has("uv"));
        let age = now - self.auth_time;
        strong && age >= -AUTH_TIME_SKEW && age <= max_age
    }
}

impl fmt::Debug for StepUp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUp").finish_non_exhaustive()
    }
}

/// The verified credential of a request, inserted as a request extension by the layer that
/// verified the session. It keeps `act` and `imp_ro`, so a delegated call is never mistaken
/// for the subject's own.
#[derive(Clone, PartialEq, Eq)]
pub struct PdpCaller {
    /// What the credential was normalised into.
    pub principal: Principal,
    /// `subjects.session_version` of `principal.sub` when the session was issued. Every
    /// decision is a deny once the subject has moved past it.
    pub session_version: i64,
    /// How and when the user was last authenticated, if the credential says. High-risk
    /// actions need it to be strong and recent.
    pub step_up: Option<StepUp>,
}

impl PdpCaller {
    /// `true` when someone other than the subject is driving the session.
    pub(crate) fn is_delegated(&self) -> bool {
        self.principal.act.is_some() || self.principal.imp_ro
    }
}

/// Prints neither the subject, the tenant nor the scopes.
impl fmt::Debug for PdpCaller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PdpCaller")
            .field("delegated", &self.is_delegated())
            .field("has_step_up", &self.step_up.is_some())
            .finish_non_exhaustive()
    }
}

/// Segments that make an action high-risk wherever they stand in it, whatever is configured.
/// On top of `sso_domain::is_sensitive_action` (payout, payment, delete, role, permission,
/// auth policy, wildcards).
const MANDATORY_SEGMENTS: [&str; 17] = [
    "payout",
    "payouts",
    "payment",
    "payments",
    "delete",
    "role",
    "roles",
    "permission",
    "permissions",
    "delegation",
    "delegations",
    "key",
    "keys",
    "passkey",
    "passkeys",
    "webauthn",
    "mfa",
];

/// The oldest an authentication behind a high-risk action may ever be.
pub const MAX_STEP_UP_AGE: Duration = Duration::from_secs(300);

/// Which further actions are high-risk, and how recent a step-up must be.
///
/// A high-risk action is refused to delegated callers (`act`, `imp_ro`), during a recovery
/// cooldown and without a recent step-up ([`StepUp::satisfies`]), and is always decided
/// from the database, never from the cache.
///
/// Configuration only ever adds to that. The mandatory classification applies whatever
/// these fields hold, an empty policy included: `sso_domain::is_sensitive_action`, and any
/// action with a payout, payment, delete, role, permission, delegation, key, passkey,
/// webauthn or mfa segment. Likewise [`MAX_STEP_UP_AGE`] can be
/// shortened but not extended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionPolicy {
    /// Further actions, or wildcard patterns, that are high-risk as a whole.
    pub high_risk_actions: BTreeSet<Permission>,
    /// Further segments that make any action containing them high-risk, at any position.
    pub sensitive_segments: BTreeSet<String>,
    /// How old the authentication behind a high-risk action may be. Values above
    /// [`MAX_STEP_UP_AGE`] count as [`MAX_STEP_UP_AGE`].
    pub step_up_max_age: Duration,
}

impl Default for ActionPolicy {
    /// Nothing beyond the mandatory classification, and [`MAX_STEP_UP_AGE`].
    fn default() -> Self {
        Self {
            high_risk_actions: BTreeSet::new(),
            sensitive_segments: BTreeSet::new(),
            step_up_max_age: MAX_STEP_UP_AGE,
        }
    }
}

impl ActionPolicy {
    /// Classifies `action`: the mandatory classification, or anything configured on top.
    #[must_use]
    pub fn is_high_risk(&self, action: &Permission) -> bool {
        let mandatory = |segment: &str| MANDATORY_SEGMENTS.contains(&segment);
        is_sensitive_action(action)
            || self
                .high_risk_actions
                .iter()
                .any(|pattern| pattern.covers(action))
            || action
                .as_str()
                .split(':')
                .any(|segment| mandatory(segment) || self.sensitive_segments.contains(segment))
    }

    /// The step-up window in force: the configured one, never beyond [`MAX_STEP_UP_AGE`].
    #[must_use]
    pub fn step_up_window(&self) -> Duration {
        self.step_up_max_age.min(MAX_STEP_UP_AGE)
    }
}

/// Longest accepted `resource`, in bytes.
pub(crate) const MAX_RESOURCE_LEN: usize = 256;
/// Longest accepted app id or role key, in bytes.
pub(crate) const MAX_NAME_LEN: usize = 64;

/// Parses the action of a request. A wildcard names no single action and is rejected.
pub(crate) fn parse_action(action: &str) -> Result<Permission, Error> {
    let action = Permission::new(action).map_err(|_| Error::InvalidInput("action"))?;
    if action.as_str().split(':').any(|segment| segment == "*") {
        return Err(Error::InvalidInput("action"));
    }
    Ok(action)
}

/// A resource is an opaque identifier that is only written to the audit log.
pub(crate) fn check_resource(resource: Option<&str>) -> Result<(), Error> {
    match resource {
        Some(resource)
            if resource.len() > MAX_RESOURCE_LEN || resource.chars().any(char::is_control) =>
        {
            Err(Error::InvalidInput("resource"))
        }
        _ => Ok(()),
    }
}

/// App ids and role keys are short printable names.
pub(crate) fn check_name(name: &str, field: &'static str) -> Result<(), Error> {
    let printable = name.bytes().all(|b| b.is_ascii_graphic());
    if name.is_empty() || name.len() > MAX_NAME_LEN || !printable {
        return Err(Error::InvalidInput(field));
    }
    Ok(())
}

/// The tenant a request names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetTenant {
    Id(Uuid),
    /// The request names something that is not a tenant id, and so no tenant of the caller.
    Unreadable,
    /// The request names no tenant at all.
    Absent,
}

impl TargetTenant {
    pub(crate) fn id(self) -> Option<Uuid> {
        match self {
            Self::Id(id) => Some(id),
            Self::Unreadable | Self::Absent => None,
        }
    }
}

/// The caller may only ask about, or act in, the realm and tenant its session is bound to.
/// There is no exception: a realm-level session (no tenant) matches no tenant.
///
/// Returns the tenant. A request that names no tenant is malformed, but only for a caller
/// of the right realm: the realm check comes first.
pub(crate) fn check_boundary(
    principal: &Principal,
    target_realm: &str,
    target_tenant: TargetTenant,
) -> Result<Uuid, Error> {
    if principal.realm.as_str() != target_realm {
        return Err(Error::Denied(DenyReason::CrossRealm));
    }
    match target_tenant {
        TargetTenant::Absent => Err(Error::InvalidInput("tenant_id")),
        TargetTenant::Id(id) if principal.tenant_id.map(|tenant| tenant.0) == Some(id) => Ok(id),
        TargetTenant::Id(_) | TargetTenant::Unreadable => {
            Err(Error::Denied(DenyReason::CrossTenant))
        }
    }
}

/// `true` when the credential carries `action` as a scope. Scopes are exact strings.
pub(crate) fn has_scope(principal: &Principal, action: &Permission) -> bool {
    principal
        .scopes
        .iter()
        .any(|scope| scope.as_str() == action.as_str())
}

/// What was read about a subject in one app of a tenant. A missing row reads as `None` /
/// zero. Deliberately not `Debug`: it holds permissions.
#[derive(Clone, Default)]
pub(crate) struct Snapshot {
    pub tenant_status: Option<String>,
    pub subject_status: Option<String>,
    pub session_version: Option<i64>,
    /// End of the active recovery cooldown, if there is one.
    pub locked_until: Option<OffsetDateTime>,
    /// Number of live memberships of the subject in the tenant for the app.
    pub memberships: i64,
    /// Union of the permissions of those memberships. Other apps' are not in it.
    pub permissions: Vec<String>,
}

/// Decides `action` for a caller that already passed [`check_boundary`]. Anything that is not
/// positively established is a deny.
pub(crate) fn decide(
    caller: &PdpCaller,
    action: &Permission,
    snapshot: &Snapshot,
    policy: &ActionPolicy,
    now: OffsetDateTime,
) -> Result<(), DenyReason> {
    if snapshot.tenant_status.as_deref() != Some("active") {
        return Err(DenyReason::TenantInactive);
    }
    if snapshot.subject_status.as_deref() != Some("active") {
        return Err(DenyReason::SubjectInactive);
    }
    if snapshot.session_version != Some(caller.session_version) {
        return Err(DenyReason::SessionSuperseded);
    }
    if snapshot.memberships < 1 {
        return Err(DenyReason::NoMembership);
    }
    if policy.is_high_risk(action) {
        if caller.is_delegated() {
            return Err(DenyReason::DelegatedCaller);
        }
        if let Some(locked_until) = snapshot.locked_until {
            return Err(DenyReason::RecoveryCooldown { locked_until });
        }
        let stepped_up = caller
            .step_up
            .as_ref()
            .is_some_and(|step_up| step_up.satisfies(now, policy.step_up_window()));
        if !stepped_up {
            return Err(DenyReason::StepUpRequired);
        }
    }
    if !has_scope(&caller.principal, action) {
        return Err(DenyReason::MissingScope);
    }
    if !held_permissions(&snapshot.permissions).any(|held| held.covers(action)) {
        return Err(DenyReason::MissingPermission);
    }
    Ok(())
}

/// The stored permissions that are well-formed. A malformed one grants nothing.
pub(crate) fn held_permissions(stored: &[String]) -> impl Iterator<Item = Permission> + '_ {
    stored
        .iter()
        .filter_map(|permission| Permission::new(permission.as_str()).ok())
}

/// The `audit_events.auth_method` value of a credential kind.
pub(crate) fn auth_method_name(method: AuthMethod) -> &'static str {
    match method {
        AuthMethod::OidcJwt => "oidc_jwt",
        AuthMethod::Passkey => "passkey",
        AuthMethod::LegacyApiKey => "legacy_api_key",
        AuthMethod::WorkloadOidc => "workload_oidc",
        AuthMethod::BreakGlass => "break_glass",
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use sso_domain::{
        Actor, ActorChain, ActorKind, Audience, AuthMethod, Permission, Principal, RealmId, Scope,
        TenantId,
    };
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{
        ActionPolicy, MAX_RESOURCE_LEN, MAX_STEP_UP_AGE, PdpCaller, Snapshot, StepUp, TargetTenant,
        check_boundary, check_name, check_resource, decide, parse_action,
    };
    use crate::{DenyReason, Error};

    pub(crate) const TENANT: Uuid = Uuid::from_u128(0xA);
    const OTHER_TENANT: Uuid = Uuid::from_u128(0xB);
    const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

    fn step_up(amr: &[&str], seconds_ago: i64) -> StepUp {
        StepUp {
            amr: amr.iter().map(|m| (*m).to_owned()).collect(),
            auth_time: NOW - time::Duration::seconds(seconds_ago),
        }
    }

    /// The subject itself, authenticated with a verified passkey a minute ago.
    pub(crate) fn caller(scopes: &[&str]) -> PdpCaller {
        PdpCaller {
            principal: Principal {
                sub: Uuid::from_u128(7),
                act: None,
                realm: RealmId::new("ecosystem").unwrap(),
                tenant_id: Some(TenantId(TENANT)),
                aud: Audience::new("api:commerce").unwrap(),
                scopes: scopes.iter().map(|s| Scope::new(*s).unwrap()).collect(),
                auth_method: AuthMethod::OidcJwt,
                imp_ro: false,
            },
            session_version: 3,
            step_up: Some(step_up(&["hwk", "uv"], 60)),
        }
    }

    fn acting(mut caller: PdpCaller) -> PdpCaller {
        let actor = Actor {
            sub: Uuid::from_u128(99),
            kind: ActorKind::AiAgent,
        };
        caller.principal.act = Some(ActorChain::new(vec![actor]).unwrap());
        caller
    }

    fn read_only(mut caller: PdpCaller) -> PdpCaller {
        caller.principal.imp_ro = true;
        caller
    }

    fn perm(s: &str) -> Permission {
        Permission::new(s).unwrap()
    }

    fn healthy(permissions: &[&str]) -> Snapshot {
        Snapshot {
            tenant_status: Some("active".into()),
            subject_status: Some("active".into()),
            session_version: Some(3),
            locked_until: None,
            memberships: 1,
            permissions: permissions.iter().map(|p| (*p).to_owned()).collect(),
        }
    }

    fn decided(caller: &PdpCaller, action: &str, snapshot: &Snapshot) -> Result<(), DenyReason> {
        decide(
            caller,
            &perm(action),
            snapshot,
            &ActionPolicy::default(),
            NOW,
        )
    }

    #[test]
    fn the_default_policy_covers_payouts_keys_roles_and_delegation() {
        let policy = ActionPolicy::default();
        for action in [
            "payout:execute",
            "commerce:payout:execute",
            "key:rotate",
            "commerce:keys:create",
            "role:grant",
            "permission:grant",
            "passkey:delete",
            "passkey:list",
            "delete:account",
            "orders:delete",
            "auth:policy:update",
            "delegation:grant",
            "commerce:delegation:revoke",
        ] {
            assert!(policy.is_high_risk(&perm(action)), "{action}");
        }
        for action in [
            "orders:read",
            "products:write",
            "keyboard:read",
            "monkey:feed",
        ] {
            assert!(!policy.is_high_risk(&perm(action)), "{action}");
        }
    }

    // The mandatory classification is not configuration: a policy can add to it and
    // cannot take away from it.
    #[test]
    fn configuration_only_adds_to_the_mandatory_classification() {
        let mandatory = [
            "payout:execute",
            "commerce:payouts:list",
            "payment:refund",
            "key:rotate",
            "commerce:keys:read",
            "passkey:list",
            "passkeys:register",
            "webauthn:register",
            "mfa:disable",
            "commerce:mfa:reset",
            "role:grant",
            "roles:read",
            "permission:update",
            "delegation:grant",
            "commerce:delegations:revoke",
            "delete:account",
            "orders:delete",
            "auth:policy:update",
        ];
        let empty = ActionPolicy {
            high_risk_actions: BTreeSet::new(),
            sensitive_segments: BTreeSet::new(),
            step_up_max_age: Duration::from_secs(300),
        };
        // A policy that names other things instead, and tries to relax the step-up.
        let replaced = ActionPolicy {
            high_risk_actions: [perm("invoices:approve"), perm("settlement:*")].into(),
            sensitive_segments: ["export".to_owned()].into(),
            step_up_max_age: Duration::from_hours(8760),
        };
        let snapshot = healthy(&[]);
        for policy in [&ActionPolicy::default(), &empty, &replaced] {
            for action in mandatory {
                let action = perm(action);
                assert!(policy.is_high_risk(&action), "{}", action.as_str());
                // And high-risk means what it says: no step-up, no decision.
                let own = caller(&[action.as_str()]);
                let without = PdpCaller {
                    step_up: None,
                    ..own.clone()
                };
                let held = Snapshot {
                    permissions: vec![action.as_str().to_owned()],
                    ..snapshot.clone()
                };
                assert_eq!(
                    decide(&without, &action, &held, policy, NOW),
                    Err(DenyReason::StepUpRequired),
                    "{}",
                    action.as_str()
                );
                let stale = PdpCaller {
                    step_up: Some(step_up(&["hwk", "uv"], 301)),
                    ..own.clone()
                };
                assert_eq!(
                    decide(&stale, &action, &held, policy, NOW),
                    Err(DenyReason::StepUpRequired),
                    "{}",
                    action.as_str()
                );
                assert_eq!(decide(&own, &action, &held, policy, NOW), Ok(()));
                assert_eq!(
                    decide(&acting(own), &action, &held, policy, NOW),
                    Err(DenyReason::DelegatedCaller)
                );
            }
        }
        assert_eq!(replaced.step_up_window(), MAX_STEP_UP_AGE);
        let stricter = ActionPolicy {
            step_up_max_age: Duration::from_secs(30),
            ..empty.clone()
        };
        assert_eq!(stricter.step_up_window(), Duration::from_secs(30));

        // What is configured comes on top.
        for action in ["invoices:approve", "settlement:run:now", "orders:export"] {
            assert!(replaced.is_high_risk(&perm(action)), "{action}");
            assert!(!empty.is_high_risk(&perm(action)), "{action}");
        }
        for action in [
            "invoices:read",
            "settlement",
            "orders:exports",
            "keyboard:read",
        ] {
            assert!(!replaced.is_high_risk(&perm(action)), "{action}");
        }
    }

    #[test]
    fn actions_and_names_must_be_well_formed() {
        assert!(parse_action("orders:read").is_ok());
        for bad in ["", "orders:*", "*", "Orders:Read", "orders read", "a::b"] {
            assert!(
                matches!(parse_action(bad), Err(Error::InvalidInput("action"))),
                "{bad:?}"
            );
        }
        assert!(check_name("commerce", "app_id").is_ok());
        for bad in ["", "two words", "tab\t", &"x".repeat(65)] {
            assert!(check_name(bad, "app_id").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn resources_are_bounded_and_printable() {
        assert!(check_resource(None).is_ok());
        assert!(check_resource(Some("order/0190d7c2")).is_ok());
        assert!(check_resource(Some(&"x".repeat(MAX_RESOURCE_LEN))).is_ok());
        assert!(check_resource(Some(&"x".repeat(MAX_RESOURCE_LEN + 1))).is_err());
        assert!(check_resource(Some("a\nb")).is_err());
    }

    #[test]
    fn the_boundary_is_the_callers_own_realm_and_tenant() {
        let caller = caller(&[]);
        let check = |caller: &PdpCaller, realm, tenant| {
            check_boundary(&caller.principal, realm, tenant).map_err(|err| match err {
                Error::Denied(reason) => reason.code(),
                Error::InvalidInput(field) => field,
                _ => "other",
            })
        };
        let own = TargetTenant::Id(TENANT);
        assert_eq!(check(&caller, "ecosystem", own), Ok(TENANT));
        assert_eq!(check(&caller, "admin", own), Err("cross_realm"));
        for elsewhere in [TargetTenant::Id(OTHER_TENANT), TargetTenant::Unreadable] {
            assert_eq!(check(&caller, "ecosystem", elsewhere), Err("cross_tenant"));
        }
        // Blocker 9: the realm is checked before the request is found to be malformed.
        assert_eq!(
            check(&caller, "ecosystem", TargetTenant::Absent),
            Err("tenant_id")
        );
        assert_eq!(
            check(&caller, "admin", TargetTenant::Absent),
            Err("cross_realm")
        );

        let mut realm_level = caller;
        realm_level.principal.tenant_id = None;
        assert_eq!(check(&realm_level, "ecosystem", own), Err("cross_tenant"));
    }

    #[test]
    fn allow_needs_scope_and_covering_permission() {
        let read = caller(&["orders:read"]);
        assert_eq!(
            decided(&read, "orders:read", &healthy(&["orders:read"])),
            Ok(())
        );
        assert_eq!(
            decided(&read, "orders:read", &healthy(&["orders:*"])),
            Ok(())
        );
        for held in [
            &["orders:write", "products:*"],
            &["not a permission", "ORDERS:READ"],
        ] {
            assert_eq!(
                decided(&read, "orders:read", &healthy(held)),
                Err(DenyReason::MissingPermission)
            );
        }
        // A scope is an exact string: neither a wildcard nor a prefix stands in for the action.
        for scopes in [&[][..], &["orders:*"], &["orders"], &["orders:read:all"]] {
            assert_eq!(
                decided(&caller(scopes), "orders:read", &healthy(&["orders:*"])),
                Err(DenyReason::MissingScope),
                "{scopes:?}"
            );
        }
    }

    #[test]
    fn missing_or_stale_state_is_a_deny() {
        let caller = caller(&["orders:read"]);
        let ok = healthy(&["orders:read"]);
        let cases = [
            (
                Snapshot {
                    tenant_status: None,
                    ..ok.clone()
                },
                DenyReason::TenantInactive,
            ),
            (
                Snapshot {
                    tenant_status: Some("suspended".into()),
                    ..ok.clone()
                },
                DenyReason::TenantInactive,
            ),
            (
                Snapshot {
                    subject_status: None,
                    ..ok.clone()
                },
                DenyReason::SubjectInactive,
            ),
            (
                Snapshot {
                    subject_status: Some("suspended".into()),
                    ..ok.clone()
                },
                DenyReason::SubjectInactive,
            ),
            (
                Snapshot {
                    session_version: Some(4),
                    ..ok.clone()
                },
                DenyReason::SessionSuperseded,
            ),
            (
                Snapshot {
                    session_version: None,
                    ..ok.clone()
                },
                DenyReason::SessionSuperseded,
            ),
            (
                Snapshot {
                    memberships: 0,
                    ..ok
                },
                DenyReason::NoMembership,
            ),
            (Snapshot::default(), DenyReason::TenantInactive),
        ];
        for (snapshot, expected) in cases {
            assert_eq!(decided(&caller, "orders:read", &snapshot), Err(expected));
        }
    }

    #[test]
    fn delegated_callers_are_refused_high_risk_actions_only() {
        let snapshot = healthy(&["payout:execute", "orders:read"]);
        let scopes = ["payout:execute", "orders:read"];
        for delegated in [acting(caller(&scopes)), read_only(caller(&scopes))] {
            assert_eq!(
                decided(&delegated, "payout:execute", &snapshot),
                Err(DenyReason::DelegatedCaller)
            );
            assert_eq!(decided(&delegated, "orders:read", &snapshot), Ok(()));
        }
        assert_eq!(
            decided(&caller(&scopes), "payout:execute", &snapshot),
            Ok(())
        );
    }

    #[test]
    fn a_recovery_cooldown_blocks_high_risk_actions_only() {
        let locked_until = OffsetDateTime::UNIX_EPOCH;
        let snapshot = Snapshot {
            locked_until: Some(locked_until),
            ..healthy(&["payout:execute", "key:rotate", "orders:read"])
        };
        let caller = caller(&["payout:execute", "key:rotate", "orders:read"]);
        for action in ["payout:execute", "key:rotate"] {
            assert_eq!(
                decided(&caller, action, &snapshot),
                Err(DenyReason::RecoveryCooldown { locked_until }),
                "{action}"
            );
        }
        assert_eq!(decided(&caller, "orders:read", &snapshot), Ok(()));
    }

    // Blocker 5.
    #[test]
    fn a_high_risk_action_needs_a_strong_and_recent_authentication() {
        let snapshot = healthy(&["payout:execute", "orders:read"]);
        let with = |step_up: Option<StepUp>| PdpCaller {
            step_up,
            ..caller(&["payout:execute", "orders:read"])
        };
        let accepted = [
            step_up(&["hwk", "uv"], 0),
            step_up(&["mfa"], 300),
            step_up(&["pwd", "otp", "mfa"], 10),
            // The issuer's clock may be slightly ahead.
            step_up(&["mfa"], -60),
        ];
        for evidence in accepted {
            assert_eq!(
                decided(&with(Some(evidence.clone())), "payout:execute", &snapshot),
                Ok(()),
                "{:?} at {}",
                evidence.amr,
                evidence.auth_time
            );
        }
        let refused = [
            None,
            // Strong, but too long ago or from the future.
            Some(step_up(&["hwk", "uv"], 301)),
            Some(step_up(&["mfa"], -61)),
            // Recent, but one factor.
            Some(step_up(&["pwd"], 0)),
            Some(step_up(&["hwk"], 0)),
            Some(step_up(&["uv"], 0)),
            Some(step_up(&["HWK", "UV", "MFA"], 0)),
            Some(step_up(&[], 0)),
        ];
        for evidence in refused {
            let caller = with(evidence);
            assert_eq!(
                decided(&caller, "payout:execute", &snapshot),
                Err(DenyReason::StepUpRequired)
            );
            // Nothing of it is needed for an ordinary action.
            assert_eq!(decided(&caller, "orders:read", &snapshot), Ok(()));
        }

        // The window is the policy's.
        let strict = ActionPolicy {
            step_up_max_age: Duration::from_secs(30),
            ..ActionPolicy::default()
        };
        let a_minute_ago = with(Some(step_up(&["mfa"], 60)));
        assert_eq!(
            decide(
                &a_minute_ago,
                &perm("payout:execute"),
                &snapshot,
                &strict,
                NOW
            ),
            Err(DenyReason::StepUpRequired)
        );
    }

    // Blocker 10.
    #[test]
    fn debug_shows_no_subject_scope_or_authentication_detail() {
        let caller = caller(&["orders:read-the-secret-scope"]);
        let rendered = format!("{caller:?} {caller:#?} {:?}", caller.step_up);
        for leak in [
            "secret-scope",
            "00000000-0000-0000-0000-000000000007",
            "hwk",
            "ecosystem",
        ] {
            assert!(!rendered.contains(leak), "{leak}: {rendered}");
        }
    }
}
