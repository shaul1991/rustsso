//! Property tests for the domain invariants. Each property states something that must hold for
//! every input, not just the examples in the unit tests.

use std::collections::{BTreeMap, BTreeSet};

use proptest::collection::{btree_set, vec};
use proptest::prelude::*;
use proptest::sample::select;
use sso_domain::{
    AccessDecision, ActionDenied, Actor, ActorChain, ActorChainError, ActorKind, Audience,
    AuditEvent, AuditOutcome, AuditRecord, AuthMethod, CeilingError, Client, ClientId, ClientTier,
    CountryCode, CrossRegionAccess, ExchangeError, GranterAuthority, HitlActionKind,
    HitlApprovalRequest, HitlStatus, LegacyApiKey, MAX_ACT_DEPTH, NhiKind, NhiPrincipal,
    Permission, PermissionCeiling, Principal, RealmId, RedirectUriValidator, RegionCode,
    RegionPolicy, Scope, Sha256Hex, TenantId, TokenExchangePolicy, is_sensitive_action,
    mask_secrets,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const REALMS: [&str; 2] = ["admin", "ecosystem"];
const AUDIENCES: [&str; 5] = ["api:a", "api:b", "api:c", "api:d", "api:e"];
const SCOPES: [&str; 8] = [
    "openid",
    "profile",
    "orders:read",
    "orders:write",
    "payout:execute",
    "a",
    "b",
    "c",
];
const REGIONS: [&str; 4] = ["KR", "JP", "EU", "US"];
const SEGMENTS: [&str; 3] = ["a", "b", "admin"];

fn realm() -> impl Strategy<Value = RealmId> {
    select(&REALMS[..]).prop_map(|r| RealmId::new(r).unwrap())
}

fn audience() -> impl Strategy<Value = Audience> {
    select(&AUDIENCES[..]).prop_map(|a| Audience::new(a).unwrap())
}

fn scopes() -> impl Strategy<Value = BTreeSet<Scope>> {
    btree_set(
        select(&SCOPES[..]).prop_map(|s| Scope::new(s).unwrap()),
        0..=SCOPES.len(),
    )
}

fn region() -> impl Strategy<Value = RegionCode> {
    select(&REGIONS[..]).prop_map(|r| RegionCode::new(r).unwrap())
}

fn country() -> impl Strategy<Value = CountryCode> {
    "[A-Z]{2}".prop_map(|c| CountryCode::new(c).unwrap())
}

fn uuid() -> impl Strategy<Value = Uuid> {
    any::<u128>().prop_map(Uuid::from_u128)
}

fn actor() -> impl Strategy<Value = Actor> {
    let kind = select(vec![
        ActorKind::AdminImpersonation,
        ActorKind::AiAgent,
        ActorKind::Service,
    ]);
    (uuid(), kind).prop_map(|(sub, kind)| Actor { sub, kind })
}

/// Chains of distinct actors (a random 128-bit collision is filtered out, not unwrapped).
fn actor_chain() -> impl Strategy<Value = ActorChain> {
    actor_chain_of(1..=MAX_ACT_DEPTH)
}

fn actor_chain_of(depth: std::ops::RangeInclusive<usize>) -> impl Strategy<Value = ActorChain> {
    vec(actor(), depth).prop_filter_map("distinct", |actors| ActorChain::new(actors).ok())
}

/// A client whose own audience is an allowed exchange target for `subject`.
fn self_exchanging_client(subject: &Principal) -> Client {
    Client {
        client_id: ClientId::new("src").unwrap(),
        realm_id: subject.realm.clone(),
        tier: ClientTier::FirstParty,
        audience: subject.aud.clone(),
        redirect_uris: vec![],
        allowed_scopes: BTreeSet::new(),
        region_policy: RegionPolicy {
            supported_regions: BTreeSet::new(),
            allowed_countries: BTreeSet::new(),
            cross_region_access: CrossRegionAccess::Deny,
        },
        allowed_exchange_auds: BTreeSet::from([subject.aud.clone()]),
        pairwise_sector: None,
        authoritative_actions: BTreeSet::new(),
        legacy_sunset_at: None,
    }
}

/// Permissions over a tiny alphabet so collisions, wildcards and `admin` are all common.
fn permission() -> impl Strategy<Value = Permission> {
    (vec(select(&SEGMENTS[..]), 0..=3), any::<bool>()).prop_filter_map(
        "needs at least one segment",
        |(mut segments, wildcard)| {
            if wildcard {
                segments.push("*");
            }
            Permission::new(segments.join(":")).ok()
        },
    )
}

fn permissions() -> impl Strategy<Value = BTreeSet<Permission>> {
    btree_set(permission(), 0..6)
}

/// Every wildcard-free permission of depth 1..=4 over [`SEGMENTS`].
fn concrete_universe() -> Vec<Permission> {
    let mut all = Vec::new();
    let mut layer: Vec<String> = SEGMENTS.iter().map(ToString::to_string).collect();
    for _ in 0..4 {
        all.extend(layer.iter().map(|p| Permission::new(p.as_str()).unwrap()));
        layer = layer
            .iter()
            .flat_map(|p| SEGMENTS.iter().map(move |s| format!("{p}:{s}")))
            .collect();
    }
    all
}

fn region_policy() -> impl Strategy<Value = RegionPolicy> {
    (
        btree_set(region(), 0..=4),
        btree_set(country(), 0..4),
        select(vec![
            CrossRegionAccess::Deny,
            CrossRegionAccess::RequireTransferConsent,
        ]),
    )
        .prop_map(
            |(supported_regions, allowed_countries, cross_region_access)| RegionPolicy {
                supported_regions,
                allowed_countries,
                cross_region_access,
            },
        )
}

fn client() -> impl Strategy<Value = Client> {
    (
        realm(),
        audience(),
        btree_set(audience(), 0..=AUDIENCES.len()),
    )
        .prop_map(|(realm_id, audience, allowed_exchange_auds)| Client {
            client_id: ClientId::new("app").unwrap(),
            realm_id,
            tier: ClientTier::FirstParty,
            audience,
            redirect_uris: vec![],
            allowed_scopes: BTreeSet::new(),
            region_policy: RegionPolicy {
                supported_regions: BTreeSet::new(),
                allowed_countries: BTreeSet::new(),
                cross_region_access: CrossRegionAccess::Deny,
            },
            allowed_exchange_auds,
            pairwise_sector: None,
            authoritative_actions: BTreeSet::new(),
            legacy_sunset_at: None,
        })
}

fn principal() -> impl Strategy<Value = Principal> {
    (
        uuid(),
        proptest::option::of(actor_chain()),
        realm(),
        proptest::option::of(uuid()),
        audience(),
        scopes(),
        any::<bool>(),
    )
        .prop_map(|(sub, act, realm, tenant, aud, scopes, imp_ro)| Principal {
            sub,
            act,
            realm,
            tenant_id: tenant.map(TenantId),
            aud,
            scopes,
            auth_method: AuthMethod::OidcJwt,
            imp_ro,
        })
}

fn instant() -> impl Strategy<Value = OffsetDateTime> {
    (0i64..4_000_000_000).prop_map(|s| OffsetDateTime::UNIX_EPOCH + Duration::seconds(s))
}

/// Redirect URIs that pass the shape check, for use as a registered set.
fn registered_uri() -> impl Strategy<Value = String> {
    ("[a-z]{1,8}", "[a-z]{2,3}", vec("[a-z0-9]{1,6}", 0..3))
        .prop_map(|(host, tld, path)| format!("https://{host}.{tld}/{}", path.join("/")))
}

/// Opaque secret with no dots or separators, long enough not to appear by accident.
fn secret() -> impl Strategy<Value = String> {
    "[A-Za-z0-9]{16,40}".prop_map(|s| format!("zQ7{s}"))
}

proptest! {
    // ---- Token exchange (REQ-06) ------------------------------------------------------------

    /// Scope escalation: 0 cases. Whatever comes out is never wider than what went in.
    #[test]
    fn exchange_never_widens_anything(
        source in client(),
        subject in principal(),
        target in client(),
        requested in scopes(),
        actor in proptest::option::of(actor()),
    ) {
        let result =
            TokenExchangePolicy::validate_exchange(&source, &subject, &target, &requested, actor);
        if let Ok(out) = result {
            prop_assert!(out.scopes.is_subset(&subject.scopes));
            prop_assert_eq!(&out.scopes, &requested);
            prop_assert!(source.allowed_exchange_auds.contains(&out.aud));
            prop_assert_eq!(&out.aud, &target.audience);
            prop_assert_eq!(&out.realm, &subject.realm);
            prop_assert_eq!(&out.realm, &source.realm_id);
            prop_assert_eq!(&out.realm, &target.realm_id);
            prop_assert_eq!(&subject.aud, &source.audience);
            prop_assert_eq!(out.sub, subject.sub);
            prop_assert_eq!(out.tenant_id, subject.tenant_id);
            prop_assert_eq!(out.imp_ro, subject.imp_ro);

            // The act chain only grows: existing actors stay, in order, beneath the new one.
            let before = subject.act.as_ref().map_or(&[][..], ActorChain::actors);
            let after = out.act.as_ref().map_or(&[][..], ActorChain::actors);
            prop_assert!(after.len() <= MAX_ACT_DEPTH);
            prop_assert!(after.ends_with(before));
            prop_assert_eq!(after.len(), before.len() + usize::from(actor.is_some()));
            if let Some(actor) = actor {
                prop_assert_eq!(after[0], actor);
            }
            let subs: BTreeSet<Uuid> = after.iter().map(|a| a.sub).collect();
            prop_assert_eq!(subs.len(), after.len());
            prop_assert!(!subs.contains(&out.sub));
        }
    }

    /// Built so the exchange is otherwise valid: the only thing wrong is one scope too many.
    #[test]
    fn exchange_rejects_any_extra_scope(
        source in client(),
        subject in principal(),
        requested in scopes(),
        extra in select(&SCOPES[..]).prop_map(|s| Scope::new(s).unwrap()),
    ) {
        let mut source = source;
        source.allowed_exchange_auds.insert(source.audience.clone());
        let mut subject =
            Principal { realm: source.realm_id.clone(), aud: source.audience.clone(), ..subject };
        subject.scopes.remove(&extra);
        let mut requested = requested;
        requested.insert(extra);

        let result =
            TokenExchangePolicy::validate_exchange(&source, &subject, &source, &requested, None);
        prop_assert!(matches!(result, Err(ExchangeError::InvalidScope { .. })), "{:?}", result);
    }

    #[test]
    fn exchange_rejects_cross_realm_and_unlisted_audience(
        source in client(),
        subject in principal(),
        target in client(),
        requested in scopes(),
    ) {
        let result =
            TokenExchangePolicy::validate_exchange(&source, &subject, &target, &requested, None);
        if subject.realm != source.realm_id || target.realm_id != source.realm_id {
            prop_assert_eq!(result, Err(ExchangeError::CrossRealm));
        } else if subject.aud != source.audience {
            prop_assert_eq!(result, Err(ExchangeError::SubjectAudienceMismatch));
        } else if !source.allowed_exchange_auds.contains(&target.audience) {
            prop_assert_eq!(result, Err(ExchangeError::InvalidTarget));
        }
    }

    #[test]
    fn exchange_rejects_act_depth_overflow(
        subject in principal(),
        extra in actor(),
        full_chain in actor_chain_of(MAX_ACT_DEPTH..=MAX_ACT_DEPTH),
    ) {
        prop_assume!(extra.sub != subject.sub);
        prop_assume!(!full_chain.contains(subject.sub) && !full_chain.contains(extra.sub));
        let source = self_exchanging_client(&subject);
        let full = Principal { act: Some(full_chain), ..subject };
        let result = TokenExchangePolicy::validate_exchange(
            &source, &full, &source, &BTreeSet::new(), Some(extra),
        );
        prop_assert_eq!(result, Err(ExchangeError::ActDepthExceeded));
    }

    // ---- Actor chain / sensitive actions (REQ-04, REQ-09) -----------------------------------

    #[test]
    fn actor_chain_depth_is_bounded(actors in vec(actor(), 0..20)) {
        let len = actors.len();
        let result = ActorChain::new(actors);
        prop_assert_eq!(result.is_ok(), (1..=MAX_ACT_DEPTH).contains(&len));
    }

    #[test]
    fn actor_chain_cannot_grow_past_the_limit(chain in actor_chain(), next in actor()) {
        if let Ok(longer) = chain.delegated_to(next) {
            prop_assert_eq!(longer.depth(), chain.depth() + 1);
            prop_assert!(longer.depth() <= MAX_ACT_DEPTH);
            prop_assert_eq!(longer.current(), next);
        } else {
            prop_assert_eq!(chain.depth(), MAX_ACT_DEPTH);
        }
    }

    #[test]
    fn delegated_principals_never_pass_a_sensitive_action(
        caller in principal(),
        prefix in vec("[a-z]{1,6}", 0..3),
        suffix in vec("[a-z]{1,6}", 0..2),
        marker in select(vec!["payout", "payment", "delete", "*"]),
    ) {
        let mut segments = prefix;
        segments.push(marker.to_owned());
        if marker != "*" {
            segments.extend(suffix);
        }
        let action = Permission::new(segments.join(":")).unwrap();
        prop_assert!(is_sensitive_action(&action));

        let verdict = caller.check_sensitive_action(&action);
        if caller.act.is_some() {
            prop_assert_eq!(verdict, Err(ActionDenied::ActorPresent));
        } else if caller.imp_ro {
            prop_assert_eq!(verdict, Err(ActionDenied::ReadOnlyImpersonation));
        } else {
            prop_assert_eq!(verdict, Ok(()));
        }
    }

    #[test]
    fn permission_and_policy_namespaces_are_sensitive(
        caller in principal(),
        namespace in select(vec!["role", "permission", "auth:policy"]),
        rest in vec("[a-z]{1,6}", 0..3),
    ) {
        let mut name = namespace.to_owned();
        for segment in rest {
            name.push(':');
            name.push_str(&segment);
        }
        let action = Permission::new(name).unwrap();
        let verdict = caller.check_sensitive_action(&action);
        prop_assert_eq!(verdict.is_err(), caller.act.is_some() || caller.imp_ro);
    }

    /// A repeated actor `sub` is refused wherever it sits and whatever its kind.
    #[test]
    fn actor_chain_rejects_any_duplicate(
        chain in actor_chain_of(1..=MAX_ACT_DEPTH - 1),
        pick in any::<prop::sample::Index>(),
        at in any::<prop::sample::Index>(),
        kind in select(vec![ActorKind::AdminImpersonation, ActorKind::AiAgent, ActorKind::Service]),
    ) {
        let repeated = Actor { sub: pick.get(chain.actors()).sub, kind };
        prop_assert_eq!(chain.delegated_to(repeated), Err(ActorChainError::DuplicateActor));

        let mut actors = chain.actors().to_vec();
        actors.insert(at.index(actors.len() + 1), repeated);
        prop_assert_eq!(ActorChain::new(actors), Err(ActorChainError::DuplicateActor));
    }

    /// Exchange refuses an actor that is already in the chain or is the subject itself.
    #[test]
    fn exchange_rejects_cyclic_actors(
        subject in principal(),
        chain in proptest::option::of(actor_chain_of(1..=MAX_ACT_DEPTH - 1)),
        pick in any::<prop::sample::Index>(),
        use_subject in any::<bool>(),
    ) {
        prop_assume!(chain.as_ref().is_none_or(|c| !c.contains(subject.sub)));
        let cyclic_sub = match &chain {
            Some(chain) if !use_subject => pick.get(chain.actors()).sub,
            _ => subject.sub,
        };
        let source = self_exchanging_client(&subject);
        let subject = Principal { act: chain, ..subject };
        let actor = Actor { sub: cyclic_sub, kind: ActorKind::AiAgent };
        let result = TokenExchangePolicy::validate_exchange(
            &source, &subject, &source, &BTreeSet::new(), Some(actor),
        );
        prop_assert_eq!(result, Err(ExchangeError::InvalidActorChain));
    }

    /// App prefixes never hide a role, permission or auth-policy change.
    #[test]
    fn app_prefixed_privilege_changes_are_sensitive(
        caller in principal(),
        prefix in vec("[a-z]{1,6}", 0..3),
        marker in select(vec!["role", "roles", "permission", "permissions", "auth:policy"]),
        suffix in vec("[a-z]{1,6}", 0..3),
    ) {
        let mut segments = prefix;
        segments.push(marker.to_owned());
        segments.extend(suffix);
        let action = Permission::new(segments.join(":")).unwrap();
        prop_assert!(is_sensitive_action(&action), "{}", action);
        let verdict = caller.check_sensitive_action(&action);
        prop_assert_eq!(verdict.is_err(), caller.act.is_some() || caller.imp_ro);
    }

    // ---- Permission ceiling (REQ-08) --------------------------------------------------------

    /// Ceiling bypass: 0 cases. An accepted grant hands out no concrete permission the granter
    /// lacks, nothing in `admin`, and nothing outside the granter's tenant.
    #[test]
    fn accepted_grants_stay_under_the_ceiling(
        held in permissions(),
        requested in permissions(),
        granter_tenant in 0u128..3,
        target_tenant in 0u128..3,
    ) {
        let granter = GranterAuthority {
            sub: Uuid::from_u128(1),
            tenant_id: TenantId(Uuid::from_u128(granter_tenant)),
            permissions: held,
        };
        let target = TenantId(Uuid::from_u128(target_tenant));
        let result = PermissionCeiling::check_grant(&granter, target, &requested);

        if granter_tenant != target_tenant {
            prop_assert_eq!(&result, &Err(CeilingError::CrossTenant));
        }
        if result.is_ok() {
            for concrete in concrete_universe() {
                if requested.iter().any(|r| r.covers(&concrete)) {
                    prop_assert_ne!(concrete.namespace(), "admin");
                    prop_assert!(granter.permissions.iter().any(|g| g.covers(&concrete)));
                }
            }
        }
    }

    #[test]
    fn admin_is_refused_whatever_the_granter_holds(
        held in permissions(),
        rest in vec(select(&SEGMENTS[..]), 0..3),
        wildcard in any::<bool>(),
    ) {
        let mut segments = vec!["admin"];
        segments.extend(rest);
        if wildcard {
            segments.push("*");
        }
        let requested = Permission::new(segments.join(":")).unwrap();
        let mut held = held;
        held.insert(Permission::new("*").unwrap());
        held.insert(Permission::new("admin:*").unwrap());
        held.insert(requested.clone());
        let tenant = TenantId(Uuid::from_u128(1));
        let granter = GranterAuthority { sub: Uuid::from_u128(1), tenant_id: tenant, permissions: held };

        let result =
            PermissionCeiling::check_grant(&granter, tenant, &BTreeSet::from([requested.clone()]));
        prop_assert_eq!(result, Err(CeilingError::InternalAdminDelegation { permission: requested }));
    }

    #[test]
    fn covers_is_reflexive_and_transitive(a in permission(), b in permission(), c in permission()) {
        prop_assert!(a.covers(&a));
        if a.covers(&b) && b.covers(&c) {
            prop_assert!(a.covers(&c));
        }
    }

    // ---- Region policy (REQ-11) -------------------------------------------------------------

    /// Wrongful blocks from travel: 0 cases. The request IP never changes the decision.
    #[test]
    fn ip_country_never_changes_the_decision(
        policy in region_policy(),
        home in region(),
        ip_a in proptest::option::of(country()),
        ip_b in proptest::option::of(country()),
        consent in any::<bool>(),
    ) {
        prop_assert_eq!(
            policy.evaluate_access(&home, ip_a.as_ref(), consent),
            policy.evaluate_access(&home, ip_b.as_ref(), consent)
        );
    }

    #[test]
    fn region_decision_follows_home_region(
        policy in region_policy(),
        home in region(),
        ip in proptest::option::of(country()),
        consent in any::<bool>(),
    ) {
        let decision = policy.evaluate_access(&home, ip.as_ref(), consent);
        let expected = if policy.supported_regions.contains(&home) {
            AccessDecision::Allow
        } else {
            match (policy.cross_region_access, consent) {
                (CrossRegionAccess::Deny, _) => AccessDecision::Deny,
                (CrossRegionAccess::RequireTransferConsent, true) => AccessDecision::Allow,
                (CrossRegionAccess::RequireTransferConsent, false) => {
                    AccessDecision::RequireTransferConsent
                }
            }
        };
        prop_assert_eq!(decision, expected);
    }

    // ---- Redirect URI (REQ-02) --------------------------------------------------------------

    /// Bypass: 0 cases. Anything accepted is byte-identical to a registered URI and clean.
    #[test]
    fn accepted_redirect_uri_is_registered_verbatim(
        registered in vec(registered_uri(), 1..4),
        requested in prop_oneof![
            "\\PC{0,60}",
            registered_uri(),
            "https?://[a-zA-Z0-9.:@\\[\\]%*#\\\\/?=_-]{0,40}",
        ],
    ) {
        if RedirectUriValidator::validate_exact(&registered, &requested).is_ok() {
            prop_assert!(registered.contains(&requested));
            prop_assert!(!requested.contains(['*', '#', '\\', '@']));
            prop_assert!(!requested.split('/').any(|s| s == ".."));
        }
    }

    #[test]
    fn registered_uri_round_trips(registered in vec(registered_uri(), 1..4), pick in any::<prop::sample::Index>()) {
        let requested = pick.get(&registered).clone();
        prop_assert_eq!(RedirectUriValidator::validate_exact(&registered, &requested), Ok(()));
    }

    /// Any edit to a registered URI (insert, append, traversal, spoofed host) is refused unless
    /// the result happens to be another registered URI.
    #[test]
    fn mutated_redirect_uri_is_refused(
        uri in registered_uri(),
        at in any::<prop::sample::Index>(),
        injected in prop_oneof![
            "[a-z0-9./:@%#*?=-]{1,12}",
            Just("/../".to_owned()),
            Just(".evil.com".to_owned()),
            Just("@evil.com".to_owned()),
            Just("%2e%2e/".to_owned()),
        ],
    ) {
        let cut = at.index(uri.len() + 1);
        let mutated = format!("{}{injected}{}", &uri[..cut], &uri[cut..]);
        prop_assert_ne!(&mutated, &uri);
        prop_assert!(RedirectUriValidator::validate_exact(&[&uri], &mutated).is_err());
    }

    // ---- NHI / legacy keys (REQ-07, REQ-09) -------------------------------------------------

    #[test]
    fn nhi_is_usable_only_when_live_and_owned(
        now in instant(),
        expires_at in instant(),
        revoked_at in proptest::option::of(instant()),
        owner_active in any::<bool>(),
    ) {
        let nhi = NhiPrincipal {
            nhi_id: Uuid::from_u128(1),
            realm_id: RealmId::new("ecosystem").unwrap(),
            kind: NhiKind::AiAgent,
            name: "agent".into(),
            owner_sub: Uuid::from_u128(2),
            allowed_scopes: BTreeSet::new(),
            allowed_audiences: BTreeSet::new(),
            expires_at,
            revoked_at,
        };
        let usable = nhi.check_usable(now, owner_active).is_ok();
        prop_assert_eq!(usable, owner_active && revoked_at.is_none() && now < expires_at);
    }

    #[test]
    fn legacy_key_is_usable_only_before_sunset(
        now in instant(),
        sunset_at in instant(),
        revoked_at in proptest::option::of(instant()),
    ) {
        let key = LegacyApiKey {
            key_id: Uuid::from_u128(1),
            client_id: ClientId::new("legacy").unwrap(),
            tenant_id: None,
            mapped_sub: None,
            mapped_nhi_id: None,
            scopes: BTreeSet::new(),
            sunset_at,
            revoked_at,
        };
        prop_assert_eq!(key.check_usable(now).is_ok(), revoked_at.is_none() && now < sunset_at);
    }

    // ---- HITL (REQ-12) ----------------------------------------------------------------------

    #[test]
    fn hitl_executes_only_the_approved_diff(approved in "[0-9a-f]{64}", executing in "[0-9a-f]{64}") {
        let request = HitlApprovalRequest {
            request_id: Uuid::from_u128(1),
            action_kind: HitlActionKind::PolicyApply,
            requested_by: "agent".into(),
            diff_sha256: Sha256Hex::new(&approved).unwrap(),
            status: HitlStatus::Approved,
            approved_by_subs: BTreeSet::from([Uuid::from_u128(9)]),
            expires_at: OffsetDateTime::UNIX_EPOCH + Duration::hours(1),
        };
        let executing_digest = Sha256Hex::new(&executing).unwrap();
        let verdict = request.authorize_execution(OffsetDateTime::UNIX_EPOCH, &executing_digest);
        prop_assert_eq!(verdict.is_ok(), approved == executing);
    }

    // ---- Audit masking (REQ-07, REQ-12) -----------------------------------------------------

    /// A secret in any recognised container never survives masking, whatever surrounds it.
    #[test]
    fn masked_text_never_contains_the_secret(
        secret in secret(),
        before in "(\\PC|\n){0,24}",
        after in "(\\PC|\n){0,24}",
        shape in 0usize..16,
    ) {
        let carrier = match shape {
            0 => format!("Authorization: Bearer {secret}"),
            1 => format!("password={secret}"),
            2 => format!("{{\"refresh_token\":\"{secret}\"}}"),
            3 => format!("Cookie: sid={secret}; theme=dark"),
            4 => format!("eyJhbGciOiJFZERTQSJ9.{secret}.c2ln"),
            5 => format!("Bearer {secret}"),
            6 => format!("https://rp.example/cb?code={secret}&state=1"),
            7 => format!("X-Legacy-Api-Key: {secret}"),
            8 => format!("client_secret = '{secret}'"),
            // Newlines between key, separator, scheme and value.
            9 => format!("password=first\n{secret}"),
            10 => format!("password=\n{secret}"),
            11 => format!("client_secret\n:\n{secret}"),
            12 => format!("Authorization:\r\n Bearer\r\n {secret}"),
            13 => format!("Bearer\n{secret}"),
            14 => format!("-----BEGIN PRIVATE KEY-----\n{secret}\n-----END PRIVATE KEY-----"),
            _ => format!("bearer: {secret}"),
        };
        let masked = mask_secrets(&format!("{before} {carrier} {after}"));
        prop_assert!(!masked.contains(&secret), "{}", masked);
    }

    #[test]
    fn masking_is_idempotent(text in "(\\PC|[\n :=\"'.]|Bearer|eyJ|password|token|cookie){0,40}") {
        let once = mask_secrets(&text);
        prop_assert_eq!(mask_secrets(&once), once);
    }

    #[test]
    fn audit_event_never_stores_the_secret(
        secret in secret(),
        key in select(vec![
            "access_token", "refresh_token", "password", "Authorization", "cookie",
            "x-legacy-api-key", "code", "bearer", "Bearer", "BEARER", "detail", "reason",
        ]),
        newline in select(vec!["", "\n", "\r\n", "first\n"]),
    ) {
        // Under a neutral key the secret is only catchable inside a recognised container.
        let value = if matches!(key, "detail" | "reason") {
            format!("upstream replied Authorization:{newline} Bearer{newline} {secret}")
        } else {
            format!("{newline}{secret}")
        };
        let event = AuditEvent::new(AuditRecord {
            occurred_at: OffsetDateTime::UNIX_EPOCH,
            realm_id: RealmId::new("ecosystem").unwrap(),
            tenant_id: None,
            subject_sub: None,
            actor_sub: None,
            auth_method: AuthMethod::LegacyApiKey,
            event_type: "gateway.request".into(),
            outcome: AuditOutcome::Deny,
            ip_country: None,
            metadata: BTreeMap::from([(key.to_owned(), value)]),
        })
        .unwrap();
        prop_assert!(event.metadata.values().all(|v| !v.contains(&secret)));
    }
}
