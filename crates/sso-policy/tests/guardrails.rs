//! SEC-09: the reference config passes, and each of OPA-01..OPA-12 denies its violation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use sso_policy::model::{
    AppConfig, AppTier, LegacyMigration, MfaPolicy, NhiKind, OidcConfig, PkceMethod, RealmKind,
};
use sso_policy::{ConfigBundle, Error, PolicyEvaluator, PolicyReport, check_dir, plan_checked};
use time::macros::datetime;

const NOW: i64 = datetime!(2026-12-26 0:00 UTC).unix_timestamp();
const DAY: i64 = 86_400;

const COMMERCE: &str = "miniapp-commerce";
const GLOBAL_TOOL: &str = "miniapp-global-tool";
const LEGACY_BRIDGE: &str = "miniapp-legacy-bridge";
const AGENT: &str = "agent-triage";
const ADMIN_CONSOLE: &str = "admin-console";

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config")
}

fn examples() -> ConfigBundle {
    ConfigBundle::load_dir(examples_dir()).unwrap()
}

/// The reference set plus a compliant app in the admin realm.
fn examples_with_admin_app() -> ConfigBundle {
    let mut bundle = examples();
    let base = bundle.apps[LEGACY_BRIDGE].clone();
    let app = AppConfig {
        app_id: ADMIN_CONSOLE.to_owned(),
        realm: "admin".to_owned(),
        oidc: OidcConfig {
            audience: "api:admin-console".to_owned(),
            ..base.oidc.clone()
        },
        legacy_migration: LegacyMigration::default(),
        ..base
    };
    bundle.apps.insert(ADMIN_CONSOLE.to_owned(), app);
    bundle
}

fn evaluate(bundle: &ConfigBundle) -> PolicyReport {
    PolicyEvaluator::new()
        .unwrap()
        .evaluate(bundle, NOW)
        .unwrap()
}

fn rule_ids(report: &PolicyReport) -> BTreeSet<&str> {
    report
        .violations
        .iter()
        .map(|v| v.rule_id.as_str())
        .collect()
}

/// Applies `mutate` to `bundle` and requires that exactly `rule` denies it.
#[track_caller]
fn assert_denied_in(mut bundle: ConfigBundle, rule: &str, mutate: impl FnOnce(&mut ConfigBundle)) {
    mutate(&mut bundle);
    let report = evaluate(&bundle);
    assert!(!report.is_pass());
    assert_eq!(
        rule_ids(&report),
        BTreeSet::from([rule]),
        "{:#?}",
        report.violations
    );
    assert!(
        report
            .violations
            .iter()
            .all(|v| !v.resource.is_empty() && !v.reason.is_empty())
    );
}

#[track_caller]
fn assert_denied(rule: &str, mutate: impl FnOnce(&mut ConfigBundle)) {
    assert_denied_in(examples(), rule, mutate);
}

#[track_caller]
fn assert_passes(mut bundle: ConfigBundle, mutate: impl FnOnce(&mut ConfigBundle)) {
    mutate(&mut bundle);
    let report = evaluate(&bundle);
    assert!(report.is_pass(), "{:#?}", report.violations);
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|&s| s.to_owned()).collect()
}

#[test]
fn reference_config_passes_all_rules() {
    let bundle = examples();
    assert_eq!(
        (
            bundle.realms.len(),
            bundle.apps.len(),
            bundle.partners.len(),
            bundle.nhi.len()
        ),
        (2, 3, 1, 1)
    );
    let report = evaluate(&bundle);
    assert!(report.is_pass(), "{:#?}", report.violations);
    assert!(evaluate(&examples_with_admin_app()).is_pass());
}

#[test]
fn checked_global_app_matches_the_stored_policy_used_by_federation() {
    let bundle = check_dir(examples_dir(), &PolicyEvaluator::new().unwrap(), NOW).unwrap();
    let app = &bundle.apps[GLOBAL_TOOL];
    let stored: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/miniapp-global-tool-region.json")).unwrap();
    assert_eq!(
        serde_json::json!({
            "region_policy_json": app.region_policy,
            "verification_rules": app.verification_requirements,
        }),
        stored
    );
}

#[test]
fn opa_01_admin_realm_rejects_untrusted_apps_and_social_login() {
    assert_denied_in(examples_with_admin_app(), "OPA-01", |b| {
        let app = b.apps.get_mut(ADMIN_CONSOLE).unwrap();
        app.tier = AppTier::ThirdPartyUntrusted;
        app.oidc.pairwise_sector = Some("console.example.com".to_owned());
    });
    for method in ["google", "kakao", "b2b_oidc:acme"] {
        assert_denied_in(examples_with_admin_app(), "OPA-01", |b| {
            b.apps
                .get_mut(ADMIN_CONSOLE)
                .unwrap()
                .auth_methods
                .insert(method.to_owned());
        });
    }
    // A realm is "admin" by kind as well as by id.
    assert_denied("OPA-01", |b| {
        b.realms.get_mut("ecosystem").unwrap().kind = RealmKind::WorkforceAdmin;
        b.realms.get_mut("ecosystem").unwrap().mfa_policy = MfaPolicy::RequiredPasskey;
        b.realms.get_mut("ecosystem").unwrap().allow_self_recovery = false;
    });
}

#[test]
fn opa_02_rejects_unsafe_redirect_uris() {
    for uri in [
        "*",
        "https://*.example.com/callback",
        "http://commerce.example.com/callback",
        "HTTP://commerce.example.com/callback",
        "http://localhost.evil.example/callback",
        "http://localhost@evil.example/callback",
        "https://commerce.example.com/callback#token",
        // Not an absolute https:// (or loopback http://) URI.
        "/callback",
        "commerce.example.com/callback",
        "//commerce.example.com/callback",
        "https://",
        "https:///callback",
        "https:/commerce.example.com/callback",
        "HTTPS://commerce.example.com/callback",
        "ftp://commerce.example.com/callback",
        "com.example.app:/callback",
        "javascript:alert(1)",
        "https://user@evil.example/callback",
        "http://localhost.evil.com",
        "http://127.0.0.1.evil.example/callback",
        "http://localhost:port/callback",
        // Whitespace anywhere.
        " https://commerce.example.com/callback",
        "https://commerce.example.com/callback ",
        "https://commerce.example.com/call back",
        "https://commerce.example.com/callback\n",
        "https://commerce .example.com/callback",
        "",
    ] {
        assert_denied("OPA-02", |b| {
            b.apps
                .get_mut(COMMERCE)
                .unwrap()
                .oidc
                .redirect_uris
                .insert(uri.to_owned());
        });
    }
    for uri in [
        "http://localhost/cb",
        "http://localhost",
        "http://localhost:5173",
        "https://Commerce.Example.com",
        "https://commerce.example.com:8443/cb?next=%2Fhome",
        "https://[2001:db8::1]/cb",
        "http://127.0.0.1:8080/cb",
        "http://[::1]:3000/cb?x=1",
    ] {
        assert_passes(examples(), |b| {
            b.apps
                .get_mut(COMMERCE)
                .unwrap()
                .oidc
                .redirect_uris
                .insert(uri.to_owned());
        });
    }
}

#[test]
fn opa_03_requires_pkce_s256() {
    assert_denied("OPA-03", |b| {
        b.apps.get_mut(COMMERCE).unwrap().oidc.pkce_required = false;
    });
    assert_denied("OPA-03", |b| {
        b.apps.get_mut(COMMERCE).unwrap().oidc.pkce_method = PkceMethod::Plain;
    });
}

#[test]
fn opa_04_requires_prevent_email_merge() {
    for realm in ["admin", "ecosystem"] {
        assert_denied("OPA-04", |b| {
            b.realms.get_mut(realm).unwrap().prevent_email_merge = false;
        });
    }
}

#[test]
fn opa_05_limits_access_ttl_and_requires_refresh_rotation() {
    for ttl in [901, 3600, 0] {
        assert_denied("OPA-05", |b| {
            b.apps.get_mut(COMMERCE).unwrap().oidc.access_token_ttl_sec = ttl;
        });
    }
    assert_passes(examples(), |b| {
        b.apps.get_mut(COMMERCE).unwrap().oidc.access_token_ttl_sec = 900;
    });
    assert_denied("OPA-05", |b| {
        b.apps
            .get_mut(COMMERCE)
            .unwrap()
            .oidc
            .refresh_token_rotation = false;
    });
}

#[test]
fn opa_06_keeps_admin_realm_hardened() {
    assert_denied("OPA-06", |b| {
        b.realms.get_mut("admin").unwrap().mfa_policy = MfaPolicy::OptionalStepUp;
    });
    assert_denied("OPA-06", |b| {
        b.realms.get_mut("admin").unwrap().allow_self_recovery = true;
    });
    assert_denied("OPA-06", |b| {
        b.realms.get_mut("admin").unwrap().impersonation_max_sec = 901;
    });
    // The same settings are allowed outside the admin realm.
    assert_passes(examples(), |b| {
        b.realms.get_mut("ecosystem").unwrap().impersonation_max_sec = 3600;
    });
}

#[test]
fn opa_07_keeps_token_exchange_targets_inside_the_realm() {
    for aud in ["*", "api:*", "api:admin-console", "api:not-declared"] {
        assert_denied_in(examples_with_admin_app(), "OPA-07", |b| {
            let exchange = &mut b.apps.get_mut(COMMERCE).unwrap().oidc.token_exchange;
            exchange.allowed_target_audiences.insert(aud.to_owned());
        });
    }
    // A disabled exchange with a bad allow-list is still a latent misconfiguration.
    assert_denied("OPA-07", |b| {
        let exchange = &mut b.apps.get_mut(COMMERCE).unwrap().oidc.token_exchange;
        exchange.enabled = false;
        exchange.allowed_target_audiences = set(&["*"]);
    });
}

#[test]
fn opa_08_requires_nhi_owner_and_bounded_expiry() {
    assert_denied("OPA-08", |b| b.nhi.get_mut(AGENT).unwrap().owner_sub = None);
    assert_denied("OPA-08", |b| {
        b.nhi.get_mut(AGENT).unwrap().owner_sub = Some("  ".to_owned());
    });
    assert_denied("OPA-08", |b| {
        b.nhi.get_mut(AGENT).unwrap().expires_at = None;
    });
    let at = |epoch: i64| Some(time::OffsetDateTime::from_unix_timestamp(epoch).unwrap());
    assert_denied("OPA-08", |b| {
        b.nhi.get_mut(AGENT).unwrap().expires_at = at(NOW + 365 * DAY + 1);
    });
    assert_passes(examples(), |b| {
        b.nhi.get_mut(AGENT).unwrap().expires_at = at(NOW + 365 * DAY);
    });
    // Already expired (or expiring this very second) is as bad as never expiring.
    for expired in [NOW, NOW - 1, NOW - 400 * DAY] {
        assert_denied("OPA-08", |b| {
            b.nhi.get_mut(AGENT).unwrap().expires_at = at(expired);
        });
    }
    assert_passes(examples(), |b| {
        b.nhi.get_mut(AGENT).unwrap().expires_at = at(NOW + 1);
    });

    // The verdict depends only on the injected clock.
    let evaluator = PolicyEvaluator::new().unwrap();
    let report = evaluator.evaluate(&examples(), NOW - 365 * DAY).unwrap();
    assert_eq!(rule_ids(&report), BTreeSet::from(["OPA-08"]));
}

#[test]
fn opa_09_keeps_privileged_scopes_away_from_ai_agents() {
    for scope in [
        "admin:users:write",
        "admin:*",
        "payout:execute",
        "delete:orders",
        "admin",
        "*",
        // Case and whitespace variants of the forbidden roots.
        "Admin:users:write",
        "PAYOUT:execute",
        "Delete:orders",
        " admin:users",
        "payout:execute ",
        "\tdelete:orders",
        "admin :users",
        " * ",
        // Whitespace is never valid in a scope, whatever the root.
        "commerce:orders read",
        "commerce: orders",
        " commerce:orders:write",
        "",
    ] {
        assert_denied("OPA-09", |b| {
            b.nhi
                .get_mut(AGENT)
                .unwrap()
                .allowed_scopes
                .insert(scope.to_owned());
        });
    }
    // The rule is about AI agents; other NHI kinds are governed by their own scope grants.
    assert_passes(examples(), |b| {
        let nhi = b.nhi.get_mut(AGENT).unwrap();
        nhi.kind = NhiKind::M2mClient;
        nhi.allowed_scopes.insert("payout:execute".to_owned());
    });
}

#[test]
fn opa_10_requires_pairwise_sub_and_consent_for_untrusted_apps() {
    assert_denied("OPA-10", |b| {
        b.apps.get_mut(GLOBAL_TOOL).unwrap().oidc.pairwise_sector = None;
    });
    assert_denied("OPA-10", |b| {
        b.apps.get_mut(GLOBAL_TOOL).unwrap().oidc.pairwise_sector = Some(String::new());
    });
    assert_denied("OPA-10", |b| {
        b.apps.get_mut(GLOBAL_TOOL).unwrap().oidc.consent_required = false;
    });
    assert_denied("OPA-10", |b| {
        b.apps.get_mut(COMMERCE).unwrap().tier = AppTier::ThirdPartyUntrusted;
    });
}

#[test]
fn opa_11_requires_eu_age_gate_gdpr_terms_and_sms_cap() {
    fn eu(b: &mut ConfigBundle) -> &mut sso_policy::model::VerificationRequirement {
        let app = b.apps.get_mut(GLOBAL_TOOL).unwrap();
        app.verification_requirements.get_mut("EU").unwrap()
    }
    assert_denied("OPA-11", |b| eu(b).min_age = None);
    assert_denied("OPA-11", |b| eu(b).gdpr_terms_version = None);
    assert_denied("OPA-11", |b| {
        b.apps
            .get_mut(GLOBAL_TOOL)
            .unwrap()
            .verification_requirements
            .remove("EU");
    });
    assert_denied("OPA-11", |b| {
        b.apps
            .get_mut(COMMERCE)
            .unwrap()
            .region_policy
            .supported_regions
            .insert("EU".to_owned());
    });
    assert_denied("OPA-11", |b| {
        b.realms.get_mut("ecosystem").unwrap().sms_daily_cap = 0;
    });
}

#[test]
fn opa_12_requires_sunset_date_for_inbound_api_keys() {
    assert_denied("OPA-12", |b| {
        b.apps
            .get_mut(LEGACY_BRIDGE)
            .unwrap()
            .legacy_migration
            .sunset_date = None;
    });
    assert_denied("OPA-12", |b| {
        b.apps
            .get_mut(COMMERCE)
            .unwrap()
            .legacy_migration
            .allow_inbound_api_key = true;
    });
}

/// SEC-09 as written: `redirect_uri: "*"`, `pkce: false`, `email_merge: true`, `ttl: 3600`.
#[test]
fn sec_09_unsafe_yaml_is_denied() {
    let root = scratch_copy("sec-09");
    replace_in(
        &root.join("realms/ecosystem.yaml"),
        "prevent_email_merge: true",
        "prevent_email_merge: false",
    );
    let app = root.join("apps/miniapp-commerce.yaml");
    replace_in(
        &app,
        "https://commerce.example.com/auth/callback\"]",
        "*\"]",
    );
    replace_in(&app, "pkce_required: true", "pkce_required: false");
    replace_in(
        &app,
        "access_token_ttl_sec: 300",
        "access_token_ttl_sec: 3600",
    );

    let report = evaluate(&ConfigBundle::load_dir(&root).unwrap());
    assert!(!report.is_pass());
    assert_eq!(
        rule_ids(&report),
        BTreeSet::from(["OPA-02", "OPA-03", "OPA-04", "OPA-05"])
    );
    let commerce: Vec<_> = report
        .violations
        .iter()
        .filter(|v| v.resource == "apps/miniapp-commerce")
        .collect();
    assert_eq!(commerce.len(), 3);
}

#[test]
fn extension_policies_add_violations_but_cannot_relax_builtin_rules() {
    let mut evaluator = PolicyEvaluator::new().unwrap();
    evaluator
        .add_policy(
            "session.rego",
            r#"package rustsso.extensions.session
               import rego.v1
               deny contains {"rule": "ORG-01", "resource": sprintf("realms/%s", [id]), "message": "idle too long"} if {
                   some id, realm in input.realms
                   realm.session_idle_sec > 900
               }"#,
        )
        .unwrap();
    let report = evaluator.evaluate(&examples(), NOW).unwrap();
    assert_eq!(rule_ids(&report), BTreeSet::from(["ORG-01"]));
    assert_eq!(report.violations[0].resource, "realms/ecosystem");

    // Redefining a built-in helper, a foreign package, or a missing `deny` is rejected ...
    for rego in [
        "package rustsso.guardrails\nimport rego.v1\naccess_ttl_ok(oidc) if true",
        "package other\nimport rego.v1\ndeny contains x if { some x in [] }",
        "package rustsso.extensions.empty\nimport rego.v1\nallow if true",
        "package rustsso.extensions.shape\nimport rego.v1\ndeny contains \"oops\" if true",
        "package rustsso.extensions.broken\ndeny {",
    ] {
        assert!(
            matches!(
                evaluator.add_policy("bad.rego", rego),
                Err(Error::Policy { .. })
            ),
            "{rego}"
        );
    }
    // ... and leaves the evaluator as it was.
    let mut bundle = examples();
    bundle
        .apps
        .get_mut(COMMERCE)
        .unwrap()
        .oidc
        .access_token_ttl_sec = 3600;
    let report = evaluator.evaluate(&bundle, NOW).unwrap();
    assert_eq!(rule_ids(&report), BTreeSet::from(["OPA-05", "ORG-01"]));
}

#[test]
fn extension_policy_loads_from_file() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("extension-file");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("always.rego");
    fs::write(
        &path,
        "package rustsso.extensions.always\nimport rego.v1\n\
         deny contains {\"rule\": \"ORG-02\", \"resource\": \"bundle\", \"message\": \"frozen\"} if true\n",
    )
    .unwrap();
    let mut evaluator = PolicyEvaluator::new().unwrap();
    evaluator.add_policy_file(&path).unwrap();
    assert_eq!(
        rule_ids(&evaluator.evaluate(&examples(), NOW).unwrap()),
        BTreeSet::from(["ORG-02"])
    );
    assert!(matches!(
        evaluator.add_policy_file(dir.join("missing.rego")),
        Err(Error::Io { .. })
    ));
}

#[test]
fn evaluate_refuses_an_inconsistent_bundle() {
    let mut bundle = examples();
    bundle.realms.remove("ecosystem");
    let result = PolicyEvaluator::new().unwrap().evaluate(&bundle, NOW);
    assert!(matches!(result, Err(Error::UnknownRealm { .. })));
}

fn scratch_copy(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    if root.exists() {
        fs::remove_dir_all(&root).unwrap();
    }
    for kind in ["realms", "apps", "partners", "nhi"] {
        fs::create_dir_all(root.join(kind)).unwrap();
        for entry in fs::read_dir(examples_dir().join(kind)).unwrap() {
            let path = entry.unwrap().path();
            fs::copy(&path, root.join(kind).join(path.file_name().unwrap())).unwrap();
        }
    }
    root
}

fn replace_in(path: &Path, from: &str, to: &str) {
    let text = fs::read_to_string(path).unwrap();
    assert!(
        text.contains(from),
        "{} does not contain {from:?}",
        path.display()
    );
    fs::write(path, text.replace(from, to)).unwrap();
}

/// SEC-09: `check` / `plan` never hand back a bundle or plan for a denied configuration.
#[test]
fn check_dir_and_plan_checked_fail_closed() {
    let evaluator = PolicyEvaluator::new().unwrap();

    let bundle = check_dir(examples_dir(), &evaluator, NOW).unwrap();
    assert_eq!(bundle, examples());
    let plan = plan_checked(&BTreeMap::new(), &bundle, &evaluator, NOW).unwrap();
    assert_eq!(plan.changes.len(), 7);
    assert_eq!(plan, sso_policy::plan(&BTreeMap::new(), &bundle).unwrap());

    let root = scratch_copy("check-dir");
    let app = root.join("apps/miniapp-commerce.yaml");
    replace_in(
        &app,
        "https://commerce.example.com/auth/callback\"]",
        "*\"]",
    );
    replace_in(&app, "pkce_required: true", "pkce_required: false");
    let Err(Error::PolicyViolations { violations }) = check_dir(&root, &evaluator, NOW) else {
        panic!("a denied config root must not pass check_dir");
    };
    let ids: BTreeSet<&str> = violations.iter().map(|v| v.rule_id.as_str()).collect();
    assert_eq!(ids, BTreeSet::from(["OPA-02", "OPA-03"]));

    let mut denied = examples();
    denied
        .apps
        .get_mut(COMMERCE)
        .unwrap()
        .oidc
        .access_token_ttl_sec = 3600;
    denied
        .realms
        .get_mut("ecosystem")
        .unwrap()
        .prevent_email_merge = false;
    // The raw comparison still works; the gated one refuses, for a fresh apply and for drift.
    assert!(sso_policy::plan(&BTreeMap::new(), &denied).is_ok());
    for applied in [BTreeMap::new(), examples().fingerprints().unwrap()] {
        let err = plan_checked(&applied, &denied, &evaluator, NOW).unwrap_err();
        assert!(matches!(&err, Error::PolicyViolations { violations } if violations.len() == 2));
        assert_eq!(
            err.to_string(),
            "policy check failed: OPA-04, OPA-05 (2 violations)"
        );
    }
    // An expired NHI turns a previously approved config into a denied one.
    let later = NOW + 400 * DAY;
    assert!(matches!(
        plan_checked(&BTreeMap::new(), &examples(), &evaluator, later),
        Err(Error::PolicyViolations { .. })
    ));
    // Errors other than violations are not a pass either.
    assert!(matches!(
        check_dir(root.join("missing"), &evaluator, NOW),
        Err(Error::Io { .. })
    ));
}
