//! `REQ-03`: the reference configuration passes every guardrail, and each guardrail refuses
//! the configuration it exists for.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use sso_policy::model::{AppTier, MfaPolicy, PkceMethod};
use sso_policy::{ConfigBundle, Error, PolicyEvaluator, check_dir, plan_checked};
use time::OffsetDateTime;

use super::fixture::Fixture;
use super::private_dir::PrivateDir;
use super::{Failed, Probe, Step};

const COMMERCE: &str = "miniapp-commerce";
const LEGACY_BRIDGE: &str = "miniapp-legacy-bridge";
const AGENT: &str = "agent-triage";

/// One violation per rule, applied to the reference bundle. `None` if the bundle does not
/// have the resource the mutation needs.
type Mutation = fn(&mut ConfigBundle) -> Option<()>;

const VIOLATIONS: [(&str, Mutation, &str); 12] = [
    (
        "OPA-01",
        |b| {
            "admin".clone_into(&mut b.apps.get_mut(LEGACY_BRIDGE)?.realm);
            b.apps
                .get_mut(LEGACY_BRIDGE)?
                .auth_methods
                .insert("google".to_owned());
            Some(())
        },
        "OPA-01 refuses social login in the admin realm",
    ),
    (
        "OPA-02",
        |b| {
            b.apps
                .get_mut(COMMERCE)?
                .oidc
                .redirect_uris
                .insert("*".to_owned());
            Some(())
        },
        "OPA-02 refuses a wildcard redirect URI",
    ),
    (
        "OPA-03",
        |b| {
            b.apps.get_mut(COMMERCE)?.oidc.pkce_method = PkceMethod::Plain;
            Some(())
        },
        "OPA-03 refuses PKCE other than S256",
    ),
    (
        "OPA-04",
        |b| {
            b.realms.get_mut("ecosystem")?.prevent_email_merge = false;
            Some(())
        },
        "OPA-04 refuses account merge by e-mail",
    ),
    (
        "OPA-05",
        |b| {
            b.apps.get_mut(COMMERCE)?.oidc.access_token_ttl_sec = 3600;
            Some(())
        },
        "OPA-05 refuses an access token lifetime over 15 minutes",
    ),
    (
        "OPA-06",
        |b| {
            b.realms.get_mut("admin")?.mfa_policy = MfaPolicy::OptionalStepUp;
            Some(())
        },
        "OPA-06 refuses optional MFA in the admin realm",
    ),
    (
        "OPA-07",
        |b| {
            let exchange = &mut b.apps.get_mut(COMMERCE)?.oidc.token_exchange;
            exchange
                .allowed_target_audiences
                .insert("api:not-declared".to_owned());
            Some(())
        },
        "OPA-07 refuses a token exchange target outside the realm's apps",
    ),
    (
        "OPA-08",
        |b| {
            b.nhi.get_mut(AGENT)?.owner_sub = None;
            Some(())
        },
        "OPA-08 refuses a machine identity without an owner",
    ),
    (
        "OPA-09",
        |b| {
            b.nhi
                .get_mut(AGENT)?
                .allowed_scopes
                .insert("payout:execute".to_owned());
            Some(())
        },
        "OPA-09 refuses a privileged scope for an AI agent",
    ),
    (
        "OPA-10",
        |b| {
            b.apps.get_mut(COMMERCE)?.tier = AppTier::ThirdPartyUntrusted;
            Some(())
        },
        "OPA-10 refuses an untrusted app without pairwise subjects and consent",
    ),
    (
        "OPA-11",
        |b| {
            b.realms.get_mut("ecosystem")?.sms_daily_cap = 0;
            Some(())
        },
        "OPA-11 refuses SMS sign-in without a daily cap",
    ),
    (
        "OPA-12",
        |b| {
            b.apps.get_mut(LEGACY_BRIDGE)?.legacy_migration.sunset_date = None;
            Some(())
        },
        "OPA-12 refuses inbound API keys without a sunset date",
    ),
];

/// A copy of the reference configuration with the `SEC-09` edits: a wildcard redirect URI,
/// PKCE off, account merge by e-mail on, one-hour access tokens.
///
/// The copy holds configuration documents only and lives in `scratch`, so it is gone when
/// `scratch` is dropped, whether or not the edits could be made.
fn unsafe_copy(scratch: &PrivateDir, reference: &Path) -> std::io::Result<PathBuf> {
    let root = scratch.copy_config(reference, "unsafe")?;
    let edit = |file: &str, edits: &[(&str, &str)]| -> std::io::Result<()> {
        let path = root.join(file);
        let mut content = fs::read_to_string(&path)?;
        for (from, to) in edits {
            if !content.contains(from) {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            content = content.replace(from, to);
        }
        fs::write(path, content)
    };
    edit(
        "realms/ecosystem.yaml",
        &[("prevent_email_merge: true", "prevent_email_merge: false")],
    )?;
    edit(
        "apps/miniapp-commerce.yaml",
        &[
            ("https://commerce.example.com/auth/callback\"]", "*\"]"),
            ("pkce_required: true", "pkce_required: false"),
            ("access_token_ttl_sec: 300", "access_token_ttl_sec: 3600"),
        ],
    )?;
    Ok(root)
}

pub(super) fn req_03(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let evaluator = PolicyEvaluator::new().step("the built-in policy compiles")?;

    let checked = check_dir(&fx.config_dir, &evaluator, now);
    probe.ensure(
        checked.is_ok(),
        "the reference configuration passes OPA-01..OPA-12",
    )?;
    let reference = checked.step("the reference configuration loads")?;
    let planned = plan_checked(&BTreeMap::default(), &reference, &evaluator, now);
    probe.ensure(
        planned.is_ok_and(|plan| !plan.is_empty()),
        "the reference configuration can be planned",
    )?;

    // Each rule, alone, denies the one change made against it.
    for (rule, mutate, check) in VIOLATIONS {
        let mut bundle = reference.clone();
        mutate(&mut bundle).step("the reference configuration has the expected resources")?;
        let report = evaluator
            .evaluate(&bundle, now)
            .step("the policy evaluates")?;
        let denied_by: BTreeSet<&str> = report
            .violations
            .iter()
            .map(|violation| violation.rule_id.as_str())
            .collect();
        probe.ensure(!report.is_pass() && denied_by.contains(rule), check)?;
        // Fail-closed: a denied bundle yields no plan.
        if !matches!(
            plan_checked(&BTreeMap::default(), &bundle, &evaluator, now),
            Err(Error::PolicyViolations { .. })
        ) {
            return Err(Failed("a denied configuration yields no plan"));
        }
    }
    probe.ensure(true, "a denied configuration yields no plan")?;

    // SEC-09, from YAML on disk as an operator would write it.
    let scratch = PrivateDir::create().step("a private scratch directory is created")?;
    let root = unsafe_copy(&scratch, &fx.config_dir)
        .step("a scratch copy of the configuration is made")?;
    let refused = check_dir(&root, &evaluator, now);
    drop(scratch);
    let rules: BTreeSet<String> = match refused {
        Err(Error::PolicyViolations { violations }) => {
            violations.into_iter().map(|v| v.rule_id).collect()
        }
        _ => BTreeSet::new(),
    };
    probe.ensure(
        ["OPA-02", "OPA-03", "OPA-04", "OPA-05"]
            .iter()
            .all(|rule| rules.contains(*rule)),
        "unsafe YAML (wildcard redirect, no PKCE, e-mail merge, one-hour tokens) is refused",
    )?;

    // A directory that is not a configuration is an error, never an empty pass.
    probe.ensure(
        check_dir(fx.config_dir.join("does-not-exist"), &evaluator, now).is_err(),
        "a missing configuration directory is a failure and not an empty pass",
    )
}
