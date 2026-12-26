//! Loader, `config_sha256` determinism, plan/diff and schema export.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use sso_policy::{ChangeAction, ConfigBundle, Error, ResourceKey, ResourceKind, diff, plan};

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config")
}

fn examples() -> ConfigBundle {
    ConfigBundle::load_dir(examples_dir()).unwrap()
}

/// A fresh config root under the test tmpdir holding the given `(relative path, yaml)` files.
fn config_root(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    if root.exists() {
        fs::remove_dir_all(&root).unwrap();
    }
    fs::create_dir_all(&root).unwrap();
    for (path, text) in files {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    root
}

const REALM: &str = "\
schema_version: 1
realm_id: ecosystem
kind: ecosystem
mfa_policy: optional_step_up
session_idle_sec: 1800
prevent_email_merge: true
";

const NHI: &str = "\
schema_version: 1
nhi_id: batch
realm: ecosystem
kind: m2m_client
name: Nightly batch
owner_sub: 0193b6f0-7c1e-7a52-9d3b-2f4c8e6a1b05
allowed_scopes: [\"a:read\", \"b:read\"]
allowed_audiences: [\"api:x\"]
expires_at: 2027-06-30T00:00:00Z
";

/// Same meaning as [`NHI`]: comments, key order, list order, quoting and an explicit default.
const NHI_REWRITTEN: &str = "\
# rewritten by hand
expires_at: \"2027-06-30T00:00:00Z\"
allowed_audiences:
  - api:x
allowed_scopes: ['b:read', 'a:read']
trust_issuer: null
owner_sub: \"0193b6f0-7c1e-7a52-9d3b-2f4c8e6a1b05\"
name: Nightly batch
kind: m2m_client
realm: ecosystem
nhi_id: batch
schema_version: 1
";

#[test]
fn config_sha256_is_deterministic_and_ignores_formatting() {
    let (a, b) = (examples(), examples());
    assert_eq!(a.fingerprints().unwrap(), b.fingerprints().unwrap());
    assert_eq!(a.config_sha256().unwrap(), b.config_sha256().unwrap());
    assert_eq!(a.fingerprints().unwrap().len(), 7);
    for sha in a
        .fingerprints()
        .unwrap()
        .values()
        .chain([&a.config_sha256().unwrap()])
    {
        assert_eq!(sha.len(), 64);
        assert!(
            sha.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        );
    }

    let original = config_root(
        "sha-original",
        &[("realms/ecosystem.yaml", REALM), ("nhi/batch.yaml", NHI)],
    );
    let rewritten = config_root(
        "sha-rewritten",
        &[
            ("realms/ecosystem.yaml", REALM),
            ("nhi/batch.yml", NHI_REWRITTEN),
        ],
    );
    let original = ConfigBundle::load_dir(original).unwrap();
    let rewritten = ConfigBundle::load_dir(rewritten).unwrap();
    assert_eq!(
        original.config_sha256().unwrap(),
        rewritten.config_sha256().unwrap()
    );
    assert!(diff(&original, &rewritten).unwrap().is_empty());
}

#[test]
fn config_sha256_changes_with_content_and_is_scoped_per_resource() {
    let base = examples();
    let mut changed = examples();
    changed
        .apps
        .get_mut("miniapp-commerce")
        .unwrap()
        .oidc
        .access_token_ttl_sec = 301;

    assert_ne!(
        base.config_sha256().unwrap(),
        changed.config_sha256().unwrap()
    );
    let (before, after) = (
        base.fingerprints().unwrap(),
        changed.fingerprints().unwrap(),
    );
    let differing: Vec<_> = before
        .iter()
        .filter(|(key, sha)| after[*key] != **sha)
        .map(|(k, _)| k)
        .collect();
    assert_eq!(
        differing,
        [&ResourceKey::new(ResourceKind::App, "miniapp-commerce")]
    );
}

#[test]
fn diff_reports_create_update_delete_in_resource_order() {
    let current = examples();
    assert!(diff(&current, &current).unwrap().is_empty());

    let mut desired = examples();
    desired
        .apps
        .get_mut("miniapp-commerce")
        .unwrap()
        .oidc
        .access_token_ttl_sec = 600;
    desired.nhi.clear();
    let mut realm = desired.realms["ecosystem"].clone();
    realm.realm_id = "sandbox".to_owned();
    desired.realms.insert("sandbox".to_owned(), realm);

    let result = diff(&current, &desired).unwrap();
    assert_eq!(result.config_sha256, desired.config_sha256().unwrap());
    let summary: Vec<_> = result
        .changes
        .iter()
        .map(|c| (c.resource.to_string(), c.action))
        .collect();
    assert_eq!(
        summary,
        [
            ("realms/sandbox".to_owned(), ChangeAction::Create),
            ("apps/miniapp-commerce".to_owned(), ChangeAction::Update),
            ("nhi/agent-triage".to_owned(), ChangeAction::Delete),
        ]
    );
    let update = &result.changes[1];
    assert_ne!(update.before_sha256, update.after_sha256);
    assert!(result.changes[0].before_sha256.is_none() && result.changes[2].after_sha256.is_none());
    // The reverse direction mirrors it.
    let reverse: Vec<_> = diff(&desired, &current)
        .unwrap()
        .changes
        .iter()
        .map(|c| c.action)
        .collect();
    assert_eq!(
        reverse,
        [
            ChangeAction::Delete,
            ChangeAction::Update,
            ChangeAction::Create
        ]
    );
}

#[test]
fn plan_compares_applied_fingerprints_with_the_desired_bundle() {
    let desired = examples();
    let fresh = plan(&BTreeMap::new(), &desired).unwrap();
    assert_eq!(fresh.changes.len(), 7);
    assert!(
        fresh
            .changes
            .iter()
            .all(|c| c.action == ChangeAction::Create)
    );

    let mut applied = desired.fingerprints().unwrap();
    assert!(plan(&applied, &desired).unwrap().is_empty());

    // Drift: someone changed a row out of band.
    applied.insert(
        ResourceKey::new(ResourceKind::Realm, "admin"),
        "0".repeat(64),
    );
    let drift = plan(&applied, &desired).unwrap();
    assert_eq!(drift.changes.len(), 1);
    assert_eq!(drift.changes[0].resource.to_string(), "realms/admin");
    assert_eq!(drift.changes[0].action, ChangeAction::Update);
}

#[test]
fn loader_fails_closed_on_malformed_input() {
    let load =
        |name: &str, files: &[(&str, &str)]| ConfigBundle::load_dir(config_root(name, files));

    let missing = Path::new(env!("CARGO_TARGET_TMPDIR")).join("no-such-config-root");
    assert!(matches!(
        ConfigBundle::load_dir(missing),
        Err(Error::Io { .. })
    ));

    let typo = REALM.replace("prevent_email_merge", "prevent_email_merge_typo");
    assert!(matches!(
        load("bad-typo", &[("realms/ecosystem.yaml", &typo)]),
        Err(Error::Parse { .. })
    ));

    let version = REALM.replace("schema_version: 1", "schema_version: 2");
    assert!(matches!(
        load("bad-version", &[("realms/ecosystem.yaml", &version)]),
        Err(Error::UnsupportedSchemaVersion { found: 2, .. })
    ));

    assert!(matches!(
        load("bad-name", &[("realms/other.yaml", REALM)]),
        Err(Error::FileNameMismatch { .. })
    ));
    assert!(matches!(
        load(
            "bad-duplicate",
            &[
                ("realms/ecosystem.yaml", REALM),
                ("realms/ecosystem.yml", REALM)
            ]
        ),
        Err(Error::Duplicate { .. })
    ));
    assert!(matches!(
        load("bad-realm", &[("nhi/batch.yaml", NHI)]),
        Err(Error::UnknownRealm { .. })
    ));

    let bad_date = NHI.replace("2027-06-30T00:00:00Z", "next year");
    assert!(matches!(
        load(
            "bad-date",
            &[
                ("realms/ecosystem.yaml", REALM),
                ("nhi/batch.yaml", &bad_date)
            ]
        ),
        Err(Error::Parse { .. })
    ));
}

#[test]
fn us_support_requires_an_age_floor_and_a_terms_version() {
    let mut bundle = examples();
    let app = "miniapp-global-tool";
    for (age, version) in [
        (None, Some("us-3")),
        (Some(0), Some("us-3")),
        (Some(13), None),
        (Some(13), Some("")),
        (Some(13), Some("  ")),
    ] {
        let rules = &mut bundle.apps.get_mut(app).unwrap().verification_requirements;
        let profile = rules.get_mut("US").unwrap();
        profile.min_age = age;
        profile.terms_version = version.map(str::to_owned);
        assert!(matches!(
            bundle.validate(),
            Err(Error::InvalidUsProfile { .. })
        ));
    }
    bundle
        .apps
        .get_mut(app)
        .unwrap()
        .verification_requirements
        .remove("US");
    assert!(matches!(
        bundle.validate(),
        Err(Error::InvalidUsProfile { .. })
    ));
}

#[test]
fn validate_rejects_duplicate_audiences() {
    let mut bundle = examples();
    bundle
        .apps
        .get_mut("miniapp-commerce")
        .unwrap()
        .oidc
        .audience = "api:miniapp-global-tool".to_owned();
    assert!(matches!(
        bundle.validate(),
        Err(Error::DuplicateAudience { .. })
    ));
}

#[test]
fn export_schemas_covers_every_document_kind() {
    let schemas = sso_policy::export_schemas();
    assert_eq!(
        schemas.keys().copied().collect::<Vec<_>>(),
        ["apps", "nhi", "partners", "realms"]
    );
    for (kind, schema) in &schemas {
        assert_eq!(schema["type"], "object", "{kind}");
        assert_eq!(schema["additionalProperties"], false, "{kind}");
        assert!(
            schema["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f == "schema_version"),
            "{kind}"
        );
    }
    let app = &schemas["apps"];
    assert!(app["properties"]["oidc"].is_object());
    assert!(app["$defs"]["VerificationRequirement"]["properties"]["terms_version"].is_object());
    let oidc = &app["$defs"]["OidcConfig"];
    assert!(
        oidc["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "pkce_required")
    );
    assert_eq!(
        app["$defs"]["PkceMethod"]["enum"],
        serde_json::json!(["S256", "plain"])
    );
    assert_eq!(
        schemas["nhi"]["properties"]["expires_at"]["format"],
        "date-time"
    );
    // NHI owner/expiry stay optional in the schema; OPA-08 is what enforces them.
    assert!(
        !schemas["nhi"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "owner_sub")
    );
}
