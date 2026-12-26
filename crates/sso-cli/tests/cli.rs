//! The `rustsso` binary: `check` exit codes (`SEC-09`) and what the break-glass commands
//! accept and print (`SEC-24`). The recovery itself is in `live_pg_break_glass.rs`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::Ed25519KeyPair;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use uuid::Uuid;

const SUBJECT: &str = "0193b6f0-7c1e-7a52-9d3b-2f4c8e6a1b05";
const INCIDENT: &str = "INC-2026-0001";
const REGISTRY: &str = "/etc/rustsso/break-glass/custodians.json";

fn rustsso(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustsso"))
        .args(args)
        .env_remove("DATABASE_URL")
        .output()
        .expect("run rustsso")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config")
}

fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rustsso-cli-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

// SEC-09: the CLI is the gate a pipeline runs, so its exit code is the verdict.
#[test]
fn check_exits_zero_only_for_a_compliant_configuration() {
    let passed = rustsso(&["check", text(&examples_dir())]);
    assert_eq!(passed.status.code(), Some(0), "{}", stderr(&passed));
    assert!(stdout(&passed).contains("check passed"));

    let violating = scratch().join("config");
    copy_tree(&examples_dir(), &violating);
    let app = violating.join("apps/miniapp-commerce.yaml");
    let yaml = fs::read_to_string(&app).unwrap();
    fs::write(
        &app,
        yaml.replace("pkce_required: true", "pkce_required: false"),
    )
    .unwrap();
    let denied = rustsso(&["check", text(&violating)]);
    assert_eq!(denied.status.code(), Some(1), "{}", stderr(&denied));
    let report = stderr(&denied);
    assert!(
        report.contains("OPA-") && report.contains("apps/miniapp-commerce"),
        "{report}"
    );
    assert!(!stdout(&denied).contains("check passed"));

    // Anything that cannot be checked is a failure, never a pass.
    let misspelled = scratch().join("config");
    copy_tree(&examples_dir(), &misspelled);
    let app = misspelled.join("apps/miniapp-commerce.yaml");
    fs::write(&app, yaml.replace("pkce_required", "pkce_requried")).unwrap();
    let empty = scratch();
    for (dir, what) in [
        (misspelled, "an unknown key"),
        (empty.join("missing"), "a missing directory"),
    ] {
        let failed = rustsso(&["check", text(&dir)]);
        assert_eq!(failed.status.code(), Some(2), "{what}: {}", stderr(&failed));
        assert!(!stdout(&failed).contains("check passed"), "{what}");
    }
    assert_ne!(rustsso(&["check"]).status.code(), Some(0));
}

#[test]
fn check_applies_extension_policies() {
    let dir = scratch();
    let policy = dir.join("no_sms.rego");
    fs::write(
        &policy,
        "package rustsso.extensions.no_sms\n\n\
         deny contains {\"rule\": \"EXT-01\", \"resource\": sprintf(\"apps/%s\", [id]), \
         \"message\": \"sms_otp is not allowed\"} if {\n\
         \tsome id, app in input.apps\n\t\"sms_otp\" in app.auth_methods\n}\n",
    )
    .unwrap();
    let denied = rustsso(&["check", text(&examples_dir()), "--policy", text(&policy)]);
    assert_eq!(denied.status.code(), Some(1), "{}", stderr(&denied));
    assert!(stderr(&denied).contains("EXT-01"));
    let missing = dir.join("missing.rego");
    let failed = rustsso(&["check", text(&examples_dir()), "--policy", text(&missing)]);
    assert_eq!(failed.status.code(), Some(2));
}

struct Custodian {
    id: &'static str,
    key_file: PathBuf,
    private_b64: String,
    public_b64: String,
}

/// Three custodian key files, and a well-formed 2-of-3 registry naming them that the
/// deployment knows nothing about.
fn custodians(dir: &Path) -> (Vec<Custodian>, PathBuf) {
    let mut custodians = Vec::new();
    let mut entries = Vec::new();
    for id in ["alice", "bob", "carol"] {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key_file = dir.join(format!("{id}.pk8"));
        fs::write(&key_file, pkcs8.as_ref()).unwrap();
        let printed = rustsso(&["break-glass", "public-key", "--key-file", text(&key_file)]);
        assert_eq!(printed.status.code(), Some(0), "{}", stderr(&printed));
        let public_b64 = stdout(&printed).trim().to_owned();
        entries.push(json!({ "key_id": id, "public_key": public_b64 }));
        custodians.push(Custodian {
            id,
            key_file,
            private_b64: STANDARD.encode(pkcs8.as_ref()),
            public_b64,
        });
    }
    let own_registry = dir.join("custodians.json");
    let file = json!({
        "version": 1,
        "realms": { "admin": { "threshold": 2, "custodians": entries } },
    });
    fs::write(&own_registry, file.to_string()).unwrap();
    (custodians, own_registry)
}

fn challenge(dir: &Path) -> PathBuf {
    let created = rustsso(&[
        "break-glass",
        "challenge",
        "--realm",
        "admin",
        "--subject",
        SUBJECT,
        "--incident-ref",
        INCIDENT,
    ]);
    assert_eq!(created.status.code(), Some(0), "{}", stderr(&created));
    let path = dir.join("challenge.json");
    fs::write(&path, &created.stdout).unwrap();
    path
}

fn sign_output(challenge: &Path, custodian: &Custodian, as_id: &str, out: &Path) -> Output {
    rustsso(&[
        "break-glass",
        "sign",
        "--challenge",
        text(challenge),
        "--key-id",
        as_id,
        "--key-file",
        text(&custodian.key_file),
        "--out",
        text(out),
    ])
}

/// Signs into `<dir>/<id>.sig`, which the command itself creates.
fn sign(dir: &Path, challenge: &Path, custodian: &Custodian) -> (PathBuf, Output) {
    let path = dir.join(format!("{}.sig", custodian.id));
    let signed = sign_output(challenge, custodian, custodian.id, &path);
    assert_eq!(signed.status.code(), Some(0), "{}", stderr(&signed));
    (path, signed)
}

fn invoke_args<'a>(challenge: &'a Path, signatures: &[&'a Path]) -> Vec<&'a str> {
    let mut args = vec![
        "break-glass",
        "invoke",
        "--challenge",
        text(challenge),
        "--incident-ref",
        INCIDENT,
    ];
    for signature in signatures {
        args.extend(["--signature", text(signature)]);
    }
    args
}

fn assert_refused(output: &Output, what: &str) {
    assert_eq!(output.status.code(), Some(1), "{what}: {}", stderr(output));
    assert!(stderr(output).contains("break-glass refused"), "{what}");
    assert!(
        stdout(output).is_empty(),
        "{what}: a refusal printed a receipt"
    );
}

// SEC-24: whose signatures count is fixed by the deployment. A complete quorum of keys the
// operator generated, with a perfectly well-formed registry naming them, opens nothing, and
// there is no argument or environment variable to point the CLI at that registry.
#[test]
fn break_glass_trusts_only_the_registry_of_the_deployment() {
    let dir = scratch();
    let (custodians, own_registry) = custodians(&dir);
    let challenge_file = challenge(&dir);
    let signatures: Vec<PathBuf> = custodians
        .iter()
        .map(|custodian| sign(&dir, &challenge_file, custodian).0)
        .collect();
    let signature_paths: Vec<&Path> = signatures.iter().map(PathBuf::as_path).collect();
    let quorum = invoke_args(&challenge_file, &signature_paths);

    // The flag that used to name the trust anchors, and anything like it, is a usage error.
    for flag in [
        "--trust-anchors",
        "--registry",
        "--custodians",
        "--custodian-registry",
        "--anchors",
    ] {
        let mut args = quorum.clone();
        args.extend([flag, text(&own_registry)]);
        let output = rustsso(&args);
        assert_eq!(output.status.code(), Some(1), "{flag}: {}", stderr(&output));
        assert!(stdout(&output).is_empty(), "{flag}");
    }

    // With the operator's own registry offered in every other way, and a database to talk to.
    let output = Command::new(env!("CARGO_BIN_EXE_rustsso"))
        .args(&quorum)
        .current_dir(&dir)
        .env(
            "DATABASE_URL",
            "postgres://rustsso:s3cr3t-pw@127.0.0.1:1/none",
        )
        .env("RUSTSSO_TRUST_ANCHORS", &own_registry)
        .env("RUSTSSO_CUSTODIAN_REGISTRY", &own_registry)
        .env("RUSTSSO_CUSTODIAN_REGISTRY_SHA256", "0".repeat(64))
        .env("HOME", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .output()
        .unwrap();
    assert_refused(&output, "keys of the operator's own making");
    let shown = stderr(&output);
    // On a machine that is not a deployment there is no registry at all; on one that is,
    // these keys are not in it. Either way the database is never reached.
    if !Path::new(REGISTRY).exists() {
        assert!(
            shown.contains("custodian registry of this deployment"),
            "{shown}"
        );
    }
    assert!(
        !shown.contains("s3cr3t-pw") && !shown.contains("nothing was changed"),
        "{shown}"
    );
    for custodian in &custodians {
        assert!(!shown.contains(&custodian.private_b64), "{shown}");
        assert!(!shown.contains(&custodian.public_b64), "{shown}");
    }
    assert_refused(&rustsso(&quorum), "without a database");

    // A single signature is not even a usage that gets further.
    assert_refused(
        &rustsso(&invoke_args(&challenge_file, &signature_paths[..1])),
        "one signature",
    );
}

// SEC-24: the reason for an emergency is an incident reference, not prose. Free text is
// refused without being repeated, and nothing the commands print carries a key or a
// signature that was not asked for.
#[test]
#[expect(clippy::too_many_lines, reason = "one setup, many refusals")]
fn break_glass_takes_an_incident_ref_and_prints_no_secrets() {
    let dir = scratch();
    let (custodians, _) = custodians(&dir);
    let alice = &custodians[0];
    let challenge_file = challenge(&dir);
    let challenge: Value = serde_json::from_slice(&fs::read(&challenge_file).unwrap()).unwrap();
    let ttl = challenge["expires_at"].as_i64().unwrap() - challenge["issued_at"].as_i64().unwrap();
    assert!((1..=900).contains(&ttl), "{ttl}");
    assert_eq!(challenge["incident_ref"], INCIDENT);
    assert_eq!(challenge["version"], 2);
    assert!(challenge.get("reason").is_none() && challenge.get("action").is_none());

    let mint = |incident: &str| {
        rustsso(&[
            "break-glass",
            "challenge",
            "--realm",
            "admin",
            "--subject",
            SUBJECT,
            "--incident-ref",
            incident,
        ])
    };
    let free_text = [
        "every admin passkey was lost, db password is hunter2",
        "password=hunter2",
        "INC-2026-0001 see hunter2",
        "INC-2026-0001\nhunter2",
        "hunter2",
        " ",
        "",
    ];
    for incident in free_text {
        let output = mint(incident);
        assert_refused(&output, incident);
        let shown = stderr(&output);
        assert!(shown.contains("invalid incident reference"), "{shown}");
        assert!(!shown.contains("hunter2"), "{shown}");
        // The same text at invoke.
        let signature = dir.join("none.sig");
        let mut args = invoke_args(&challenge_file, &[&signature]);
        args[5] = incident;
        let output = rustsso(&args);
        assert_refused(&output, incident);
        assert!(!stderr(&output).contains("hunter2"));
    }
    // The free-text options are gone; their values are not echoed by the usage error.
    for flag in ["--reason", "--action", "--receipt-ttl-sec"] {
        let output = rustsso(&[
            "break-glass",
            "challenge",
            "--realm",
            "admin",
            "--subject",
            SUBJECT,
            "--incident-ref",
            INCIDENT,
            flag,
            "hunter2",
        ]);
        assert_eq!(output.status.code(), Some(1), "{flag}");
        assert!(stdout(&output).is_empty(), "{flag}");
        assert!(!stderr(&output).contains("hunter2"), "{}", stderr(&output));
    }
    // And the incident reference is not optional.
    let missing = rustsso(&[
        "break-glass",
        "challenge",
        "--realm",
        "admin",
        "--subject",
        SUBJECT,
    ]);
    assert_eq!(missing.status.code(), Some(1));

    // A hand-edited challenge with prose in it is not a challenge, for signing or invoking.
    let mut edited = challenge.clone();
    edited["incident_ref"] = json!("INC-2026-0001 password=hunter2");
    let edited_file = dir.join("edited.json");
    fs::write(&edited_file, edited.to_string()).unwrap();
    let mut legacy = challenge.clone();
    legacy["reason"] = json!("password=hunter2");
    let legacy_file = dir.join("legacy.json");
    fs::write(&legacy_file, legacy.to_string()).unwrap();
    let unwritten = dir.join("refused.sig");
    for file in [&edited_file, &legacy_file] {
        let output = sign_output(file, alice, "alice", &unwritten);
        assert_refused(&output, "an edited challenge");
        assert!(!stderr(&output).contains("hunter2"), "{}", stderr(&output));
    }
    let hostile_id = sign_output(&challenge_file, alice, "password=hunter2", &unwritten);
    assert_refused(&hostile_id, "a key id that is not an identifier");
    assert!(!stderr(&hostile_id).contains("hunter2"));

    // A challenge whose window has passed is not signed.
    let mut expired = challenge.clone();
    expired["issued_at"] = json!(challenge["issued_at"].as_i64().unwrap() - 3600);
    expired["expires_at"] = json!(challenge["expires_at"].as_i64().unwrap() - 3600);
    let expired_file = dir.join("expired.json");
    fs::write(&expired_file, expired.to_string()).unwrap();
    let late = sign_output(&expired_file, alice, "alice", &unwritten);
    assert_refused(&late, "an expired challenge");
    assert!(stderr(&late).contains("the challenge has expired"));
    assert!(!unwritten.exists(), "a refused signing left a file behind");

    // No private key in anything a successful signing prints (the signature itself is the
    // subject of `break_glass_sign_writes_only_to_a_protected_file`).
    let (_, signed) = sign(&dir, &challenge_file, alice);
    for text in [stderr(&signed), stdout(&signed)] {
        for custodian in &custodians {
            assert!(!text.contains(&custodian.private_b64), "{text}");
        }
    }

    // Input files are named by kind, never by path or content.
    let bad_key = dir.join("hunter2-bad.pk8");
    fs::write(&bad_key, "hunter2 is not a key").unwrap();
    let failed = rustsso(&["break-glass", "public-key", "--key-file", text(&bad_key)]);
    assert_refused(&failed, "a file that is not a key");
    assert!(!stderr(&failed).contains("hunter2"), "{}", stderr(&failed));
    let absent = dir.join("hunter2-missing.pk8");
    let failed = rustsso(&["break-glass", "public-key", "--key-file", text(&absent)]);
    assert_refused(&failed, "a missing key file");
    assert!(!stderr(&failed).contains("hunter2"), "{}", stderr(&failed));
}

// SEC-24: a custodian's signature is half of a recovery. `sign` puts it in a new file only
// its owner can read and prints a summary that does not contain it; it does not overwrite,
// follow a link, or fall back to the terminal.
#[cfg(unix)]
#[test]
fn break_glass_sign_writes_only_to_a_protected_file() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = scratch();
    let (custodians, _) = custodians(&dir);
    let alice = &custodians[0];
    let challenge_file = challenge(&dir);
    let challenge: Value = serde_json::from_slice(&fs::read(&challenge_file).unwrap()).unwrap();
    let challenge_id = challenge["challenge_id"].as_str().unwrap();

    // `--out` is not optional: without it nothing is signed and nothing is printed.
    let no_out = rustsso(&[
        "break-glass",
        "sign",
        "--challenge",
        text(&challenge_file),
        "--key-id",
        "alice",
        "--key-file",
        text(&alice.key_file),
    ]);
    assert_eq!(no_out.status.code(), Some(1), "{}", stderr(&no_out));
    assert_eq!(stdout(&no_out), "");
    // Nor is the terminal reachable as a "file": it exists, and existing files are refused.
    let to_stdout = sign_output(&challenge_file, alice, "alice", Path::new("/dev/stdout"));
    assert_refused(&to_stdout, "/dev/stdout");

    let (out, signed) = sign(&dir, &challenge_file, alice);
    let mode = fs::metadata(&out).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600, "{mode:o}");
    let written = fs::read_to_string(&out).unwrap();
    let signature: Value = serde_json::from_str(&written).unwrap();
    assert_eq!(signature["key_id"], "alice");
    let signature_b64 = signature["signature"].as_str().unwrap();
    assert_eq!(STANDARD.decode(signature_b64).unwrap().len(), 64);

    // The summary names the signer, the challenge and the file, and nothing of the signature.
    let printed = stdout(&signed);
    let summary: Value = serde_json::from_str(&printed).unwrap();
    assert_eq!(summary["key_id"], "alice");
    assert_eq!(summary["challenge_id"], challenge_id);
    assert_eq!(summary["written_to"], text(&out));
    assert_eq!(summary["signature"], "[REDACTED]");
    for shown in [printed, stderr(&signed)] {
        assert!(!shown.contains(signature_b64), "{shown}");
        // Not in pieces either: no run of 16 characters of it.
        for start in (0..signature_b64.len() - 16).step_by(4) {
            assert!(
                !shown.contains(&signature_b64[start..start + 16]),
                "{shown}"
            );
        }
    }

    // An existing file is not overwritten, whoever's it is and whatever its mode.
    let again = sign_output(&challenge_file, alice, "alice", &out);
    assert_refused(&again, "an existing output file");
    assert_eq!(fs::read_to_string(&out).unwrap(), written);
    assert!(!stdout(&again).contains(signature_b64));
    let open_file = dir.join("world-readable.sig");
    fs::write(&open_file, "").unwrap();
    fs::set_permissions(&open_file, fs::Permissions::from_mode(0o666)).unwrap();
    assert_refused(
        &sign_output(&challenge_file, alice, "alice", &open_file),
        "an existing world-readable file",
    );
    assert_eq!(fs::read(&open_file).unwrap().len(), 0);

    // A link at the output path is not followed: neither to an existing file nor to a
    // place where the signature would be created with somebody else's choice of location.
    let target = dir.join("elsewhere.sig");
    let dangling = dir.join("dangling.sig");
    symlink(&target, &dangling).unwrap();
    assert_refused(
        &sign_output(&challenge_file, alice, "alice", &dangling),
        "a dangling link",
    );
    assert!(!target.exists(), "the signature was written through a link");
    let linked = dir.join("linked.sig");
    symlink(&open_file, &linked).unwrap();
    assert_refused(
        &sign_output(&challenge_file, alice, "alice", &linked),
        "a link to an existing file",
    );
    assert_eq!(fs::read(&open_file).unwrap().len(), 0);
    let missing_dir = dir.join("no-such-dir/alice.sig");
    assert_refused(
        &sign_output(&challenge_file, alice, "alice", &missing_dir),
        "a missing directory",
    );

    // A second custodian signs into a file of their own, with the same protection.
    let (bob_out, bob_signed) = sign(&dir, &challenge_file, &custodians[1]);
    assert_eq!(
        fs::metadata(&bob_out).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let bob: Value = serde_json::from_slice(&fs::read(&bob_out).unwrap()).unwrap();
    assert!(!stdout(&bob_signed).contains(bob["signature"].as_str().unwrap()));
}
