//! `rustsso verify --all`: the twelve requirements, proven end to end.
//!
//! Each requirement is a sequence of named checks that call the real crates against a live
//! PostgreSQL 16 and the reference configuration; a requirement passes only if every one of
//! its checks does. After the twelve, the server itself is put together the way `serve`
//! does it ([`crate::serve::build_app_router`]), given a listener, and asked over HTTP.
//!
//! Nothing is mocked that the product ships. Where a crate leaves a port to its host (the
//! signed-in user, the transport of Logout Tokens, the keys of machine identities, an
//! outbound HTTP client), the check supplies an in-process stand-in, and the report says so:
//! every entry carries `mode`, `live` or `live_with_doubles`, and the `doubles` it used.
//! What counts as a stand-in, and how using one is recorded, is in [`doubles`]; a
//! requirement whose checks used any other set than the one its entry declares fails.
//!
//! The run creates a database and roles of its own on the server `DATABASE_URL` names,
//! works only there, and removes all of it when it ends, however it ends. That is DDL on
//! the whole cluster (`CREATE DATABASE`, `CREATE ROLE`), so the run refuses to start unless
//! it is told that the server is a disposable one ([`Consent::EphemeralDdlAllowed`],
//! `--allow-ephemeral-ddl`). It never reads or writes a row of an existing database and
//! never alters a role that was there before: the three group roles of the migrations
//! (`rustsso_app`, `rustsso_realm_admin`, `rustsso_legal_hold`) are dropped again only if
//! this run was the one that created them.
//!
//! The report names requirements and checks, all of them constants of this module. It never
//! carries a value that came out of the database, a token, a key or an error text.

mod control;
mod doubles;
mod federation;
mod fixture;
mod gateway;
mod identity;
mod oidc;
mod pdp;
mod policy;
mod private_dir;
mod serve_http;
mod webauthn;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use self::doubles::Double;
use self::fixture::Fixture;
use crate::db::DatabaseUrl;

/// Longest one requirement may take before it counts as failed.
const REQUIREMENT_TIMEOUT: Duration = Duration::from_secs(120);

/// One entry of the report: what is proven, and which in-process stand-ins the proof uses.
#[derive(Debug, Clone, Copy)]
struct Spec {
    id: &'static str,
    title: &'static str,
    /// The stand-ins its checks use, all of them and no other. Empty when every part is the
    /// shipped code against the live database.
    doubles: &'static [Double],
}

/// The requirements, in order.
const REQUIREMENTS: [Spec; 12] = [
    Spec {
        id: "REQ-01",
        title: "dual realm separation, forced row-level security, no account merge by e-mail",
        doubles: &[Double::Session, Double::DeploymentKeys],
    },
    Spec {
        id: "REQ-02",
        title: "OIDC discovery and JWKS, PKCE S256, refresh rotation with reuse detection, audience isolation, three-phase key rotation",
        doubles: &[Double::Session, Double::DeploymentKeys],
    },
    Spec {
        id: "REQ-03",
        title: "configuration as code: the reference bundle passes OPA-01..OPA-12 and every violation is refused",
        doubles: &[],
    },
    Spec {
        id: "REQ-04",
        title: "admin impersonation: read-only, at most 15 minutes, no sensitive action, ends on stop",
        doubles: &[
            Double::ImpersonationCaller,
            Double::RequestBoundary,
            Double::AuditSink,
            Double::Upstream,
            Double::LegacyKeyStore,
            Double::ActionResolver,
            Double::DeploymentKeys,
        ],
    },
    Spec {
        id: "REQ-05",
        title: "passkeys with user verification, recovery cooldown, no admin self-recovery, crypto-shredding apart from the legal hold vault",
        doubles: &[
            Double::Session,
            Double::PasskeyCaller,
            Double::DeploymentKeys,
            Double::SoftPasskey,
            Double::MasterKek,
        ],
    },
    Spec {
        id: "REQ-06",
        title: "RFC 8693 token exchange that only narrows, and Back-Channel Logout",
        doubles: &[
            Double::Session,
            Double::NhiKeys,
            Double::LogoutOutbox,
            Double::DeploymentKeys,
        ],
    },
    Spec {
        id: "REQ-07",
        title: "legacy API keys and JWTs normalised to one principal, sunset enforced, outbound keys kept from the caller",
        doubles: &[
            Double::Session,
            Double::Principal,
            Double::RequestBoundary,
            Double::AuditSink,
            Double::Upstream,
            Double::LegacyKeyStore,
            Double::ActionResolver,
            Double::DeploymentKeys,
            Double::OutboundSecretStore,
            Double::OutboundTransport,
        ],
    },
    Spec {
        id: "REQ-08",
        title: "authorization decisions: permission ceiling, per-app isolation, step-up, LISTEN/NOTIFY invalidation",
        doubles: &[Double::PdpCaller, Double::DeploymentKeys],
    },
    Spec {
        id: "REQ-09",
        title: "machine identities: private_key_jwt, expiry and revocation, replay refused, no sensitive action for AI agents",
        doubles: &[
            Double::Session,
            Double::RequestBoundary,
            Double::AuditSink,
            Double::Upstream,
            Double::LegacyKeyStore,
            Double::ActionResolver,
            Double::NhiKeys,
            Double::DeploymentKeys,
        ],
    },
    Spec {
        id: "REQ-10",
        title: "partner federation over OIDC and SAML, pairwise subjects, consent withdrawal, SCIM deprovisioning",
        doubles: &[
            Double::Session,
            Double::Principal,
            Double::DeploymentKeys,
            Double::OidcPartner,
            Double::SamlPartner,
            Double::FederatedKeys,
            Double::SamlVerifier,
            Double::Geolocation,
        ],
    },
    Spec {
        id: "REQ-11",
        title: "opt-in regional policy by home region, SMS pumping limits, impossible travel step-up",
        doubles: &[Double::DeploymentKeys, Double::Geolocation],
    },
    Spec {
        id: "REQ-12",
        title: "read-only MCP control plane, approvals bound to diff_sha256, 2-of-3 break-glass recovery",
        doubles: &[
            Double::Principal,
            Double::ChangeApplier,
            Double::CustodianKeys,
        ],
    },
];

/// The server as `serve` assembles it, behind a real listener. No caller is signed in,
/// which is what the unauthenticated checks are about; the keys it is given are generated
/// here, where `serve` reads them from key files.
const SERVE: Spec = Spec {
    id: "SERVE",
    title: "the assembled server over HTTP: probes, metrics, discovery and JWKS per realm, callers without a session refused, misconfigured database roles refused",
    doubles: &[Double::DeploymentKeys],
};

/// A check that did not hold, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Failed(pub(crate) &'static str);

/// The checks of one requirement that held so far.
#[derive(Debug, Default)]
pub(crate) struct Probe {
    passed: Vec<&'static str>,
}

impl Probe {
    /// Records `check` as passed if `holds`, and stops the requirement otherwise.
    pub(crate) fn ensure(&mut self, holds: bool, check: &'static str) -> Result<(), Failed> {
        if holds {
            self.passed.push(check);
            Ok(())
        } else {
            Err(Failed(check))
        }
    }
}

/// Turns "this could not even be asked" into the failure of the check that asked.
///
/// The error itself is dropped on purpose: a driver or service error can quote a row, a
/// path or a credential, and the report is meant to be pasted anywhere.
pub(crate) trait Step<T> {
    fn step(self, check: &'static str) -> Result<T, Failed>;
}

impl<T, E> Step<T> for Result<T, E> {
    fn step(self, check: &'static str) -> Result<T, Failed> {
        self.map_err(|_| Failed(check))
    }
}

impl<T> Step<T> for Option<T> {
    fn step(self, check: &'static str) -> Result<T, Failed> {
        self.ok_or(Failed(check))
    }
}

/// `PASS` or `FAIL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Status {
    /// Every check of the requirement held.
    Pass,
    /// One did not, or the requirement did not finish.
    Fail,
}

/// How much of what an entry proves is the shipped code on the live database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// All of it.
    Live,
    /// The shipped code on the live database, with the in-process stand-ins listed in
    /// `doubles` where the product leaves a port to its host.
    LiveWithDoubles,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::LiveWithDoubles => "live_with_doubles",
        }
    }
}

/// The outcome of one requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequirementResult {
    /// `REQ-01` .. `REQ-12`, or `SERVE`.
    pub id: &'static str,
    /// What the requirement is about.
    pub title: &'static str,
    /// Whether all of it held.
    pub status: Status,
    /// `live`, or `live_with_doubles` if `doubles` is not empty.
    pub mode: Mode,
    /// The in-process stand-ins the checks used, by name.
    pub doubles: Vec<&'static str>,
    /// The checks that held, in the order they ran.
    pub checks: Vec<&'static str>,
    /// The check that did not hold; later checks of the requirement did not run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_check: Option<&'static str>,
}

/// The outcome of the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// `PASS` only if every requirement passed.
    pub status: Status,
    /// How many requirements passed.
    pub passed: usize,
    /// How many did not.
    pub failed: usize,
    /// One entry per requirement, `REQ-01` first.
    pub requirements: Vec<RequirementResult>,
    /// The assembled server, asked over HTTP. Not one of the twelve, but the run does not
    /// pass without it.
    pub serve: RequirementResult,
}

impl Report {
    fn new(requirements: Vec<RequirementResult>, serve: RequirementResult) -> Self {
        let passed = requirements
            .iter()
            .filter(|requirement| requirement.status == Status::Pass)
            .count();
        let failed = requirements.len() - passed;
        Self {
            // A run that did not cover all twelve is not a pass, whatever it covered.
            status: if failed == 0 && passed == REQUIREMENTS.len() && serve.status == Status::Pass {
                Status::Pass
            } else {
                Status::Fail
            },
            passed,
            failed,
            requirements,
            serve,
        }
    }

    /// `true` only if all twelve requirements and the server check passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.status == Status::Pass
    }

    /// The report as lines of text: one per requirement, then the checks of any that failed.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut text = String::new();
        for requirement in self.requirements.iter().chain([&self.serve]) {
            let status = match requirement.status {
                Status::Pass => "PASS",
                Status::Fail => "FAIL",
            };
            let _ = writeln!(
                text,
                "{status}  {}  {} ({} checks)",
                requirement.id,
                requirement.title,
                requirement.checks.len()
            );
            let _ = match requirement.doubles.as_slice() {
                [] => writeln!(text, "        mode    {}", requirement.mode.as_str()),
                doubles => writeln!(
                    text,
                    "        mode    {}: {}",
                    requirement.mode.as_str(),
                    doubles.join(", ")
                ),
            };
            if let Some(failed) = requirement.failed_check {
                for check in &requirement.checks {
                    let _ = writeln!(text, "        ok      {check}");
                }
                let _ = writeln!(text, "        FAILED  {failed}");
            }
        }
        let _ = writeln!(
            text,
            "verify --all: {}/{} requirements passed, server over HTTP {}",
            self.passed,
            self.requirements.len(),
            match self.serve.status {
                Status::Pass => "passed",
                Status::Fail => "FAILED",
            }
        );
        text
    }
}

/// Whether the caller has said that the server `DATABASE_URL` names is a disposable one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    /// Nothing was said: the run does not start.
    Missing,
    /// `--allow-ephemeral-ddl`: the run may create and drop a database and roles there.
    EphemeralDdlAllowed,
}

/// Why the run could not start, or could not clean up. Fixed texts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The caller did not say that the server may be used for a throwaway database.
    #[error(
        "verify creates and drops a database and roles on the server DATABASE_URL names; run it against a disposable PostgreSQL 16 only, and say so with --allow-ephemeral-ddl"
    )]
    EphemeralDdlNotAllowed,
    /// `SIGINT` or `SIGTERM` arrived; what the run had created was removed first.
    #[error("the run was interrupted; the database and roles it had created were removed")]
    Interrupted,
    /// `DATABASE_URL` is unusable or the server did not answer.
    #[error("the database server cannot be reached with DATABASE_URL")]
    Unreachable,
    /// The server is not PostgreSQL 16.
    #[error("the database server is not PostgreSQL 16")]
    NotPostgres16,
    /// The scratch database or its roles could not be created or prepared.
    #[error(
        "the scratch database could not be prepared: the DATABASE_URL role must be allowed to create databases and roles"
    )]
    Setup,
    /// The reference configuration could not be read, or is reached through a link.
    #[error(
        "the configuration directory cannot be read: it must be a directory of configuration documents, its path may not contain `..`, and neither it, nor a directory above it, nor anything in it may be a symbolic link"
    )]
    ConfigDir,
    /// The scratch database or its roles could not be dropped.
    #[error("the scratch database of this run could not be dropped")]
    Cleanup,
}

async fn requirement(fixture: &Fixture, index: usize, probe: &mut Probe) -> Result<(), Failed> {
    match index {
        0 => identity::req_01(fixture, probe).await,
        1 => oidc::req_02(fixture, probe).await,
        2 => policy::req_03(fixture, probe),
        3 => oidc::req_04(fixture, probe).await,
        4 => webauthn::req_05(fixture, probe).await,
        5 => oidc::req_06(fixture, probe).await,
        6 => gateway::req_07(fixture, probe).await,
        7 => pdp::req_08(fixture, probe).await,
        8 => oidc::req_09(fixture, probe).await,
        9 => federation::req_10(fixture, probe).await,
        10 => federation::req_11(fixture, probe).await,
        11 => control::req_12(fixture, probe).await,
        SERVE_INDEX => serve_http::check(fixture, probe).await,
        _ => Err(Failed("the requirement exists")),
    }
}

/// The failure of a requirement whose checks used a stand-in its entry does not name.
const UNDECLARED_DOUBLE: &str =
    "every test double the checks used is declared in the report (mode, doubles)";

/// The failure of a requirement whose entry names a stand-in its checks did not use.
const UNUSED_DOUBLE: &str =
    "every test double declared in the report (mode, doubles) is one the checks used";

/// What is wrong with `declared`, held against what the checks `used`: nothing only if the
/// two are the same set.
fn declaration_failure(declared: &[Double], used: &BTreeSet<Double>) -> Option<&'static str> {
    if used.iter().any(|double| !declared.contains(double)) {
        Some(UNDECLARED_DOUBLE)
    } else if declared.iter().any(|double| !used.contains(double)) {
        Some(UNUSED_DOUBLE)
    } else {
        None
    }
}

/// Where [`SERVE`] is dispatched: after the twelve.
const SERVE_INDEX: usize = REQUIREMENTS.len();

/// Runs one entry in a task of its own, so that neither a panic nor a hang in it can keep
/// the others from being reported.
async fn run_requirement(fixture: Arc<Fixture>, index: usize) -> RequirementResult {
    let spec = REQUIREMENTS.get(index).copied().unwrap_or(SERVE);
    run_as_declared(fixture, index, spec).await
}

/// Runs the checks of entry `index` and reports them under `spec`, whose declaration of
/// stand-ins they have to match exactly.
async fn run_as_declared(fixture: Arc<Fixture>, index: usize, spec: Spec) -> RequirementResult {
    let task = tokio::spawn(async move {
        let mut probe = Probe::default();
        // Starts the record of this requirement.
        fixture.doubles.take();
        let work = requirement(&fixture, index, &mut probe);
        let outcome = match tokio::time::timeout(REQUIREMENT_TIMEOUT, work).await {
            Ok(outcome) => outcome,
            Err(_) => Err(Failed("the requirement finishes in time")),
        };
        // What the checks used is held against what the entry declares.
        let used = fixture.doubles.take();
        let outcome = outcome.and_then(|()| {
            declaration_failure(spec.doubles, &used).map_or(Ok(()), |check| Err(Failed(check)))
        });
        (probe, outcome)
    });
    let (checks, failed_check) = match task.await {
        Ok((probe, Ok(()))) => (probe.passed, None),
        Ok((probe, Err(Failed(check)))) => (probe.passed, Some(check)),
        Err(_) => (Vec::new(), Some("the requirement runs without panicking")),
    };
    RequirementResult {
        id: spec.id,
        title: spec.title,
        // A requirement that checked nothing proved nothing.
        status: if failed_check.is_none() && !checks.is_empty() {
            Status::Pass
        } else {
            Status::Fail
        },
        mode: if spec.doubles.is_empty() {
            Mode::Live
        } else {
            Mode::LiveWithDoubles
        },
        doubles: spec.doubles.iter().map(|double| double.name()).collect(),
        checks,
        failed_check,
    }
}

/// The signals that ask the process to stop: `SIGINT` (Ctrl-C) and `SIGTERM`.
///
/// Installing this replaces the default action of both, which is to end the process on the
/// spot, for as long as the value lives. The run installs it before its first statement on
/// the server and keeps it until the last one, so a signal can only ever ask for the run to
/// be wound up, never cut it off with a database and roles left behind.
struct StopSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
}

impl StopSignals {
    #[cfg(unix)]
    fn install() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    #[cfg(not(unix))]
    fn install() -> std::io::Result<Self> {
        Ok(Self {})
    }

    /// Resolves when one of the signals has arrived.
    #[cfg(unix)]
    async fn received(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
    }

    #[cfg(not(unix))]
    async fn received(&mut self) {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Runs `REQ-01`..`REQ-12` and the server check against the server `database_url` names,
/// with the reference configuration in `config_dir`.
///
/// `config_dir` is read exactly once, at the start, into a private directory of this run
/// (documents only, see `PrivateDir::copy_config`), and everything works on that copy.
/// Neither `config_dir`, nor a directory above it, nor anything below it may be a symbolic
/// link: the path is not resolved first, it is walked and nothing is followed.
///
/// # Errors
///
/// [`VerifyError::EphemeralDdlNotAllowed`], before anything is connected to, unless
/// `consent` is [`Consent::EphemeralDdlAllowed`]. Otherwise [`VerifyError`] if the run could
/// not be set up or cleaned up, or [`VerifyError::Interrupted`] if `SIGINT` or `SIGTERM`
/// arrived, after everything the run created has been removed. A requirement that fails is
/// not an error: it is in the report.
pub async fn run_all(
    database_url: &DatabaseUrl,
    config_dir: &Path,
    consent: Consent,
) -> Result<Report, VerifyError> {
    if consent != Consent::EphemeralDdlAllowed {
        return Err(VerifyError::EphemeralDdlNotAllowed);
    }
    // Removed, with the copy, when this function is left by any way.
    let private = private_dir::PrivateDir::create().map_err(|_| VerifyError::Setup)?;
    let config_dir = private
        .copy_config(config_dir, "config")
        .map_err(|_| VerifyError::ConfigDir)?;

    // Before the first statement on the server: from here to the end of this function a
    // signal is a request to stop, and the process does not end until it has cleaned up.
    let mut signals = StopSignals::install().map_err(|_| VerifyError::Setup)?;
    let mut stop_requested = false;

    // Creating the scratch is DDL on the cluster and is never abandoned half-way: a
    // statement the server is still executing could complete after its cleanup. A signal
    // during it is remembered and acted on as soon as the server has answered.
    let created = {
        let create = fixture::Scratch::create(database_url);
        tokio::pin!(create);
        loop {
            tokio::select! {
                created = &mut create => break created,
                () = signals.received(), if !stop_requested => stop_requested = true,
            }
        }
    };
    // From here on `scratch` owns what is on the server. `drop_all` below is the ordinary
    // way out; if this future is dropped or unwinds instead, its `Drop` removes the same.
    let mut scratch = created?;
    let report = if stop_requested {
        Err(VerifyError::Interrupted)
    } else {
        let work = async {
            let fixture = Arc::new(Fixture::build(&scratch, config_dir).await?);
            let mut results = Vec::with_capacity(REQUIREMENTS.len());
            for index in 0..REQUIREMENTS.len() {
                results.push(run_requirement(Arc::clone(&fixture), index).await);
            }
            let serve = run_requirement(Arc::clone(&fixture), SERVE_INDEX).await;
            fixture.close().await;
            Ok(Report::new(results, serve))
        };
        // The checks make no change outside the scratch database, so they can be dropped
        // where they stand.
        tokio::select! {
            report = work => report,
            () = signals.received() => Err(VerifyError::Interrupted),
        }
    };
    // Whether or not anything ran. `signals` is still installed: a second signal does not
    // interrupt the removal.
    let dropped = scratch.drop_all().await;
    drop(signals);
    drop(private);
    match (report, dropped) {
        // A run that was stopped and could not clean up says the latter.
        (Err(VerifyError::Interrupted), Err(cleanup)) => Err(cleanup),
        (report, dropped) => {
            let report = report?;
            dropped?;
            Ok(report)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(spec: Spec, failed_check: Option<&'static str>) -> RequirementResult {
        RequirementResult {
            id: spec.id,
            title: spec.title,
            status: if failed_check.is_none() {
                Status::Pass
            } else {
                Status::Fail
            },
            mode: if spec.doubles.is_empty() {
                Mode::Live
            } else {
                Mode::LiveWithDoubles
            },
            doubles: spec.doubles.iter().map(|double| double.name()).collect(),
            checks: vec!["a check"],
            failed_check,
        }
    }

    fn result(index: usize, failed_check: Option<&'static str>) -> RequirementResult {
        entry(REQUIREMENTS[index], failed_check)
    }

    fn served() -> RequirementResult {
        entry(SERVE, None)
    }

    #[test]
    fn there_are_twelve_requirements_in_order() {
        let ids: Vec<&str> = REQUIREMENTS.iter().map(|spec| spec.id).collect();
        let expected: Vec<String> = (1..=12).map(|n| format!("REQ-{n:02}")).collect();
        assert_eq!(ids, expected);
    }

    #[test]
    fn one_failure_fails_the_run() {
        let all = Report::new((0..12).map(|i| result(i, None)).collect(), served());
        assert!(all.passed());
        assert_eq!((all.passed, all.failed), (12, 0));
        assert!(
            all.render_text()
                .ends_with("verify --all: 12/12 requirements passed, server over HTTP passed\n")
        );

        let mut results: Vec<_> = (0..12).map(|i| result(i, None)).collect();
        results[6] = result(6, Some("the sunset is enforced"));
        let one = Report::new(results, served());
        assert!(!one.passed());
        assert_eq!((one.passed, one.failed), (11, 1));
        let text = one.render_text();
        assert!(text.contains("FAIL  REQ-07"));
        assert!(text.contains("FAILED  the sunset is enforced"));
        let json = serde_json::to_value(&one).unwrap();
        assert_eq!(json["status"], "FAIL");
        assert_eq!(
            json["requirements"][6]["failed_check"],
            "the sunset is enforced"
        );
        assert!(json["requirements"][0].get("failed_check").is_none());
    }

    #[test]
    fn a_run_that_did_not_cover_all_twelve_is_not_a_pass() {
        let partial = Report::new((0..11).map(|i| result(i, None)).collect(), served());
        assert!(!partial.passed());
        assert!(!Report::new(Vec::new(), served()).passed());
    }

    #[test]
    fn twelve_requirements_do_not_pass_without_the_server_over_http() {
        let twelve = || (0..12).map(|i| result(i, None)).collect();
        let report = Report::new(twelve(), entry(SERVE, Some("/healthz answers 200")));
        assert!(!report.passed());
        assert_eq!((report.passed, report.failed), (12, 0));
        let text = report.render_text();
        assert!(text.contains("FAIL  SERVE"), "{text}");
        assert!(text.ends_with("12/12 requirements passed, server over HTTP FAILED\n"));
        assert_eq!(serde_json::to_value(&report).unwrap()["status"], "FAIL");
    }

    #[test]
    fn every_entry_says_whether_it_used_doubles_and_which() {
        let report = Report::new((0..12).map(|i| result(i, None)).collect(), served());
        let json = serde_json::to_value(&report).unwrap();
        let mut with_doubles = 0;
        for entry in json["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .chain([&json["serve"]])
        {
            let doubles = entry["doubles"].as_array().unwrap();
            let expected = if doubles.is_empty() {
                "live"
            } else {
                with_doubles += 1;
                "live_with_doubles"
            };
            assert_eq!(entry["mode"], expected, "{entry}");
        }
        assert!(with_doubles > 0);
        // What the checks stand in for is named where it is used, and nowhere else.
        let doubles_of = |id: &str| -> Vec<String> {
            let all = json["requirements"].as_array().unwrap();
            let entry = all.iter().find(|entry| entry["id"] == id).unwrap();
            serde_json::from_value(entry["doubles"].clone()).unwrap()
        };
        assert!(doubles_of("REQ-06").contains(&"in_memory_logout_outbox".to_owned()));
        assert!(doubles_of("REQ-07").contains(&"mock_outbound_transport".to_owned()));
        assert!(doubles_of("REQ-09").contains(&"in_memory_nhi_key_resolver".to_owned()));
        // `REQ-01` signs a user in through the fixture for its cross-realm token check, on
        // a provider whose keys were generated in this process.
        assert_eq!(
            doubles_of("REQ-01"),
            ["host_session_extension", "in_process_deployment_keys"]
        );
        assert_eq!(
            doubles_of("REQ-08"),
            ["host_pdp_caller_extension", "in_process_deployment_keys"]
        );
        // Only the configuration checks stand on nothing but the shipped code.
        assert_eq!(doubles_of("REQ-03"), [] as [String; 0]);
        let live: Vec<&Spec> = REQUIREMENTS
            .iter()
            .chain([&SERVE])
            .filter(|spec| spec.doubles.is_empty())
            .collect();
        assert_eq!(live.len(), 1);
        assert_eq!(
            (
                &json["serve"]["id"],
                &json["serve"]["mode"],
                &json["serve"]["doubles"]
            ),
            (
                &"SERVE".into(),
                &"live_with_doubles".into(),
                &serde_json::json!(["in_process_deployment_keys"])
            )
        );
        // No entry names a stand-in twice.
        for spec in REQUIREMENTS.iter().chain([&SERVE]) {
            let distinct: BTreeSet<Double> = spec.doubles.iter().copied().collect();
            assert_eq!(distinct.len(), spec.doubles.len(), "{}", spec.id);
        }

        let text = report.render_text();
        assert!(text.contains("        mode    live\n"), "{text}");
        assert!(
            text.contains(
                "        mode    live_with_doubles: host_pdp_caller_extension, \
                 in_process_deployment_keys\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_declaration_passes_only_if_it_is_exactly_what_was_used() {
        use Double::{AuditSink, DeploymentKeys, PdpCaller, Session};
        let used = |doubles: &[Double]| doubles.iter().copied().collect::<BTreeSet<_>>();

        assert_eq!(declaration_failure(&[], &used(&[])), None);
        assert_eq!(
            declaration_failure(
                &[Session, DeploymentKeys],
                &used(&[DeploymentKeys, Session])
            ),
            None
        );
        // Used and not declared: one of two, the only one, one beside a declared one.
        for (declared, happened) in [
            (&[Session][..], &[Session, DeploymentKeys][..]),
            (&[], &[PdpCaller]),
            (
                &[Session, DeploymentKeys],
                &[Session, DeploymentKeys, AuditSink],
            ),
            // Not the one that was declared.
            (&[Session], &[PdpCaller]),
        ] {
            assert_eq!(
                declaration_failure(declared, &used(happened)),
                Some(UNDECLARED_DOUBLE),
                "{declared:?} {happened:?}"
            );
        }
        // Declared and not used.
        for (declared, happened) in [
            (&[Session][..], &[][..]),
            (&[Session, DeploymentKeys], &[Session]),
        ] {
            assert_eq!(
                declaration_failure(declared, &used(happened)),
                Some(UNUSED_DOUBLE),
                "{declared:?} {happened:?}"
            );
        }
    }

    /// The reference configuration, by a path with no `..` and no link in it.
    fn reference_config() -> std::path::PathBuf {
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config");
        std::fs::canonicalize(examples).unwrap()
    }

    /// The checks themselves, run for real: an entry that leaves out a stand-in its checks
    /// use fails on exactly that, whichever one it leaves out, and so does one that names a
    /// stand-in they do not use.
    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
    async fn a_requirement_whose_declaration_leaves_out_a_double_it_uses_fails() {
        let _cluster = fixture::CLUSTER.lock().await;
        let url = DatabaseUrl::from_env("DATABASE_URL").expect("DATABASE_URL");
        let private = private_dir::PrivateDir::create().unwrap();
        let config = private.copy_config(&reference_config(), "config").unwrap();
        let mut scratch = fixture::Scratch::create(&url).await.unwrap();
        let fixture = Arc::new(Fixture::build(&scratch, config).await.unwrap());

        // As declared, each of these passes; the server check is one of them. (They are
        // the ones whose checks can be run again and again on one database.)
        for index in [7, 3, SERVE_INDEX] {
            let declared = REQUIREMENTS.get(index).copied().unwrap_or(SERVE);
            let honest = run_requirement(Arc::clone(&fixture), index).await;
            assert_eq!(
                (honest.status, honest.failed_check),
                (Status::Pass, None),
                "{}",
                declared.id
            );
            assert!(declared.doubles.len() <= 7, "{}", declared.id);

            // Each stand-in it uses, left out in turn.
            for left_out in declared.doubles {
                let rest: Vec<Double> = declared
                    .doubles
                    .iter()
                    .copied()
                    .filter(|double| double != left_out)
                    .collect();
                let spec = Spec {
                    doubles: rest.leak(),
                    ..declared
                };
                let result = run_as_declared(Arc::clone(&fixture), index, spec).await;
                assert_eq!(
                    (result.status, result.failed_check),
                    (Status::Fail, Some(UNDECLARED_DOUBLE)),
                    "{} without {}",
                    declared.id,
                    left_out.name()
                );
                // Its own checks did hold: the declaration is all that is wrong.
                assert_eq!(result.checks, honest.checks);
                assert!(!result.doubles.contains(&left_out.name()));
            }

            // And one it does not use, added.
            let mut more = declared.doubles.to_vec();
            more.push(Double::SoftPasskey);
            let spec = Spec {
                doubles: more.leak(),
                ..declared
            };
            let result = run_as_declared(Arc::clone(&fixture), index, spec).await;
            assert_eq!(
                (result.status, result.failed_check),
                (Status::Fail, Some(UNUSED_DOUBLE)),
                "{}",
                declared.id
            );
        }

        fixture.close().await;
        scratch.drop_all().await.unwrap();
    }

    #[test]
    fn a_probe_stops_at_the_first_check_that_does_not_hold() {
        let mut probe = Probe::default();
        assert!(probe.ensure(true, "first").is_ok());
        assert_eq!(probe.ensure(false, "second"), Err(Failed("second")));
        assert_eq!(probe.passed, ["first"]);
        assert_eq!(
            Err::<(), _>("secret detail").step("third"),
            Err(Failed("third"))
        );
        assert_eq!(None::<()>.step("fourth"), Err(Failed("fourth")));
    }
}
