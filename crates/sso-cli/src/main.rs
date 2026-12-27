//! `rustsso`: the server binary and operator CLI.
//!
//! `serve` runs the HTTP server. `check`, `schema`, `plan` and `drift` work on a configuration
//! directory; `verify --all` proves the twelve requirements end to end against a live
//! PostgreSQL 16; `break-glass` is the offline emergency recovery. `bootstrap-admin` creates
//! the first operator and `invite` manages the invitations of a realm.
//!
//! No command takes a database URL as an argument: arguments are visible to every user of
//! the machine in the process list. It is read from the `DATABASE_URL` environment variable.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use sqlx::postgres::PgPoolOptions;
use sso_cli::bootstrap::{AdminBootstrap, BootstrapError, BootstrapService, InviteService};
use sso_cli::break_glass::{
    self, BreakGlassError, Challenge, CustodianKey, CustodianSignature, DeploymentRegistry,
    IncidentRef,
};
use sso_cli::check::{self, CheckOutcome};
use sso_cli::db::DatabaseUrl;
use sso_cli::gitops::{self, AppliedState, GitopsError, PlanOutcome};
use sso_cli::serve::{self, ServeSettings};
use sso_cli::verify;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Exit code for a refused or failed command, and for every command line that cannot be
/// parsed. `2` is left to what the commands themselves mean by it (`drift`: there is drift).
const REFUSED: u8 = 1;

#[derive(Parser)]
#[command(name = "rustsso", version, about = "rustsso operator CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Load a configuration directory and evaluate the OPA guardrails. Exits 0 only if every
    /// rule passes, 1 on violations, 2 if the directory cannot be checked.
    Check(CheckArgs),
    /// Print the JSON Schema of the configuration documents, or write one file per document
    /// kind into a directory.
    Schema {
        /// Directory to write `<kind>.schema.json` into; standard output without it.
        #[arg(long, value_name = "DIR")]
        out: Option<PathBuf>,
    },
    /// Evaluate the guardrails and print what applying the directory would change, with the
    /// `config_sha256` and the `diff_sha256` an approval is bound to. Compares against the
    /// latest applied snapshot if `DATABASE_URL` is set, and against nothing otherwise.
    /// Exits 0 for a plan, 1 on violations, 2 if no plan could be made.
    Plan(PlanArgs),
    /// Compare the directory with the latest applied snapshot in the database named by the
    /// `DATABASE_URL` environment variable. Exits 0 without drift and 2 with drift, and with
    /// nothing else: 1 if the comparison could not be made or the arguments are wrong.
    Drift {
        /// Directory holding `realms/`, `apps/`, `partners/` and `nhi/`.
        config_dir: PathBuf,
    },
    /// Run the HTTP server. Reads `DATABASE_URL` (the `rustsso_app` role) and
    /// `RUSTSSO_REALM_ADMIN_DATABASE_URL` from the environment and refuses to start unless
    /// the configuration passes `check` and every key is in place.
    Serve(ServeArgs),
    /// Prove the requirements `REQ-01`..`REQ-12` end to end with the real crates against the
    /// PostgreSQL 16 server named by `DATABASE_URL`, then the assembled server over HTTP.
    /// Everything happens in a database and under roles created for this run and dropped
    /// afterwards, which is DDL on the whole cluster: point it at a disposable server only,
    /// and say so with `--allow-ephemeral-ddl`. The role in `DATABASE_URL` must be allowed
    /// to create databases and roles. Exits 0 only if everything passes.
    Verify(VerifyArgs),
    /// Emergency recovery that needs no identity provider, passkey or AI: M-of-N offline custodian
    /// signatures, an incident reference and an audit record.
    #[command(subcommand)]
    BreakGlass(BreakGlassCommand),
    /// Create the `workforce_admin` realm if it is missing, its first operator and a single-use
    /// token, valid for 10 minutes, that enrols the operator's passkey.
    ///
    /// The token is printed once, on standard output, and is in no log. Run again before a
    /// passkey was enrolled, it keeps the operator and replaces the token. Afterwards it is
    /// refused. `DATABASE_URL` must be the schema owner's.
    BootstrapAdmin(BootstrapAdminArgs),
    /// Manage the invitations of a realm whose sign-up is `invite_only`.
    ///
    /// `DATABASE_URL` is `rustsso_app`'s or the schema owner's.
    #[command(subcommand)]
    Invite(InviteCommand),
}

#[derive(Args)]
struct BootstrapAdminArgs {
    /// Realm of the operators, of kind `workforce_admin` in the configuration.
    #[arg(long, default_value = "admin")]
    realm: String,
    /// Home region of the operator's account: KR, JP, EU or US.
    #[arg(long)]
    home_region: String,
    /// Country of the operator's account, ISO 3166-1 alpha-2.
    #[arg(long)]
    country: String,
}

#[derive(Subcommand)]
enum InviteCommand {
    /// Create an invitation. Its code is printed once and cannot be read again.
    Create {
        #[arg(long)]
        realm: String,
        /// The only address that may use it. Without it, anybody who has the code.
        #[arg(long)]
        email: Option<String>,
        /// Accounts it may create.
        #[arg(long, default_value_t = 1)]
        max_uses: u32,
        /// Seconds until it expires, from 60 to 90 days. Seven days by default.
        #[arg(long, default_value_t = 604_800, value_name = "SECONDS")]
        ttl_sec: u32,
    },
    /// List the invitations of a realm, ended ones too, without their codes.
    List {
        #[arg(long)]
        realm: String,
    },
    /// End an invitation. Accounts it created stay.
    Revoke {
        #[arg(long)]
        realm: String,
        #[arg(long, value_name = "UUID")]
        id: Uuid,
    },
}

#[derive(Args)]
struct CheckArgs {
    /// Directory holding `realms/`, `apps/`, `partners/` and `nhi/`.
    config_dir: PathBuf,
    /// Extension policy (`.rego`, package below `rustsso.extensions`); may be repeated.
    #[arg(long = "policy", value_name = "FILE")]
    policies: Vec<PathBuf>,
}

#[derive(Args)]
struct PlanArgs {
    /// Directory holding `realms/`, `apps/`, `partners/` and `nhi/`.
    config_dir: PathBuf,
    /// Extension policy (`.rego`, package below `rustsso.extensions`); may be repeated.
    #[arg(long = "policy", value_name = "FILE")]
    policies: Vec<PathBuf>,
}

#[derive(Args)]
struct ServeArgs {
    /// Directory holding `realms/`, `apps/`, `partners/` and `nhi/` (or `RUSTSSO_CONFIG_DIR`).
    #[arg(long, value_name = "DIR")]
    config_dir: Option<PathBuf>,
    /// Directory holding the key files (or `RUSTSSO_SECRETS_DIR`).
    #[arg(long, value_name = "DIR")]
    secrets_dir: Option<PathBuf>,
    /// Public https origin of the server (or `RUSTSSO_BASE_URL`).
    #[arg(long, value_name = "URL")]
    base_url: Option<String>,
    /// Address to listen on (or `RUSTSSO_LISTEN_ADDR`), `0.0.0.0:8080` by default.
    #[arg(long, value_name = "ADDR")]
    listen: Option<SocketAddr>,
}

#[derive(Args)]
struct VerifyArgs {
    /// Run every requirement. The only mode there is; it must be asked for.
    #[arg(long, required = true)]
    all: bool,
    /// The reference configuration to verify with.
    #[arg(long, value_name = "DIR", default_value = "examples/config")]
    config_dir: PathBuf,
    /// Print the report as JSON.
    #[arg(long)]
    json: bool,
    /// Confirms that the server `DATABASE_URL` names is a disposable one, on which this run
    /// may `CREATE DATABASE` and `CREATE ROLE` and drop both again. Nothing is connected to
    /// without it.
    #[arg(long)]
    allow_ephemeral_ddl: bool,
}

#[derive(Subcommand)]
enum BreakGlassCommand {
    /// Write the challenge the custodians sign. Valid for at most 15 minutes.
    Challenge(ChallengeArgs),
    /// Print the public key of a custodian key file, for the custodian registry.
    PublicKey {
        /// Ed25519 private key, PKCS#8 DER or PEM.
        #[arg(long, value_name = "FILE")]
        key_file: PathBuf,
    },
    /// Sign a challenge with one custodian key and write the signature to a new file only
    /// its owner can read. Run by each custodian on their own machine.
    Sign(SignArgs),
    /// Verify the signatures against the custodian registry of this deployment
    /// (/etc/rustsso/break-glass/custodians.json, root-owned), recover the subject, record
    /// the audit event and print the receipt. Reads the database URL from the `DATABASE_URL`
    /// environment variable; it must log in as the break-glass role of the deployment (a
    /// member of `rustsso_realm_admin` with INSERT on `break_glass_consumed`).
    Invoke(InvokeArgs),
}

#[derive(Args)]
struct ChallengeArgs {
    #[arg(long)]
    realm: String,
    /// The subject to recover: made active again, signed out everywhere, cooldowns lifted.
    #[arg(long, value_name = "UUID")]
    subject: Uuid,
    /// The incident this is done under, e.g. INC-2026-0001. An identifier, not a sentence.
    #[arg(long, value_name = "ID")]
    incident_ref: String,
    #[arg(long, default_value_t = 600, value_name = "SECONDS")]
    ttl_sec: u32,
}

#[derive(Args)]
struct SignArgs {
    #[arg(long, value_name = "FILE")]
    challenge: PathBuf,
    /// The custodian's id in the custodian registry.
    #[arg(long)]
    key_id: String,
    /// Ed25519 private key, PKCS#8 DER or PEM.
    #[arg(long, value_name = "FILE")]
    key_file: PathBuf,
    /// Where to write the signature. The file must not exist yet; it is created with mode
    /// 0600. The signature is never printed.
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

#[derive(Args)]
struct InvokeArgs {
    #[arg(long, value_name = "FILE")]
    challenge: PathBuf,
    /// A custodian signature file; repeat once per custodian.
    #[arg(long = "signature", value_name = "FILE", required = true)]
    signatures: Vec<PathBuf>,
    /// Must repeat the incident reference in the challenge.
    #[arg(long, value_name = "ID")]
    incident_ref: String,
}

/// Parses the command line. A command line that cannot be parsed exits with [`REFUSED`],
/// not with clap's own `2`: for `drift`, `2` means that drift was found, and a pipeline
/// must not read a typo as that. `--help` and `--version` print and exit 0.
fn parse() -> Result<Cli, ExitCode> {
    Cli::try_parse().map_err(|err| {
        // Help goes to standard output, a usage error to standard error.
        let _ = err.print();
        if err.use_stderr() {
            ExitCode::from(REFUSED)
        } else {
            ExitCode::SUCCESS
        }
    })
}

fn main() -> ExitCode {
    let cli = match parse() {
        Ok(cli) => cli,
        Err(code) => return code,
    };
    match cli.command {
        Command::Check(args) => run_check(&args),
        Command::Schema { out } => run_schema(out.as_deref()),
        Command::Plan(args) => run_plan(&args),
        Command::Drift { config_dir } => run_drift(&config_dir),
        Command::Serve(args) => run_serve(args),
        Command::Verify(args) => run_verify(&args),
        Command::BreakGlass(command) => match run_break_glass(command) {
            Ok(output) => {
                println!("{output}");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("break-glass refused: {message}");
                ExitCode::from(REFUSED)
            }
        },
        Command::BootstrapAdmin(args) => reported("bootstrap-admin", run_bootstrap(args)),
        Command::Invite(command) => reported("invite", run_invite(command)),
    }
}

/// The exit code of a command that has printed what there is to print, or says why not.
fn reported(command: &str, outcome: Result<(), String>) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{command} refused: {message}");
            ExitCode::from(REFUSED)
        }
    }
}

/// Runs `work` on a connection to the database of `DATABASE_URL`.
fn on_database<T, F: Future<Output = Result<T, BootstrapError>>>(
    work: impl FnOnce(sqlx::PgPool) -> F,
) -> Result<T, String> {
    let url = DatabaseUrl::from_env(serve::ENV_DATABASE_URL).map_err(|err| err.to_string())?;
    runtime(false)?.block_on(async {
        let pool = url.connect(1).await.map_err(|err| err.to_string())?;
        let done = work(pool.clone()).await;
        pool.close().await;
        done.map_err(|err| err.to_string())
    })
}

fn run_bootstrap(args: BootstrapAdminArgs) -> Result<(), String> {
    let request = AdminBootstrap {
        realm: args.realm,
        home_region: args.home_region,
        declared_country: args.country,
    };
    let receipt = on_database(async |pool| {
        BootstrapService::new(pool)
            .create_admin_bootstrap(&request)
            .await
    })?;
    let printed = receipt.print(&mut std::io::stdout().lock());
    printed.map_err(|err| format!("the token could not be printed, run it again: {err}"))
}

fn run_invite(command: InviteCommand) -> Result<(), String> {
    let output = match command {
        InviteCommand::Create {
            realm,
            email,
            max_uses,
            ttl_sec,
        } => {
            let created = on_database(async |pool| {
                let ttl = Duration::seconds(i64::from(ttl_sec));
                InviteService::new(pool, None)
                    .create_invite(&realm, email.as_deref(), max_uses, ttl)
                    .await
            })?;
            let mut answer = serde_json::json!(created.invite);
            answer["code"] = serde_json::json!(created.code.expose());
            to_json(&answer)
        }
        InviteCommand::List { realm } => to_json(&on_database(async |pool| {
            InviteService::new(pool, None).list_invites(&realm).await
        })?),
        InviteCommand::Revoke { realm, id } => to_json(&on_database(async |pool| {
            InviteService::new(pool, None)
                .revoke_invite(&realm, id)
                .await
        })?),
    };
    println!("{}", output?);
    Ok(())
}

fn run_check(args: &CheckArgs) -> ExitCode {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let outcome = check::run(&args.config_dir, &args.policies, now);
    match &outcome {
        CheckOutcome::Pass {
            config_sha256,
            resources,
        } => println!("check passed: {resources} resources, config_sha256 {config_sha256}"),
        CheckOutcome::Violations(violations) => {
            for violation in violations {
                eprintln!(
                    "{} {}: {}",
                    violation.rule_id, violation.resource, violation.reason
                );
            }
            eprintln!("check failed: {} violation(s)", violations.len());
        }
        CheckOutcome::Failed(reason) => eprintln!("check failed: {reason}"),
    }
    ExitCode::from(outcome.exit_code())
}

fn runtime(multi_thread: bool) -> Result<tokio::runtime::Runtime, String> {
    let mut builder = if multi_thread {
        tokio::runtime::Builder::new_multi_thread()
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    builder
        .enable_all()
        .build()
        .map_err(|_| "could not start the runtime".to_owned())
}

fn run_schema(out: Option<&Path>) -> ExitCode {
    let result = match out {
        Some(dir) => gitops::write_schemas(dir).map(|files| {
            let lines: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
            lines.join("\n")
        }),
        None => to_json(&gitops::schemas_json()),
    };
    match result {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("schema failed: {message}");
            ExitCode::from(REFUSED)
        }
    }
}

/// The latest applied snapshot of the database `DATABASE_URL` names.
fn applied_state(url: &DatabaseUrl) -> Result<AppliedState, String> {
    runtime(false)?.block_on(async {
        let pool = url.connect(1).await.map_err(|err| err.to_string())?;
        let applied = gitops::read_applied(&pool).await;
        pool.close().await;
        applied.map_err(|err: GitopsError| err.to_string())
    })
}

fn run_plan(args: &PlanArgs) -> ExitCode {
    // Without a database the plan is against nothing: every resource is a creation.
    let applied = match DatabaseUrl::from_env(serve::ENV_DATABASE_URL) {
        Ok(url) => match applied_state(&url) {
            Ok(applied) => applied,
            Err(message) => {
                eprintln!("plan failed: {message}");
                return ExitCode::from(2);
            }
        },
        Err(_) => AppliedState::default(),
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let outcome = gitops::plan_dir(&args.config_dir, &args.policies, &applied, now);
    match &outcome {
        PlanOutcome::Planned(report) => match to_json(report) {
            Ok(json) => println!("{json}"),
            Err(message) => {
                eprintln!("plan failed: {message}");
                return ExitCode::from(2);
            }
        },
        PlanOutcome::Violations(violations) => {
            for violation in violations {
                eprintln!(
                    "{} {}: {}",
                    violation.rule_id, violation.resource, violation.reason
                );
            }
            eprintln!("plan refused: {} violation(s)", violations.len());
        }
        PlanOutcome::Failed(reason) => eprintln!("plan failed: {reason}"),
    }
    ExitCode::from(outcome.exit_code())
}

fn run_drift(config_dir: &Path) -> ExitCode {
    let report = DatabaseUrl::from_env(serve::ENV_DATABASE_URL)
        .map_err(|err| err.to_string())
        .and_then(|url| applied_state(&url))
        .and_then(|applied| gitops::drift_dir(config_dir, &applied).map_err(|e| e.to_string()))
        .and_then(|report| Ok((to_json(&report)?, report.exit_code())));
    match report {
        Ok((json, code)) => {
            println!("{json}");
            ExitCode::from(code)
        }
        Err(message) => {
            eprintln!("drift failed: {message}");
            ExitCode::from(REFUSED)
        }
    }
}

fn run_serve(args: ServeArgs) -> ExitCode {
    // Logs go to standard error; `RUSTSSO_LOG` takes a level (`info` by default).
    let level = std::env::var("RUSTSSO_LOG")
        .ok()
        .and_then(|level| level.parse::<tracing::Level>().ok())
        .unwrap_or(tracing::Level::INFO);
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        .init();
    let served = ServeSettings::resolve(
        args.config_dir,
        args.secrets_dir,
        args.base_url,
        args.listen,
    )
    .map_err(|err| err.to_string())
    .and_then(|settings| {
        runtime(true)?
            .block_on(serve::run(settings))
            .map_err(|err| err.to_string())
    });
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("serve refused to start: {message}");
            ExitCode::from(REFUSED)
        }
    }
}

fn run_verify(args: &VerifyArgs) -> ExitCode {
    debug_assert!(args.all);
    let consent = if args.allow_ephemeral_ddl {
        verify::Consent::EphemeralDdlAllowed
    } else {
        verify::Consent::Missing
    };
    let report = DatabaseUrl::from_env(serve::ENV_DATABASE_URL)
        .map_err(|err| err.to_string())
        .and_then(|url| {
            runtime(true)?
                .block_on(verify::run_all(&url, &args.config_dir, consent))
                .map_err(|err| err.to_string())
        });
    match report {
        Ok(report) => {
            if args.json {
                match to_json(&report) {
                    Ok(json) => println!("{json}"),
                    Err(message) => {
                        eprintln!("verify failed: {message}");
                        return ExitCode::from(REFUSED);
                    }
                }
            } else {
                print!("{}", report.render_text());
            }
            if report.passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(REFUSED)
            }
        }
        Err(message) => {
            eprintln!("verify could not run: {message}");
            ExitCode::from(2)
        }
    }
}

/// Reads an input file. A refusal names the kind of file (`what`), never the path or the
/// content: both are whatever the caller typed.
fn read(path: &Path, what: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|err| format!("the {what} file cannot be read: {}", err.kind()))
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path, what: &str) -> Result<T, String> {
    // The parser's message can quote the input, so it is not passed on.
    serde_json::from_slice(&read(path, what)?).map_err(|_| format!("not a {what} file"))
}

fn read_key(path: &Path) -> Result<CustodianKey, String> {
    let bytes = Zeroizing::new(read(path, "custodian key")?);
    CustodianKey::from_pkcs8(&bytes).map_err(|err| err.to_string())
}

/// Writes `content` to a new file at `path` that only its owner can read or write.
///
/// `O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0600`: an existing file, or a link somebody
/// put at that path, is an error and is neither overwritten nor followed, and the file is
/// never readable by others, not even between creation and the write.
#[cfg(unix)]
fn write_protected(path: &Path, content: &[u8]) -> Result<(), String> {
    use std::io::Write as _;

    use rustix::fs::{Mode, OFlags, open};

    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = open(path, flags, Mode::RUSR | Mode::WUSR).map_err(|err| {
        let why = std::io::Error::from(err).kind();
        format!("the output file cannot be created (it must not exist yet): {why}")
    })?;
    let mut file = fs::File::from(fd);
    file.write_all(content)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|err| format!("the output file cannot be written: {}", err.kind()))
}

#[cfg(not(unix))]
fn write_protected(_path: &Path, _content: &[u8]) -> Result<(), String> {
    Err("this platform cannot create a file only its owner can read".to_owned())
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|_| "could not encode the output".to_owned())
}

fn run_break_glass(command: BreakGlassCommand) -> Result<String, String> {
    let refused = |err: BreakGlassError| err.to_string();
    let now = OffsetDateTime::now_utc();
    match command {
        BreakGlassCommand::Challenge(args) => {
            let incident_ref = IncidentRef::parse(&args.incident_ref).map_err(refused)?;
            let ttl = Duration::seconds(i64::from(args.ttl_sec));
            let challenge = Challenge::new(&args.realm, args.subject, incident_ref, now, ttl)
                .map_err(refused)?;
            to_json(&challenge)
        }
        BreakGlassCommand::PublicKey { key_file } => Ok(read_key(&key_file)?.public_key()),
        BreakGlassCommand::Sign(args) => {
            // Parsing validated every field, so what is shown here is identifiers only.
            let challenge: Challenge = read_json(&args.challenge, "challenge")?;
            let key = read_key(&args.key_file)?;
            let signature = key.sign(&args.key_id, &challenge, now).map_err(refused)?;
            write_protected(&args.out, to_json(&signature)?.as_bytes())?;
            // What the custodian has put their name to, and where it is. Not the signature:
            // together with one more it is a recovery, so it does not go to a terminal,
            // a scrollback buffer or a CI log.
            to_json(&serde_json::json!({
                "signed": true,
                "key_id": signature.key_id,
                "challenge_id": challenge.challenge_id,
                "subject_sub": challenge.subject_sub,
                "incident_ref": challenge.incident_ref,
                "action": break_glass::ACTION,
                "signature": "[REDACTED]",
                "written_to": args.out.display().to_string(),
                "file_mode": "0600",
            }))
        }
        BreakGlassCommand::Invoke(args) => invoke(&args),
    }
}

fn invoke(args: &InvokeArgs) -> Result<String, String> {
    let refused = |err: BreakGlassError| err.to_string();
    let incident_ref = IncidentRef::parse(&args.incident_ref).map_err(refused)?;
    // The custodians come from the deployment, never from an argument.
    let registry = DeploymentRegistry::load().map_err(refused)?;
    let challenge: Challenge = read_json(&args.challenge, "challenge")?;
    let signatures = args
        .signatures
        .iter()
        .map(|path| read_json::<CustodianSignature>(path, "custodian signature"))
        .collect::<Result<Vec<_>, _>>()?;

    let database_url = Zeroizing::new(
        std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is not set".to_owned())?,
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "could not start the runtime".to_owned())?;
    let receipt = runtime.block_on(async {
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(&database_url)
            .await
            .map_err(|err| refused(err.into()))?;
        break_glass::invoke(&pool, &registry, &challenge, &signatures, &incident_ref)
            .await
            .map_err(refused)
    })?;
    to_json(&receipt)
}
