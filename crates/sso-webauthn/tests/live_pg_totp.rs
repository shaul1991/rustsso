//! TOTP against the RFC test vectors and a live PostgreSQL 16.
//!
//! `DATABASE_URL` must name a role that owns the schema and may create roles (a superuser in
//! CI). The service itself connects as the non-superuser role `rustsso_app`.
//!
//! Without `DATABASE_URL` at build time the database tests are reported as ignored. In CI
//! that is a failure: see `live_tests_are_not_skipped_in_ci`.

use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_storage::{DbRole, begin_realm_tx, provision_login_role, run_migrations};
use sso_webauthn::{
    TOTP_LOCKOUT, TOTP_MAX_FAILED_ATTEMPTS, TotpError, TotpKeyring, TotpService, TotpState,
    TotpStatus, hotp_sha1, totp_sha1,
};
use time::OffsetDateTime;
use tokio::sync::OnceCell;
use uuid::Uuid;

// Realms of this test binary, so that it never changes the rows other tests rely on.
const REALM: &str = "totp-one";
const OTHER_REALM: &str = "totp-two";

const KEY_1: [u8; 32] = *b"totp test key one, 32 bytes long";
const KEY_2: [u8; 32] = *b"totp test key two, 32 bytes long";
/// 20 seconds into a time step.
const T0: i64 = 1_900_000_010;

static APP_PASSWORD: OnceCell<String> = OnceCell::const_new();

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must point at a PostgreSQL 16 database")
}

/// Migrates, seeds this binary's realms and enables login for `rustsso_app`, once.
async fn app_pool(max_connections: u32) -> PgPool {
    let password = APP_PASSWORD
        .get_or_init(|| async {
            let admin = PgPool::connect(&database_url()).await.expect("connect");
            run_migrations(&admin).await.expect("apply migrations");
            sqlx::query(
                "INSERT INTO realms \
                     (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery) \
                 VALUES ('totp-one', 'ecosystem', 'optional_step_up', 3600, TRUE), \
                        ('totp-two', 'ecosystem', 'optional_step_up', 3600, TRUE) \
                 ON CONFLICT (realm_id) DO NOTHING",
            )
            .execute(&admin)
            .await
            .expect("seed realms");
            let password = Uuid::new_v4().simple().to_string();
            provision_login_role(&admin, DbRole::App, &password)
                .await
                .unwrap();
            admin.close().await;
            password
        })
        .await;
    let options = PgConnectOptions::from_str(&database_url())
        .expect("parse DATABASE_URL")
        .username(DbRole::App.name())
        .password(password);
    PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options)
        .await
        .expect("connect as rustsso_app")
}

/// A clock the test moves.
#[derive(Clone)]
struct Clock(Arc<AtomicI64>);

impl Clock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }

    fn advance(&self, secs: i64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

struct Harness {
    app: PgPool,
    clock: Clock,
    totp: TotpService,
}

impl Harness {
    async fn new() -> Self {
        let app = app_pool(6).await;
        let clock = Clock(Arc::new(AtomicI64::new(T0)));
        let totp = Self::service(&app, &clock, TotpKeyring::new("k1", &KEY_1).unwrap());
        Self { app, clock, totp }
    }

    fn service(app: &PgPool, clock: &Clock, keyring: TotpKeyring) -> TotpService {
        let clock = clock.clone();
        TotpService::new(app.clone(), keyring)
            .with_clock(move || OffsetDateTime::from_unix_timestamp(clock.now()).unwrap())
    }

    async fn seed_subject(&self, realm: &str) -> Uuid {
        let sub = Uuid::now_v7();
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        sqlx::query(
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
             VALUES ($1, $2, 'active', 'KR', 'KR')",
        )
        .bind(sub)
        .bind(realm)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        sub
    }

    /// Starts an enrolment and returns the secret the authenticator app would hold.
    async fn start(&self, realm: &str, sub: Uuid) -> Vec<u8> {
        let provisioning = self
            .totp
            .start_enrollment(realm, sub, "rustsso", "user@example.com")
            .await
            .unwrap();
        base32_decode(provisioning.secret_base32())
    }

    /// An enrolment confirmed with the code of the current step.
    async fn enroll(&self, realm: &str, sub: Uuid) -> Vec<u8> {
        let secret = self.start(realm, sub).await;
        let code = self.code(&secret, 0);
        self.totp
            .confirm_enrollment(realm, sub, &code)
            .await
            .unwrap();
        secret
    }

    /// The code of the time step `steps` away from the current one.
    fn code(&self, secret: &[u8], steps: i64) -> String {
        let at = u64::try_from(self.clock.now() + 30 * steps).unwrap();
        format!("{:06}", totp_sha1(secret, at, 6))
    }

    /// A code that is wrong for every step near the current one.
    fn wrong_code(&self, secret: &[u8]) -> String {
        let near: Vec<String> = (-3..=3).map(|steps| self.code(secret, steps)).collect();
        (0..10)
            .map(|n| format!("{n:06}"))
            .find(|code| !near.contains(code))
            .unwrap()
    }

    /// `(secret_ciphertext, secret_nonce, key_id)` as stored.
    async fn stored(&self, realm: &str, sub: Uuid) -> (Vec<u8>, Vec<u8>, String) {
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        sqlx::query_as(
            "SELECT secret_ciphertext, secret_nonce, key_id FROM totp_enrollments \
             WHERE subject_id = $1",
        )
        .bind(sub)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    }

    /// Overwrites what is stored for `sub` with `row`, as someone with write access to the
    /// table could.
    async fn overwrite(&self, realm: &str, sub: Uuid, row: &(Vec<u8>, Vec<u8>, String)) {
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        let updated = sqlx::query(
            "UPDATE totp_enrollments \
             SET secret_ciphertext = $2, secret_nonce = $3, key_id = $4 WHERE subject_id = $1",
        )
        .bind(sub)
        .bind(&row.0)
        .bind(&row.1)
        .bind(&row.2)
        .execute(&mut *tx)
        .await
        .unwrap();
        assert_eq!(updated.rows_affected(), 1);
        tx.commit().await.unwrap();
    }

    /// The TOTP audit events about `sub`, oldest first, as `type/outcome`.
    async fn audit_trail(&self, realm: &str, sub: Uuid) -> Vec<String> {
        let mut tx = begin_realm_tx(&self.app, realm).await.unwrap();
        sqlx::query_scalar(
            "SELECT event_type || '/' || outcome FROM audit_events \
             WHERE subject_sub = $1 AND event_type LIKE 'totp.%' ORDER BY event_id",
        )
        .bind(sub)
        .fetch_all(&mut *tx)
        .await
        .unwrap()
    }
}

/// RFC 4648 Base32 without padding, written independently of the encoder under test.
fn base32_decode(text: &str) -> Vec<u8> {
    let (mut buffer, mut bits, mut out) = (0_u32, 0_u32, Vec::new());
    for symbol in text.bytes() {
        let value = match symbol {
            b'A'..=b'Z' => symbol - b'A',
            b'2'..=b'7' => symbol - b'2' + 26,
            other => panic!("not Base32: {other:#x}"),
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).unwrap());
        }
    }
    out
}

fn assert_err<T: std::fmt::Debug>(result: Result<T, TotpError>, expected: &str) {
    let rendered = format!("{:?}", result.expect_err(expected));
    assert!(
        rendered.starts_with(expected),
        "{rendered} is not {expected}"
    );
}

#[test]
fn live_tests_are_not_skipped_in_ci() {
    if std::env::var_os("CI").is_some() {
        assert!(
            cfg!(live_pg) && std::env::var_os("DATABASE_URL").is_some(),
            "CI must run the live PostgreSQL tests: DATABASE_URL was not set at build and run time"
        );
    }
}

#[test]
fn rfc_4226_and_rfc_6238_test_vectors() {
    let secret = b"12345678901234567890";
    // RFC 4226, Appendix D.
    let hotp = [
        755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871, 520_489,
    ];
    for (counter, expected) in (0..).zip(hotp) {
        assert_eq!(hotp_sha1(secret, counter, 6), expected, "counter {counter}");
    }
    // RFC 6238, Appendix B, the SHA1 rows.
    for (time, expected) in [
        (59, 94_287_082),
        (1_111_111_109, 7_081_804),
        (1_111_111_111, 14_050_471),
        (1_234_567_890, 89_005_924),
        (2_000_000_000, 69_279_037),
        (20_000_000_000, 65_353_130),
    ] {
        assert_eq!(totp_sha1(secret, time, 8), expected, "time {time}");
        // Six digits are the low six of the eight.
        assert_eq!(totp_sha1(secret, time, 6), expected % 1_000_000);
    }
}

#[test]
fn keyring_takes_real_keys_only_and_prints_none() {
    for key in [&[0_u8; 32][..], &[0xff; 32], &KEY_1[..31], &[]] {
        assert_err(TotpKeyring::new("k1", key), "InvalidConfig");
    }
    for key_id in ["", "has space", "k/1", &"k".repeat(65)] {
        assert_err(TotpKeyring::new(key_id, &KEY_1), "InvalidConfig");
    }
    let keyring = TotpKeyring::new("k1", &KEY_1).unwrap();
    assert_err(keyring.with_decrypt_only("k1", &KEY_2), "InvalidConfig");

    let keyring = TotpKeyring::new("k2", &KEY_2)
        .unwrap()
        .with_decrypt_only("k1", &KEY_1)
        .unwrap();
    let rendered = format!("{keyring:?}");
    assert_eq!(rendered, r#"TotpKeyring { key_ids: ["k2", "k1"], .. }"#);
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
#[expect(clippy::too_many_lines, reason = "one scenario, many refusals")]
async fn enrolment_lifecycle_accepts_every_code_at_most_once() {
    let h = Harness::new().await;
    let sub = h.seed_subject(REALM).await;
    let not_enrolled = TotpStatus::default();
    assert_eq!(h.totp.get_status(REALM, sub).await.unwrap(), not_enrolled);
    assert_err(
        h.totp.verify_code(REALM, sub, "000000").await,
        "NotEnrolled",
    );
    assert_err(h.totp.disable_totp(REALM, sub).await, "NotEnrolled");

    // The secret is handed out once, in a value that does not print it.
    let issuer = "Rust SSO & Co";
    let account = "앨리스+mfa@example.com";
    for (issuer, account) in [
        ("", account),
        ("a:b", account),
        (issuer, " x"),
        (issuer, "x\n"),
    ] {
        let refused = h.totp.start_enrollment(REALM, sub, issuer, account).await;
        assert_err(refused, "InvalidInput");
    }
    let provisioning = h
        .totp
        .start_enrollment(REALM, sub, issuer, account)
        .await
        .unwrap();
    let base32 = provisioning.secret_base32().to_owned();
    let secret = base32_decode(&base32);
    assert_eq!((base32.len(), secret.len()), (32, 20));
    assert_eq!(
        provisioning.otpauth_uri(),
        format!(
            "otpauth://totp/Rust%20SSO%20%26%20Co:%EC%95%A8%EB%A6%AC%EC%8A%A4%2Bmfa%40example.com\
             ?secret={base32}&issuer=Rust%20SSO%20%26%20Co&algorithm=SHA1&digits=6&period=30"
        )
    );
    assert_eq!(format!("{provisioning:?}"), "[REDACTED]");
    assert_eq!(format!("{provisioning:#?}"), "[REDACTED]");
    let service = format!("{:?}", h.totp);
    assert!(service.contains(r#"key_ids: ["k1"]"#) && !service.contains(&base32));

    // At rest: 20 bytes + GCM tag under a 96-bit nonce, and not the secret itself.
    let (ciphertext, nonce, key_id) = h.stored(REALM, sub).await;
    assert_eq!(
        (ciphertext.len(), nonce.len(), key_id.as_str()),
        (36, 12, "k1")
    );
    assert!(
        !ciphertext
            .windows(4)
            .any(|w| secret.windows(4).any(|s| s == w))
    );

    // Pending: nothing is accepted but the confirmation, and only with a right code.
    let pending = h.totp.get_status(REALM, sub).await.unwrap();
    assert_eq!(
        (pending.enrolled, pending.status),
        (false, Some(TotpState::Pending))
    );
    assert_err(
        h.totp.verify_code(REALM, sub, &h.code(&secret, 0)).await,
        "NotEnrolled",
    );
    for malformed in [
        "",
        "12345",
        "1234567",
        "12345a",
        "+12345",
        "12 345",
        "１２３４５６",
    ] {
        assert_err(
            h.totp.confirm_enrollment(REALM, sub, malformed).await,
            "InvalidInput",
        );
    }
    let wrong = h.wrong_code(&secret);
    let refused = h.totp.confirm_enrollment(REALM, sub, &wrong).await;
    assert!(!format!("{refused:?}").contains(&wrong));
    assert_err(refused, "InvalidCode");
    let confirmation = h.code(&secret, 0);
    h.totp
        .confirm_enrollment(REALM, sub, &confirmation)
        .await
        .unwrap();

    let active = h.totp.get_status(REALM, sub).await.unwrap();
    let now = OffsetDateTime::from_unix_timestamp(T0).unwrap();
    assert_eq!(
        (active.enrolled, active.status),
        (true, Some(TotpState::Active))
    );
    assert_eq!(active.confirmed_at, Some(now));
    assert_eq!(
        active.last_used_at.map(OffsetDateTime::unix_timestamp),
        Some(T0 - 20)
    );
    assert_err(
        h.totp.confirm_enrollment(REALM, sub, &confirmation).await,
        "NoPendingEnrollment",
    );
    let again = h.totp.start_enrollment(REALM, sub, issuer, account).await;
    assert_err(again, "AlreadyActive");

    // The confirmation code is spent; the next step's code works, once.
    assert_err(
        h.totp.verify_code(REALM, sub, &confirmation).await,
        "InvalidCode",
    );
    h.clock.advance(30);
    let code = h.code(&secret, 0);
    h.totp.verify_code(REALM, sub, &code).await.unwrap();
    assert_err(h.totp.verify_code(REALM, sub, &code).await, "InvalidCode");
    assert_err(
        h.totp.verify_code(REALM, sub, &confirmation).await,
        "InvalidCode",
    );

    // Skew: one step ahead is accepted, which spends the steps before it; two is too far.
    assert_err(
        h.totp.verify_code(REALM, sub, &h.code(&secret, 2)).await,
        "InvalidCode",
    );
    h.totp
        .verify_code(REALM, sub, &h.code(&secret, 1))
        .await
        .unwrap();
    h.clock.advance(30);
    assert_err(
        h.totp.verify_code(REALM, sub, &h.code(&secret, 0)).await,
        "InvalidCode",
    );
    // One step behind is accepted too, unless the service is told not to.
    h.clock.advance(60);
    let strict = Harness::service(&h.app, &h.clock, TotpKeyring::new("k1", &KEY_1).unwrap());
    let strict = strict.with_skew_steps(0).unwrap();
    let late = h.code(&secret, -1);
    assert_err(strict.verify_code(REALM, sub, &late).await, "InvalidCode");
    h.totp.verify_code(REALM, sub, &late).await.unwrap();
    assert_err(strict.clone().with_skew_steps(3), "InvalidConfig");

    // The other realm sees neither the subject nor the enrolment.
    assert_eq!(
        h.totp.get_status(OTHER_REALM, sub).await.unwrap(),
        not_enrolled
    );
    let code = h.code(&secret, 0);
    assert_err(
        h.totp.verify_code(OTHER_REALM, sub, &code).await,
        "SubjectNotFound",
    );
    assert_err(
        h.totp.disable_totp(OTHER_REALM, sub).await,
        "SubjectNotFound",
    );

    // Disabling destroys the stored secret; a new enrolment gets a new one.
    h.totp.disable_totp(REALM, sub).await.unwrap();
    assert_err(h.totp.verify_code(REALM, sub, &code).await, "NotEnrolled");
    assert_err(h.totp.disable_totp(REALM, sub).await, "NotEnrolled");
    assert_eq!(
        h.stored(REALM, sub).await,
        (vec![], vec![], "k1".to_owned())
    );
    let disabled = h.totp.get_status(REALM, sub).await.unwrap();
    assert_eq!(
        (disabled.enrolled, disabled.status),
        (false, Some(TotpState::Disabled))
    );
    let new_secret = h.start(REALM, sub).await;
    assert_ne!(new_secret, secret);
    let restarted = h.totp.get_status(REALM, sub).await.unwrap();
    assert_eq!(
        (restarted.status, restarted.confirmed_at),
        (Some(TotpState::Pending), None)
    );
    assert_eq!(
        (restarted.last_used_at, restarted.locked_until),
        (None, None)
    );

    // Every state change and every refusal after the row lock left an audit event.
    let allow = |event: &str| format!("totp.{event}/allow");
    let deny = |event: &str| format!("totp.{event}/deny");
    let mut expected = vec![allow("enrollment_started"), deny("enrollment_confirmed")];
    expected.extend([
        allow("enrollment_confirmed"),
        deny("verified"),
        allow("verified"),
    ]);
    expected.extend([
        deny("verified"),
        deny("verified"),
        deny("verified"),
        allow("verified"),
    ]);
    expected.extend([deny("verified"), deny("verified"), allow("verified")]);
    expected.extend([allow("disabled"), allow("enrollment_started")]);
    assert_eq!(h.audit_trail(REALM, sub).await, expected);
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn concurrent_verifications_of_one_code_let_exactly_one_through() {
    let h = Harness::new().await;
    let sub = h.seed_subject(REALM).await;
    let secret = h.enroll(REALM, sub).await;
    for _ in 0..5 {
        h.clock.advance(30);
        let code = h.code(&secret, 0);
        let attempts: Vec<_> = (0..4)
            .map(|_| {
                let (totp, code) = (h.totp.clone(), code.clone());
                tokio::spawn(async move { totp.verify_code(REALM, sub, &code).await })
            })
            .collect();
        let mut accepted = 0;
        for attempt in attempts {
            match attempt.await.unwrap() {
                Ok(()) => accepted += 1,
                Err(refusal) => assert_err::<()>(Err(refusal), "InvalidCode"),
            }
        }
        assert_eq!(accepted, 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn repeated_wrong_codes_lock_the_enrolment_for_a_while() {
    let h = Harness::new().await;
    let sub = h.seed_subject(REALM).await;
    let secret = h.enroll(REALM, sub).await;
    let wrong = h.wrong_code(&secret);

    // A right code in between starts the count over.
    for _ in 1..TOTP_MAX_FAILED_ATTEMPTS {
        assert_err(h.totp.verify_code(REALM, sub, &wrong).await, "InvalidCode");
    }
    h.clock.advance(30);
    h.totp
        .verify_code(REALM, sub, &h.code(&secret, 0))
        .await
        .unwrap();
    for _ in 0..TOTP_MAX_FAILED_ATTEMPTS {
        assert_eq!(
            h.totp.get_status(REALM, sub).await.unwrap().locked_until,
            None
        );
        assert_err(h.totp.verify_code(REALM, sub, &wrong).await, "InvalidCode");
    }

    // Locked: the right code is refused too, and the refusal names no code.
    let locked_until = OffsetDateTime::from_unix_timestamp(h.clock.now()).unwrap() + TOTP_LOCKOUT;
    let status = h.totp.get_status(REALM, sub).await.unwrap();
    assert_eq!(
        (status.enrolled, status.locked_until),
        (true, Some(locked_until))
    );
    h.clock.advance(30);
    let code = h.code(&secret, 0);
    let refused = h.totp.verify_code(REALM, sub, &code).await;
    assert!(
        matches!(refused, Err(TotpError::Locked { locked_until: until }) if until == locked_until)
    );
    assert!(!format!("{refused:?} {}", refused.as_ref().unwrap_err()).contains(&code));
    h.clock.advance(TOTP_LOCKOUT.whole_seconds() - 31);
    assert_err(
        h.totp.verify_code(REALM, sub, &h.code(&secret, 0)).await,
        "Locked",
    );
    let trail = h.audit_trail(REALM, sub).await;
    assert_eq!(trail.last().map(String::as_str), Some("totp.verified/deny"));

    // After the lock, codes are checked again, with a full set of attempts.
    h.clock.advance(1);
    assert_eq!(
        h.totp.get_status(REALM, sub).await.unwrap().locked_until,
        None
    );
    assert_err(h.totp.verify_code(REALM, sub, &wrong).await, "InvalidCode");
    h.totp
        .verify_code(REALM, sub, &h.code(&secret, 0))
        .await
        .unwrap();

    // A pending enrolment is locked the same way.
    let pending = h.seed_subject(REALM).await;
    let secret = h.start(REALM, pending).await;
    for _ in 0..TOTP_MAX_FAILED_ATTEMPTS {
        assert_err(
            h.totp.confirm_enrollment(REALM, pending, &wrong).await,
            "InvalidCode",
        );
    }
    let code = h.code(&secret, 0);
    assert_err(
        h.totp.confirm_enrollment(REALM, pending, &code).await,
        "Locked",
    );
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn stored_secret_is_bound_to_its_realm_subject_and_key_id() {
    let h = Harness::new().await;
    let donor = h.seed_subject(REALM).await;
    let donor_secret = h.start(REALM, donor).await;
    let donor_row = h.stored(REALM, donor).await;
    let donor_code = h.code(&donor_secret, 0);

    // The donor's ciphertext, nonce and key id on another subject, same realm or not.
    for realm in [REALM, OTHER_REALM] {
        let target = h.seed_subject(realm).await;
        let own_secret = h.start(realm, target).await;
        let own_row = h.stored(realm, target).await;
        h.overwrite(realm, target, &donor_row).await;
        let refused = h.totp.confirm_enrollment(realm, target, &donor_code).await;
        assert_err(refused, "SecretUnavailable");
        // Nothing was wrong with the target's own row.
        h.overwrite(realm, target, &own_row).await;
        let code = h.code(&own_secret, 0);
        h.totp
            .confirm_enrollment(realm, target, &code)
            .await
            .unwrap();
    }

    // A flipped bit, a key id the keyring lacks, and a key id that names the right key
    // bytes under another name.
    let (ciphertext, nonce, key_id) = donor_row.clone();
    let mut flipped = ciphertext.clone();
    flipped[0] ^= 1;
    let alias = Harness::service(
        &h.app,
        &h.clock,
        TotpKeyring::new("k1", &KEY_1)
            .unwrap()
            .with_decrypt_only("k1-alias", &KEY_1)
            .unwrap(),
    );
    for (service, tampered) in [
        (&h.totp, (flipped, nonce.clone(), key_id)),
        (
            &h.totp,
            (ciphertext.clone(), nonce.clone(), "k9".to_owned()),
        ),
        (&alias, (ciphertext, nonce, "k1-alias".to_owned())),
    ] {
        h.overwrite(REALM, donor, &tampered).await;
        let refused = service.confirm_enrollment(REALM, donor, &donor_code).await;
        assert_err(refused, "SecretUnavailable");
    }
    h.overwrite(REALM, donor, &donor_row).await;

    // Rotation: a keyring that encrypts with a new key still reads rows of the old one.
    let rotated = Harness::service(
        &h.app,
        &h.clock,
        TotpKeyring::new("k2", &KEY_2)
            .unwrap()
            .with_decrypt_only("k1", &KEY_1)
            .unwrap(),
    );
    rotated
        .confirm_enrollment(REALM, donor, &donor_code)
        .await
        .unwrap();
    let newcomer = h.seed_subject(REALM).await;
    rotated
        .start_enrollment(REALM, newcomer, "rustsso", "new@example.com")
        .await
        .unwrap();
    assert_eq!(h.stored(REALM, newcomer).await.2, "k2");
    let code = h.code(&donor_secret, 0);
    assert_err(
        h.totp.confirm_enrollment(REALM, newcomer, &code).await,
        "SecretUnavailable",
    );

    // No failed decryption was counted against, or recorded for, anyone: it rolled back.
    let trail = h.audit_trail(REALM, donor).await;
    assert_eq!(
        trail,
        [
            "totp.enrollment_started/allow",
            "totp.enrollment_confirmed/allow"
        ]
    );
}
