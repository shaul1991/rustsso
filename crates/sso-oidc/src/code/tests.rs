use std::collections::BTreeSet;
use std::time::Duration as StdDuration;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{
    CODE_TTL, CodeGrant, CodeLimits, Consumed, FirstRedemption, IssueError, RATE_WINDOW,
    REDEEMED_TTL, RealmCodes, SWEEP_BUDGET,
};

const T0: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

fn grant(sub: Uuid) -> CodeGrant {
    CodeGrant {
        client_id: "app".to_owned(),
        redirect_uri: "https://app.example.com/cb".to_owned(),
        code_challenge: "c".repeat(43),
        sub,
        session_version: 1,
        family_id: Uuid::now_v7(),
        scope: BTreeSet::new(),
        nonce: None,
        auth_time: T0,
        acr: None,
        amr: Vec::new(),
        sid: None,
        locale: "ko-KR".to_owned(),
        resource: None,
        dpop_jkt: None,
    }
}

fn store(limits: CodeLimits) -> RealmCodes {
    RealmCodes::new(limits)
}

/// The store does not look inside a code: any unique string will do here.
trait IssueFresh {
    fn issue_fresh(&self, grant: CodeGrant, now: OffsetDateTime) -> Result<String, IssueError>;
}

impl IssueFresh for RealmCodes {
    fn issue_fresh(&self, grant: CodeGrant, now: OffsetDateTime) -> Result<String, IssueError> {
        let code = Uuid::now_v7().to_string();
        self.issue(&code, grant, now).map(|()| code)
    }
}

fn replayed(consumed: Consumed) -> FirstRedemption {
    match consumed {
        Consumed::Replayed { first } => first,
        other => panic!("expected a replay, got {other:?}"),
    }
}

fn fresh(consumed: Consumed) -> (Box<CodeGrant>, super::Redeeming) {
    match consumed {
        Consumed::Fresh { grant, redeeming } => (grant, redeeming),
        other => panic!("expected a first presentation, got {other:?}"),
    }
}

#[test]
fn code_is_single_use() {
    let codes = store(CodeLimits::default());
    let issued = grant(Uuid::now_v7());
    let family_id = issued.family_id;
    let code = codes.issue_fresh(issued, T0).unwrap();

    let (grant, _redeeming) = fresh(codes.consume("app", &code, T0));
    assert_eq!(grant.family_id, family_id);
    for _ in 0..2 {
        replayed(codes.consume("app", &code, T0));
    }
}

#[test]
fn code_expires_after_sixty_seconds() {
    let codes = store(CodeLimits::default());
    let sub = Uuid::now_v7();
    let (first, second) = (
        codes.issue_fresh(grant(sub), T0).unwrap(),
        codes.issue_fresh(grant(sub), T0).unwrap(),
    );
    let last_valid = T0 + CODE_TTL - Duration::seconds(1);
    assert!(matches!(
        codes.consume("app", &first, last_valid),
        Consumed::Fresh { .. }
    ));
    assert!(matches!(
        codes.consume("app", &second, T0 + CODE_TTL),
        Consumed::Unknown
    ));
    assert!(matches!(
        codes.consume("app", "never-issued", T0),
        Consumed::Unknown
    ));
}

/// Blocker 4: a presentation by another client neither spends a pending code nor counts as
/// a replay of a spent one.
#[test]
fn another_client_cannot_spend_or_replay_a_code() {
    let codes = store(CodeLimits::default());
    let code = codes.issue_fresh(grant(Uuid::now_v7()), T0).unwrap();

    assert!(matches!(
        codes.consume("other-app", &code, T0),
        Consumed::Unknown
    ));
    let (_, redeeming) = fresh(codes.consume("app", &code, T0));
    drop(redeeming);
    assert!(matches!(
        codes.consume("other-app", &code, T0),
        Consumed::Unknown
    ));
    assert!(matches!(
        codes.consume("app", &code, T0),
        Consumed::Replayed { .. }
    ));
}

/// Blocker 4: a replay waits until the first redemption is over, however early it arrives
/// and however that redemption ends.
#[tokio::test]
async fn replay_waits_for_the_first_redemption_to_finish() {
    let codes = store(CodeLimits::default());
    let code = codes.issue_fresh(grant(Uuid::now_v7()), T0).unwrap();
    let (_, redeeming) = fresh(codes.consume("app", &code, T0));

    // Still running: neither replay gets past the wait.
    let mut early = Box::pin(replayed(codes.consume("app", &code, T0)).finished());
    let mut also_early = Box::pin(replayed(codes.consume("app", &code, T0)).finished());
    let pause = StdDuration::from_millis(50);
    assert!(tokio::time::timeout(pause, &mut early).await.is_err());
    assert!(tokio::time::timeout(pause, &mut also_early).await.is_err());

    // Over (returned, failed or cancelled: the guard is dropped either way).
    drop(redeeming);
    early.await;
    also_early.await;
    // And a replay that arrives afterwards does not wait at all.
    let late = replayed(codes.consume("app", &code, T0)).finished();
    tokio::time::timeout(pause, late).await.unwrap();
}

/// Audit round 2, blocker 1: a redeemed code is remembered here only for a while. Forgetting
/// it is safe because replay detection rests on the database, and it never happens to make
/// room: see `redeemed_codes_are_never_dropped_to_make_room`.
#[test]
fn redeemed_code_is_remembered_for_five_minutes() {
    let codes = store(CodeLimits::default());
    let code = codes.issue_fresh(grant(Uuid::now_v7()), T0).unwrap();
    fresh(codes.consume("app", &code, T0));

    // Unrelated traffic and sweeps in between.
    for step in 0..200 {
        let at = T0 + Duration::seconds(step);
        let other = codes.issue_fresh(grant(Uuid::now_v7()), at).unwrap();
        fresh(codes.consume("app", &other, at));
    }
    replayed(codes.consume("app", &code, T0 + REDEEMED_TTL - Duration::seconds(1)));
    assert!(matches!(
        codes.consume("app", &code, T0 + REDEEMED_TTL),
        Consumed::Unknown
    ));
}

/// Blocker 5: the realm-wide entry limit fails closed, and frees up as codes expire.
#[test]
fn realm_entry_limit_fails_closed() {
    let limits = CodeLimits {
        max_pending: 3,
        ..CodeLimits::default()
    };
    let codes = store(limits);
    for _ in 0..3 {
        codes.issue_fresh(grant(Uuid::now_v7()), T0).unwrap();
    }
    assert_eq!(
        codes.issue_fresh(grant(Uuid::now_v7()), T0),
        Err(IssueError::Capacity)
    );
    // Redeeming does not make room within the same minute: the limit also caps the rate.
    assert_eq!(
        codes.issue_fresh(grant(Uuid::now_v7()), T0 + CODE_TTL - Duration::seconds(1)),
        Err(IssueError::Capacity)
    );
    assert!(
        codes
            .issue_fresh(grant(Uuid::now_v7()), T0 + CODE_TTL)
            .is_ok()
    );
    assert_eq!(codes.sizes().0, 1);
}

/// Blocker 5: so does the byte limit.
#[test]
fn realm_byte_limit_fails_closed() {
    let mut big = grant(Uuid::now_v7());
    big.nonce = Some("n".repeat(255));
    let weight = big.weight();
    let limits = CodeLimits {
        max_pending_bytes: weight * 2,
        ..CodeLimits::default()
    };
    let codes = store(limits);
    let next = || {
        let mut grant = grant(Uuid::now_v7());
        grant.nonce = Some("n".repeat(255));
        grant
    };
    let first = codes.issue_fresh(next(), T0).unwrap();
    codes.issue_fresh(next(), T0).unwrap();
    assert_eq!(codes.sizes().3, weight * 2);
    assert_eq!(codes.issue_fresh(next(), T0), Err(IssueError::Capacity));
    // Redeeming a code gives its bytes back.
    fresh(codes.consume("app", &first, T0));
    assert_eq!(codes.sizes().3, weight);
    assert!(codes.issue_fresh(next(), T0).is_ok());
}

/// Blocker 5: one subject cannot hold many codes or ask for them quickly, and does not
/// affect anyone else.
#[test]
fn per_subject_limits_fail_closed() {
    let limits = CodeLimits {
        max_active_per_subject: 2,
        max_issued_per_subject_per_minute: 3,
        ..CodeLimits::default()
    };
    let codes = store(limits);
    let (greedy, other) = (Uuid::now_v7(), Uuid::now_v7());

    let first = codes.issue_fresh(grant(greedy), T0).unwrap();
    codes.issue_fresh(grant(greedy), T0).unwrap();
    assert_eq!(
        codes.issue_fresh(grant(greedy), T0),
        Err(IssueError::RateLimited)
    );
    assert!(codes.issue_fresh(grant(other), T0).is_ok());

    // Redeeming one frees a slot, until the per-minute rate is used up.
    fresh(codes.consume("app", &first, T0));
    let third = codes.issue_fresh(grant(greedy), T0).unwrap();
    fresh(codes.consume("app", &third, T0));
    assert_eq!(
        codes.issue_fresh(grant(greedy), T0),
        Err(IssueError::RateLimited)
    );
    let still_limited = T0 + RATE_WINDOW - Duration::seconds(1);
    assert_eq!(
        codes.issue_fresh(grant(greedy), still_limited),
        Err(IssueError::RateLimited)
    );
    assert!(codes.issue_fresh(grant(greedy), T0 + RATE_WINDOW).is_ok());
}

/// Blocker 5: expiry is collected a bounded number at a time and leaves nothing behind.
#[test]
fn expiry_is_collected_in_bounded_steps_and_leaves_nothing_behind() {
    let codes = store(CodeLimits::default());
    let total = SWEEP_BUDGET * 3;
    for index in 0..total {
        let code = codes.issue_fresh(grant(Uuid::now_v7()), T0).unwrap();
        if index % 2 == 0 {
            fresh(codes.consume("app", &code, T0));
        }
    }
    assert_eq!(codes.sizes().0, total);

    // One call removes at most SWEEP_BUDGET expired codes (and adds its own).
    let later = T0 + CODE_TTL;
    codes.issue_fresh(grant(Uuid::now_v7()), later).unwrap();
    let (entries, pending, ..) = codes.sizes();
    assert_eq!(pending, total - SWEEP_BUDGET + 1);
    assert!(
        entries > total / 2,
        "more than one bounded step was taken: {entries}"
    );

    // Once everything has expired, a few calls drain the store completely.
    let much_later = later + Duration::minutes(10);
    for _ in 0..=total / SWEEP_BUDGET {
        assert!(matches!(
            codes.consume("app", "x", much_later),
            Consumed::Unknown
        ));
    }
    assert_eq!(codes.sizes(), (0, 0, 0, 0));
}

/// Audit round 2, blocker 1: at the limit of remembered redemptions nothing is dropped.
/// New codes are refused instead, until remembered ones age out.
#[test]
fn redeemed_codes_are_never_dropped_to_make_room() {
    let limits = CodeLimits {
        max_tombstones: 2,
        ..CodeLimits::default()
    };
    let codes = store(limits);
    // Three codes are out before the limit is reached, and all three get redeemed.
    let issued: Vec<String> = (0..3)
        .map(|_| codes.issue_fresh(grant(Uuid::now_v7()), T0).unwrap())
        .collect();
    for code in &issued {
        fresh(codes.consume("app", code, T0));
    }
    assert_eq!(codes.sizes().0, 3);

    // Full: no new code, for anyone, and every redeemed code is still recognized.
    for _ in 0..3 {
        assert_eq!(
            codes.issue_fresh(grant(Uuid::now_v7()), T0),
            Err(IssueError::Capacity)
        );
    }
    let almost = T0 + REDEEMED_TTL - Duration::seconds(1);
    assert_eq!(
        codes.issue_fresh(grant(Uuid::now_v7()), almost),
        Err(IssueError::Capacity)
    );
    for code in &issued {
        replayed(codes.consume("app", code, almost));
    }
    assert_eq!(codes.sizes().0, 3);

    // Aged out: issuing works again.
    assert!(
        codes
            .issue_fresh(grant(Uuid::now_v7()), T0 + REDEEMED_TTL)
            .is_ok()
    );
    assert_eq!(codes.sizes().0, 1);
}
