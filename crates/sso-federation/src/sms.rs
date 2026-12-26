//! SMS pumping defence (`SEC-23`): per-number, per-address and per-realm send limits.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use sqlx::PgPool;
use sso_crypto::SecretBytes;
use sso_domain::CountryCode;
use sso_storage::{AuditOutcome, begin_realm_tx};

use crate::Error;
use crate::error::SmsLimitScope;
use crate::keyed::{KeyedHasher, MonotonicClock, RealmShards, SystemClock};
use crate::store::{Audit, advisory_lock, audit};

const MINUTE: Duration = Duration::from_mins(1);
const HOUR: Duration = Duration::from_hours(1);

/// Default number of distinct phone numbers and client addresses tracked per realm.
pub const DEFAULT_TRACKED_KEYS: usize = 200_000;

/// A destination phone number in E.164 form. Wiped on drop; `Debug` prints `[REDACTED]`.
pub struct PhoneNumber(SecretBytes);

impl PhoneNumber {
    /// Accepts `+` followed by 8 to 15 digits, the first of which is not zero.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] for anything else. The input is not echoed.
    pub fn new(e164: &str) -> Result<Self, Error> {
        let valid = e164.strip_prefix('+').is_some_and(|digits| {
            (8..=15).contains(&digits.len())
                && !digits.starts_with('0')
                && digits.bytes().all(|b| b.is_ascii_digit())
        });
        if valid {
            Ok(Self(SecretBytes::from_slice(e164.as_bytes())))
        } else {
            Err(Error::InvalidInput("phone number"))
        }
    }
}

impl std::fmt::Debug for PhoneNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PhoneNumber([REDACTED])")
    }
}

/// The in-process limits. A limit of zero allows nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmsLimits {
    /// Sends to one phone number per minute.
    pub phone_per_minute: u32,
    /// Sends to one phone number per hour.
    pub phone_per_hour: u32,
    /// Sends requested by one client address per hour (IPv6: per /64).
    pub ip_per_hour: u32,
    /// Distinct phone numbers and addresses tracked per realm before sends are refused.
    pub tracked_keys: usize,
}

impl Default for SmsLimits {
    fn default() -> Self {
        Self {
            phone_per_minute: 1,
            phone_per_hour: 5,
            ip_per_hour: 20,
            tracked_keys: DEFAULT_TRACKED_KEYS,
        }
    }
}

/// One send request.
#[derive(Debug, Clone, Copy)]
pub struct SmsRequest<'a> {
    /// The realm the code is sent for.
    pub realm: &'a str,
    /// Whether the realm's declared configuration enables the `sms_otp` method.
    pub sms_otp_enabled: bool,
    /// The destination.
    pub phone: &'a PhoneNumber,
    /// The address the request came from.
    pub client_ip: IpAddr,
    /// The destination's country, which selects the `sms_rate_buckets` row.
    pub destination_country: &'a CountryCode,
}

/// A send that passed every limit and has been counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmsPermit {
    /// Sends counted today (UTC) for the realm and destination country, this one included.
    pub sent_today_to_country: i32,
}

/// Fixed-window counters for one window length. Every window lasts the same time, so the
/// queue of expiries is ordered and expired windows are reclaimed from its front in O(1).
struct Windows {
    length: Duration,
    limit: u32,
    counts: HashMap<[u8; 32], (Instant, u32)>,
    expiries: VecDeque<(Instant, [u8; 32])>,
}

impl Windows {
    fn new(length: Duration, limit: u32) -> Self {
        Self {
            length,
            limit,
            counts: HashMap::new(),
            expiries: VecDeque::new(),
        }
    }

    fn reclaim(&mut self, now: Instant) {
        while let Some((expires, key)) = self.expiries.front().copied() {
            if expires > now {
                break;
            }
            self.expiries.pop_front();
            if self
                .counts
                .get(&key)
                .is_some_and(|(end, _)| *end == expires)
            {
                self.counts.remove(&key);
            }
        }
    }

    fn exhausted(&self, key: &[u8; 32]) -> bool {
        self.counts
            .get(key)
            .map_or(self.limit == 0, |(_, count)| *count >= self.limit)
    }

    fn has_room_for(&self, key: &[u8; 32], capacity: usize) -> bool {
        self.counts.contains_key(key) || self.counts.len() < capacity
    }

    fn count(&mut self, key: [u8; 32], now: Instant) {
        let window = self.counts.entry(key).or_insert_with(|| {
            let expires = now + self.length;
            self.expiries.push_back((expires, key));
            (expires, 0)
        });
        window.1 += 1;
    }
}

/// The counters of one realm, under one lock.
struct RealmWindows {
    phone_minute: Windows,
    phone_hour: Windows,
    ip_hour: Windows,
    /// When each scope last wrote an audit event, and how many refusals went unrecorded
    /// since.
    audited: HashMap<SmsLimitScope, (Instant, u64)>,
}

impl RealmWindows {
    fn new(limits: &SmsLimits) -> Self {
        Self {
            phone_minute: Windows::new(MINUTE, limits.phone_per_minute),
            phone_hour: Windows::new(HOUR, limits.phone_per_hour),
            ip_hour: Windows::new(HOUR, limits.ip_per_hour),
            audited: HashMap::new(),
        }
    }
}

/// Decides whether an SMS one-time code may be sent, and counts it.
///
/// Checks, in order, each of which refuses on its own:
///
/// 1. the realm must have `sms_otp` enabled, else 403;
/// 2. the destination number, per minute and per hour, else 429;
/// 3. the requesting address, per hour, else 429;
/// 4. the realm's `sms_daily_cap` for the UTC day, else 429.
///
/// The daily cap is the circuit breaker against SMS pumping and is kept in PostgreSQL
/// (`sms_rate_buckets`), so it holds across every server process: the count is raised by one
/// atomic `INSERT ... ON CONFLICT DO UPDATE ... RETURNING` that only succeeds while the
/// realm's total for the day is below the cap. A realm whose cap is zero sends nothing.
///
/// The per-number and per-address windows are kept in this process, keyed by an HMAC of the
/// number or address: `sms_rate_buckets` has one row per realm, country and day and cannot
/// hold them, and neither a phone number nor its plain hash is ever written to the database
/// or a log. With several server processes each enforces these two limits for the requests it
/// sees.
///
/// Refusals for a limit are written to the audit log as `sms.rate_limit_exceeded`, at most
/// once a minute per realm and limit, carrying the number of refusals in between: a flood
/// must not be able to fill the append-only log.
pub struct SmsRateLimiter<C = SystemClock> {
    pool: PgPool,
    hasher: Arc<KeyedHasher>,
    limits: SmsLimits,
    clock: C,
    realms: Arc<RealmShards<RealmWindows>>,
}

impl<C> std::fmt::Debug for SmsRateLimiter<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmsRateLimiter")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl SmsRateLimiter<SystemClock> {
    /// `pool` must be connected as the application role. `hasher` keys the phone-number and
    /// address counters.
    #[must_use]
    pub fn new(pool: PgPool, hasher: KeyedHasher, limits: SmsLimits) -> Self {
        Self::with_clock(pool, hasher, limits, SystemClock)
    }
}

impl<C: MonotonicClock> SmsRateLimiter<C> {
    /// [`SmsRateLimiter::new`] with a caller-supplied clock.
    #[must_use]
    pub fn with_clock(pool: PgPool, hasher: KeyedHasher, limits: SmsLimits, clock: C) -> Self {
        Self {
            pool,
            hasher: Arc::new(hasher),
            limits,
            clock,
            realms: Arc::new(RealmShards::new()),
        }
    }

    /// Counts one send for `request`, or refuses it.
    ///
    /// # Errors
    /// [`Error::SmsDisabled`] (403), [`Error::SmsRateLimited`] (429) naming the limit,
    /// [`Error::SmsLimiterSaturated`] (503) if the in-process counters are full, or
    /// [`Error::RealmNotFound`].
    pub async fn authorize_send(&self, request: SmsRequest<'_>) -> Result<SmsPermit, Error> {
        if !request.sms_otp_enabled {
            return Err(Error::SmsDisabled);
        }
        if let Err(refusal) = self.count_in_windows(&request) {
            if let Error::SmsRateLimited { scope } = refusal {
                self.record_refusal(&request, scope).await?;
            }
            return Err(refusal);
        }
        if let Some(sent_today_to_country) = self.count_in_daily_bucket(&request).await? {
            return Ok(SmsPermit {
                sent_today_to_country,
            });
        }
        let scope = SmsLimitScope::RealmDaily;
        self.record_refusal(&request, scope).await?;
        Err(Error::SmsRateLimited { scope })
    }

    /// Checks the three in-process windows and, only if all of them have room, counts the
    /// send in each. One lock per realm covers the whole step.
    fn count_in_windows(&self, request: &SmsRequest<'_>) -> Result<(), Error> {
        let realm = request.realm.as_bytes();
        let phone = self
            .hasher
            .digest(&[b"sms-phone", realm, request.phone.0.expose()]);
        let ip = self
            .hasher
            .digest(&[b"sms-ip", realm, &address_bucket(request.client_ip)]);
        let limits = self.limits;

        self.realms
            .with(
                request.realm,
                || RealmWindows::new(&limits),
                |windows| {
                    let now = self.clock.now();
                    windows.phone_minute.reclaim(now);
                    windows.phone_hour.reclaim(now);
                    windows.ip_hour.reclaim(now);

                    let exhausted = if windows.phone_minute.exhausted(&phone) {
                        Some(SmsLimitScope::PhonePerMinute)
                    } else if windows.phone_hour.exhausted(&phone) {
                        Some(SmsLimitScope::PhonePerHour)
                    } else if windows.ip_hour.exhausted(&ip) {
                        Some(SmsLimitScope::IpPerHour)
                    } else {
                        None
                    };
                    if let Some(scope) = exhausted {
                        return Err(Error::SmsRateLimited { scope });
                    }
                    let room = windows
                        .phone_minute
                        .has_room_for(&phone, limits.tracked_keys)
                        && windows.phone_hour.has_room_for(&phone, limits.tracked_keys)
                        && windows.ip_hour.has_room_for(&ip, limits.tracked_keys);
                    if !room {
                        return Err(Error::SmsLimiterSaturated);
                    }
                    windows.phone_minute.count(phone, now);
                    windows.phone_hour.count(phone, now);
                    windows.ip_hour.count(ip, now);
                    Ok(())
                },
            )
            .unwrap_or(Err(Error::SmsLimiterSaturated))
    }

    /// Raises today's count for the realm and destination country by one if the realm's total
    /// for the day is below `sms_daily_cap`. Returns the row's new count, or `None` if the cap
    /// is reached.
    async fn count_in_daily_bucket(&self, request: &SmsRequest<'_>) -> Result<Option<i32>, Error> {
        let mut tx = begin_realm_tx(&self.pool, request.realm).await?;
        let cap: Option<i32> =
            sqlx::query_scalar("SELECT sms_daily_cap FROM realms WHERE realm_id = app_realm_id()")
                .fetch_optional(&mut *tx)
                .await?;
        let Some(cap) = cap else {
            return Err(Error::RealmNotFound);
        };
        // The cap is on the sum over the realm's country rows, so sends of one realm take
        // turns. The statement below starts after the lock is held and therefore sees every
        // send counted before it.
        advisory_lock(&mut tx, &format!("rustsso:sms:daily:{}", request.realm)).await?;
        let counted: Option<i32> = sqlx::query_scalar(
            "INSERT INTO sms_rate_buckets \
                 (realm_id, country_code, bucket_start, sent_count, updated_at) \
             SELECT app_realm_id(), $1, today.bucket_start, 1, clock_timestamp() \
             FROM (SELECT date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC') \
                              AT TIME ZONE 'UTC' AS bucket_start) AS today \
             WHERE (SELECT COALESCE(sum(b.sent_count), 0) FROM sms_rate_buckets b \
                    WHERE b.realm_id = app_realm_id() \
                      AND b.bucket_start = today.bucket_start) < $2 \
             ON CONFLICT (realm_id, country_code, bucket_start) DO UPDATE \
                 SET sent_count = sms_rate_buckets.sent_count + 1, \
                     updated_at = clock_timestamp() \
             RETURNING sent_count",
        )
        .bind(request.destination_country.as_str())
        .bind(i64::from(cap))
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(counted)
    }

    /// Appends `sms.rate_limit_exceeded` unless the realm and limit were audited within the
    /// last minute.
    async fn record_refusal(
        &self,
        request: &SmsRequest<'_>,
        scope: SmsLimitScope,
    ) -> Result<(), Error> {
        let limits = self.limits;
        let unrecorded = self.realms.with(
            request.realm,
            || RealmWindows::new(&limits),
            |windows| {
                let now = self.clock.now();
                match windows.audited.get_mut(&scope) {
                    Some((last, skipped)) if now.duration_since(*last) < MINUTE => {
                        *skipped += 1;
                        None
                    }
                    previous => {
                        let skipped = previous.map_or(0, |(_, skipped)| *skipped);
                        windows.audited.insert(scope, (now, 0));
                        Some(skipped)
                    }
                }
            },
        );
        let Some(Some(unrecorded)) = unrecorded else {
            return Ok(());
        };
        let mut tx = begin_realm_tx(&self.pool, request.realm).await?;
        audit(
            &mut tx,
            Audit {
                tenant_id: None,
                sub: None,
                auth_method: "sms_otp",
                event_type: "sms.rate_limit_exceeded",
                outcome: AuditOutcome::Deny,
                ip_country: None,
                metadata: json!({
                    "limit": scope.as_str(),
                    "destination_country": request.destination_country.as_str(),
                    "refusals_since_last_event": unrecorded,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// The bytes that identify a client for rate limiting: an IPv4 address, or the /64 of an
/// IPv6 address, since one subscriber controls a whole /64.
fn address_bucket(address: IpAddr) -> Vec<u8> {
    match address.to_canonical() {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets()[..8].to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::{Duration, Instant};

    use super::{HOUR, MINUTE, PhoneNumber, Windows, address_bucket};
    use crate::Error;

    #[test]
    fn phone_numbers_must_be_e164_and_are_never_printed() {
        for ok in [
            "+821012345678",
            "+14155550123",
            "+4915112345678",
            "+12345678",
        ] {
            assert!(PhoneNumber::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "821012345678",
            "+0821012345678",
            "+1234567",
            "+1234567890123456",
            "+82-10-1234-5678",
            "+8210 1234567",
            "+82101234567a",
        ] {
            let err = PhoneNumber::new(bad).unwrap_err();
            assert!(matches!(err, Error::InvalidInput(_)));
            assert!(bad.is_empty() || !err.to_string().contains(bad), "{err}");
        }
        let phone = PhoneNumber::new("+821012345678").unwrap();
        let rendered = format!("{phone:?} {phone:#?}");
        assert!(!rendered.contains("8210") && rendered.contains("[REDACTED]"));
    }

    #[test]
    fn a_window_counts_to_its_limit_and_starts_over_when_it_expires() {
        let mut windows = Windows::new(MINUTE, 2);
        let (key, other) = ([1u8; 32], [2u8; 32]);
        let start = Instant::now();

        assert!(!windows.exhausted(&key));
        windows.count(key, start);
        windows.count(key, start + Duration::from_secs(10));
        assert!(windows.exhausted(&key));
        assert!(!windows.exhausted(&other));

        // The window is fixed: it ends a minute after its first send, not its last.
        windows.reclaim(start + Duration::from_secs(59));
        assert!(windows.exhausted(&key));
        windows.reclaim(start + Duration::from_secs(60));
        assert!(!windows.exhausted(&key));
        assert!(windows.counts.is_empty() && windows.expiries.is_empty());
    }

    #[test]
    fn a_zero_limit_allows_nothing_and_capacity_bounds_new_keys_only() {
        let closed = Windows::new(HOUR, 0);
        assert!(closed.exhausted(&[9u8; 32]));

        let mut windows = Windows::new(HOUR, 5);
        let now = Instant::now();
        windows.count([1u8; 32], now);
        windows.count([2u8; 32], now);
        assert!(windows.has_room_for(&[1u8; 32], 2));
        assert!(!windows.has_room_for(&[3u8; 32], 2));
        assert!(windows.has_room_for(&[3u8; 32], 3));
    }

    #[test]
    fn ipv6_clients_are_grouped_by_their_64_and_mapped_ipv4_is_ipv4() {
        let bucket = |address: &str| address_bucket(address.parse::<IpAddr>().unwrap());
        assert_eq!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:2:ffff::9"));
        assert_ne!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:3::1"));
        assert_eq!(bucket("::ffff:192.0.2.7"), bucket("192.0.2.7"));
        assert_ne!(bucket("192.0.2.7"), bucket("192.0.2.8"));
    }
}
