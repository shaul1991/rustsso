//! Pending authorization codes of one process.
//!
//! A code is a string sealed under the realm's MAC key that names the refresh token family
//! it creates (`tokens::AuthorizationCode`). What the code stands for (client, redirect URI,
//! PKCE challenge, scope, ...) is kept here, in memory, for 60 seconds, keyed by the SHA-256
//! of the code. The schema has no table for that, so every instance that serves `/authorize`
//! must also serve the matching `/token` request (single instance or sticky routing), and a
//! restart forgets codes that were not redeemed yet: they are refused. With
//! [`OidcConfig::code_store`](crate::OidcConfig::code_store) a code is also kept in a store
//! the instances share, which then decides who redeems it ([`issue`], [`consume`]).
//!
//! Replay detection (`SEC-06`) uses the family ID carried by the code. Across instances,
//! the first transaction to lock it either issues the family (which the replay revokes)
//! or records a revoked tombstone that prevents issuance. Within this process a replay
//! waits for the first redemption to finish. That marker is kept for [`REDEEMED_TTL`].
//!
//! Each realm has its own store behind its own lock ([`RealmCodes`]), with hard limits, so
//! load on one realm cannot slow or fill another. Nothing is ever dropped to make room: at
//! a limit, new codes are refused. Nothing here walks the whole map: expiry is collected
//! from the front of two time-ordered queues, a bounded number per call.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sso_crypto::hash::sha256;
use sso_domain::{Audience, Scope};
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;
use uuid::Uuid;

use crate::error::{ErrorCode, OAuthError};
use crate::par_device::PushedRequest;
use crate::state::OidcState;
use crate::tokens::{parse_scope, scope_string};

/// Lifetime of an authorization code.
pub(crate) const CODE_TTL: Duration = Duration::seconds(60);

/// How long a redeemed code is remembered here. It only has to outlast the redemption
/// itself; after that the database row answers for the code.
pub(crate) const REDEEMED_TTL: Duration = Duration::minutes(5);

/// Window of the per-subject issuance rate limit.
const RATE_WINDOW: Duration = Duration::seconds(60);

/// Expired entries collected per call, per queue. More than one, so a backlog shrinks.
const SWEEP_BUDGET: usize = 32;

/// Limits of one realm's authorization code store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeLimits {
    /// Codes issued within the last [`CODE_TTL`]. Reaching it answers `/authorize` with 503.
    pub max_pending: usize,
    /// Bytes held by codes that are still redeemable. Exceeding it answers with 503.
    pub max_pending_bytes: usize,
    /// Redeemed codes remembered at a time (each for five minutes). Reaching it answers
    /// `/authorize` with 503 until some have aged out; none is dropped to make room.
    pub max_tombstones: usize,
    /// Redeemable codes one subject may hold at a time. Exceeding it answers with 429.
    pub max_active_per_subject: u32,
    /// Codes one subject may be issued per minute. Exceeding it answers with 429.
    pub max_issued_per_subject_per_minute: u32,
}

impl Default for CodeLimits {
    fn default() -> Self {
        Self {
            max_pending: 10_000,
            max_pending_bytes: 16 * 1024 * 1024,
            max_tombstones: 100_000,
            max_active_per_subject: 5,
            max_issued_per_subject_per_minute: 20,
        }
    }
}

/// Everything the token endpoint needs to honour a code.
#[derive(Debug, Clone)]
pub(crate) struct CodeGrant {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub sub: Uuid,
    /// `subjects.session_version` the code was issued under.
    pub session_version: i64,
    /// The refresh token family this code creates when it is redeemed.
    pub family_id: Uuid,
    pub scope: BTreeSet<Scope>,
    pub nonce: Option<String>,
    pub auth_time: OffsetDateTime,
    pub acr: Option<String>,
    /// How the session authenticated (RFC 8176), as the host reported it.
    pub amr: Vec<String>,
    /// The browser session the code was issued in, if the host tracks one.
    pub sid: Option<String>,
    pub locale: String,
    /// RFC 8707: the API the tokens are for, if the request named one.
    pub resource: Option<Audience>,
    /// RFC 9449 §10: the thumbprint of the only key that may redeem the code, if the
    /// request named or proved one.
    pub dpop_jkt: Option<String>,
}

impl CodeGrant {
    /// Approximate heap footprint, for the byte limit.
    fn weight(&self) -> usize {
        size_of::<Self>()
            + self.client_id.len()
            + self.redirect_uri.len()
            + self.code_challenge.len()
            + self
                .scope
                .iter()
                .map(|scope| scope.as_str().len() + 32)
                .sum::<usize>()
            + self.nonce.as_ref().map_or(0, String::len)
            + self.acr.as_ref().map_or(0, String::len)
            + self
                .amr
                .iter()
                .map(|method| method.len() + 24)
                .sum::<usize>()
            + self.sid.as_ref().map_or(0, String::len)
            + self.locale.len()
            + self.dpop_jkt.as_ref().map_or(0, String::len)
            + self.resource.as_ref().map_or(0, |uri| uri.as_str().len())
    }
}

/// Why a code could not be issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IssueError {
    /// The subject holds too many codes or asks too often.
    RateLimited,
    /// The realm's store is full.
    Capacity,
}

impl From<IssueError> for OAuthError {
    fn from(error: IssueError) -> Self {
        match error {
            IssueError::RateLimited => {
                Self::new(ErrorCode::SlowDown, "too many authorization requests")
            }
            IssueError::Capacity => Self::new(
                ErrorCode::TemporarilyUnavailable,
                "the authorization service is at capacity",
            ),
        }
    }
}

/// Held by the first redemption of a code for as long as it runs. Dropping it (when the
/// redemption returns, fails or is cancelled) releases the replays waiting on it.
#[derive(Debug)]
pub(crate) struct Redeeming {
    _released_on_drop: watch::Sender<()>,
}

/// The first redemption of a code, as seen by a replay.
#[derive(Debug)]
pub(crate) struct FirstRedemption(watch::Receiver<()>);

impl FirstRedemption {
    /// Waits until the first redemption is over: its family is then either committed or
    /// will never exist.
    pub(crate) async fn finished(mut self) {
        while self.0.changed().await.is_ok() {}
    }
}

#[derive(Debug)]
pub(crate) enum Consumed {
    /// First presentation by the client the code was issued to.
    Fresh {
        grant: Box<CodeGrant>,
        redeeming: Redeeming,
    },
    /// The same client presented the code before, and this process remembers it.
    Replayed { first: FirstRedemption },
    /// Not known here: never issued by this process, expired, forgotten, or issued to
    /// another client. Nothing was changed.
    Unknown,
}

type CodeHash = [u8; 32];

#[derive(Debug)]
enum Slot {
    Issued(Box<CodeGrant>),
    Redeemed {
        client_id: String,
        first: watch::Receiver<()>,
    },
}

#[derive(Debug)]
struct Entry {
    slot: Slot,
    /// `Issued`: end of validity.
    until: OffsetDateTime,
}

#[derive(Debug)]
struct Usage {
    /// Codes of this subject that are still redeemable.
    active: u32,
    window_start: OffsetDateTime,
    issued_in_window: u32,
}

#[derive(Debug, Default)]
struct Inner {
    entries: HashMap<CodeHash, Entry>,
    /// Every code issued within the last [`CODE_TTL`], oldest first.
    pending: VecDeque<(OffsetDateTime, CodeHash, Uuid)>,
    /// Redeemed codes still remembered, oldest first.
    tombstones: VecDeque<(OffsetDateTime, CodeHash)>,
    subjects: HashMap<Uuid, Usage>,
    pending_bytes: usize,
}

impl Inner {
    /// A code stopped being redeemable (redeemed or expired).
    fn release(&mut self, grant: &CodeGrant) {
        self.pending_bytes = self.pending_bytes.saturating_sub(grant.weight());
        if let Some(usage) = self.subjects.get_mut(&grant.sub) {
            usage.active = usage.active.saturating_sub(1);
        }
    }

    /// Collects expired entries from the front of both queues, at most [`SWEEP_BUDGET`] each.
    fn sweep(&mut self, now: OffsetDateTime) {
        for _ in 0..SWEEP_BUDGET {
            let Some((_, hash, sub)) = self.pending.pop_front_if(|(until, ..)| *until <= now)
            else {
                break;
            };
            if matches!(
                self.entries.get(&hash),
                Some(Entry {
                    slot: Slot::Issued(_),
                    ..
                })
            ) && let Some(Entry {
                slot: Slot::Issued(grant),
                ..
            }) = self.entries.remove(&hash)
            {
                self.release(&grant);
            }
            // The subject's last code of a rate window leaves the queue after the window
            // ended, so this also retires idle usage records.
            if self
                .subjects
                .get(&sub)
                .is_some_and(|usage| usage.active == 0 && now - usage.window_start >= RATE_WINDOW)
            {
                self.subjects.remove(&sub);
            }
        }
        for _ in 0..SWEEP_BUDGET {
            let Some((_, hash)) = self.tombstones.pop_front_if(|(until, _)| *until <= now) else {
                break;
            };
            self.entries.remove(&hash);
        }
    }
}

/// The authorization codes of one realm.
#[derive(Debug)]
pub(crate) struct RealmCodes {
    limits: CodeLimits,
    inner: Mutex<Inner>,
}

impl RealmCodes {
    pub(crate) fn new(limits: CodeLimits) -> Self {
        Self {
            limits,
            inner: Mutex::default(),
        }
    }

    // Never held across an `.await`.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores `grant` as what `code` stands for.
    ///
    /// Refused, with nothing stored and nothing dropped, when the realm holds as many
    /// pending or redeemed codes as it may.
    pub(crate) fn issue(
        &self,
        code: &str,
        grant: CodeGrant,
        now: OffsetDateTime,
    ) -> Result<(), IssueError> {
        let weight = grant.weight();
        let limits = &self.limits;
        let mut inner = self.lock();
        inner.sweep(now);
        if inner.pending.len() >= limits.max_pending
            || inner.tombstones.len() >= limits.max_tombstones
            || inner.pending_bytes.saturating_add(weight) > limits.max_pending_bytes
        {
            return Err(IssueError::Capacity);
        }
        let usage = inner.subjects.entry(grant.sub).or_insert(Usage {
            active: 0,
            window_start: now,
            issued_in_window: 0,
        });
        if now - usage.window_start >= RATE_WINDOW {
            usage.window_start = now;
            usage.issued_in_window = 0;
        }
        if usage.active >= limits.max_active_per_subject
            || usage.issued_in_window >= limits.max_issued_per_subject_per_minute
        {
            return Err(IssueError::RateLimited);
        }
        usage.active += 1;
        usage.issued_in_window += 1;

        let (hash, until) = (sha256(code.as_bytes()), now + CODE_TTL);
        inner.pending_bytes += weight;
        inner.pending.push_back((until, hash, grant.sub));
        inner.entries.insert(
            hash,
            Entry {
                slot: Slot::Issued(Box::new(grant)),
                until,
            },
        );
        Ok(())
    }

    /// Takes `code` out of circulation if `client_id` is the client it was issued to. A
    /// presentation by any other client changes nothing and learns nothing.
    pub(crate) fn consume(&self, client_id: &str, code: &str, now: OffsetDateTime) -> Consumed {
        let hash = sha256(code.as_bytes());
        let mut inner = self.lock();
        inner.sweep(now);
        let Some(entry) = inner.entries.get_mut(&hash) else {
            return Consumed::Unknown;
        };
        let (redeeming, first) = match &entry.slot {
            Slot::Redeemed {
                client_id: owner,
                first,
            } => {
                return if owner == client_id {
                    Consumed::Replayed {
                        first: FirstRedemption(first.clone()),
                    }
                } else {
                    Consumed::Unknown
                };
            }
            Slot::Issued(grant) if grant.client_id != client_id || now >= entry.until => {
                return Consumed::Unknown;
            }
            Slot::Issued(_) => watch::channel(()),
        };
        let redeemed = Slot::Redeemed {
            client_id: client_id.to_owned(),
            first,
        };
        let Slot::Issued(grant) = std::mem::replace(&mut entry.slot, redeemed) else {
            return Consumed::Unknown;
        };
        inner.release(&grant);
        // Never refused and never at another entry's expense: `issue` stops handing out
        // codes while this queue is full, so it holds at most `max_tombstones` plus the
        // `max_pending` codes that were already out.
        inner.tombstones.push_back((now + REDEEMED_TTL, hash));
        Consumed::Fresh {
            grant,
            redeeming: Redeeming {
                _released_on_drop: redeeming,
            },
        }
    }

    #[cfg(test)]
    fn sizes(&self) -> (usize, usize, usize, usize) {
        let inner = self.lock();
        (
            inner.entries.len(),
            inner.pending.len(),
            inner.subjects.len(),
            inner.pending_bytes,
        )
    }
}

/// A [`CodeGrant`] as a shared store keeps it.
#[derive(Serialize, Deserialize)]
struct StoredGrant {
    redirect_uri: String,
    code_challenge: String,
    sub: Uuid,
    session_version: i64,
    family_id: Uuid,
    scope: String,
    nonce: Option<String>,
    #[serde(with = "time::serde::timestamp::nanoseconds")]
    auth_time: OffsetDateTime,
    acr: Option<String>,
    amr: Vec<String>,
    sid: Option<String>,
    locale: String,
    resource: Option<String>,
    #[serde(default)]
    dpop_jkt: Option<String>,
}

const GRANT: &str = "grant";

/// The name of `code` in a shared store: no `request_uri` a client is ever given.
fn shared_name(code: &str) -> String {
    format!("code:{}", URL_SAFE_NO_PAD.encode(sha256(code.as_bytes())))
}

fn stored(name: String, realm: &str, grant: CodeGrant, now: OffsetDateTime) -> PushedRequest {
    let stored = StoredGrant {
        redirect_uri: grant.redirect_uri,
        code_challenge: grant.code_challenge,
        sub: grant.sub,
        session_version: grant.session_version,
        family_id: grant.family_id,
        scope: scope_string(&grant.scope),
        nonce: grant.nonce,
        auth_time: grant.auth_time,
        acr: grant.acr,
        amr: grant.amr,
        sid: grant.sid,
        locale: grant.locale,
        resource: grant.resource.map(|uri| uri.as_str().to_owned()),
        dpop_jkt: grant.dpop_jkt,
    };
    PushedRequest {
        request_uri: name,
        realm: realm.to_owned(),
        client_id: grant.client_id,
        params: vec![(GRANT.to_owned(), json!(stored).to_string())],
        expires_at: now + CODE_TTL,
    }
}

/// `None` if it is not what [`stored`] made.
fn restored(request: PushedRequest) -> Option<CodeGrant> {
    let [(name, grant)] = request.params.as_slice() else {
        return None;
    };
    let grant: StoredGrant = serde_json::from_str(grant).ok().filter(|_| name == GRANT)?;
    Some(CodeGrant {
        client_id: request.client_id,
        redirect_uri: grant.redirect_uri,
        code_challenge: grant.code_challenge,
        sub: grant.sub,
        session_version: grant.session_version,
        family_id: grant.family_id,
        scope: parse_scope(&grant.scope)?,
        nonce: grant.nonce,
        auth_time: grant.auth_time,
        acr: grant.acr,
        amr: grant.amr,
        sid: grant.sid,
        locale: grant.locale,
        resource: grant.resource.map(Audience::new).transpose().ok()?,
        dpop_jkt: grant.dpop_jkt,
    })
}

/// [`RealmCodes::issue`], and the shared store if there is one. The limits are those of this
/// process either way.
pub(crate) async fn issue(
    state: &OidcState,
    realm: &str,
    code: &str,
    grant: CodeGrant,
    now: OffsetDateTime,
) -> Result<(), OAuthError> {
    let codes = &state.realm(realm)?.codes;
    let Some(shared) = &state.inner().shared_codes else {
        return Ok(codes.issue(code, grant, now)?);
    };
    codes.issue(code, grant.clone(), now)?;
    let request = stored(shared_name(code), realm, grant, now);
    Ok(shared.push(request, now).await?)
}

/// [`RealmCodes::consume`]. With a shared store that store decides which of any number of
/// instances redeems the code; this process only knows whether a first redemption still runs
/// here.
pub(crate) async fn consume(
    state: &OidcState,
    realm: &str,
    client_id: &str,
    code: &str,
    now: OffsetDateTime,
) -> Result<Consumed, OAuthError> {
    let here = state.realm(realm)?.codes.consume(client_id, code, now);
    let Some(shared) = &state.inner().shared_codes else {
        return Ok(here);
    };
    let name = shared_name(code);
    let held = shared.get(realm, client_id, &name, true, now).await?;
    Ok(match (held.and_then(restored), here) {
        (Some(grant), here) => Consumed::Fresh {
            grant: Box::new(grant),
            redeeming: match here {
                Consumed::Fresh { redeeming, .. } => redeeming,
                _ => Redeeming {
                    _released_on_drop: watch::channel(()).0,
                },
            },
        },
        (None, here @ Consumed::Replayed { .. }) => here,
        // Pending here, spent there: another instance redeemed it.
        (None, _) => Consumed::Unknown,
    })
}

#[cfg(test)]
mod tests;
