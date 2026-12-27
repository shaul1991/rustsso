//! The first operator of a deployment, and the invitations to its realms.
//!
//! The token that enrols the operator's passkey is kept like an invitation, as its SHA-256 in
//! `realm_signup_invites`, with the operator's id and bound to `bootstrap:operator`: no e-mail
//! address, so no sign-up can spend it, and [`InviteService`] neither lists nor revokes it.
//!
//! A secret made here is returned once. No log line, error or audit event has it.

use std::fmt;
use std::io::{self, Write};

use aws_lc_rs::rand;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use sso_crypto::hash::sha256;
use sso_storage::{
    AuditOutcome, NewAuditEvent, RealmTx, StorageError, append_audit_event, begin_realm_tx,
    begin_tenant_tx,
};
use sso_webauthn::EnrollmentAuthority;
use time::format_description::well_known::Rfc3339;
use time::serde::rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const BOOTSTRAP_TTL: Duration = Duration::minutes(10);
/// What the first operator may do: everything in the admin API.
pub const OPERATOR_PERMISSION: &str = "admin:*";
pub const MIN_INVITE_TTL: Duration = Duration::minutes(1);
pub const MAX_INVITE_TTL: Duration = Duration::days(90);
pub const MAX_INVITE_USES: u32 = 10_000;
/// `allowed_email` of the row of a bootstrap token. The portal takes no address with a `:`.
pub(crate) const BOOTSTRAP_MARK: &str = "bootstrap:operator";

/// Of two installers at once, the second sees what the first did.
const LOCK: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended('rustsso:bootstrap:' || app_realm_id(), 0))";
/// Makes an event one of the realm: one of the tenant would not show in the realm's log.
const LEAVE_TENANT: &str = "SELECT set_config('app.tenant_id', '', TRUE)";
const CREATE_REALM: &str = "INSERT INTO realms \
         (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery) \
     VALUES ($1, 'workforce_admin', 'required_passkey', 900, FALSE) ON CONFLICT DO NOTHING";
const JUDGE_REALM: &str = "SELECT kind, EXISTS (SELECT 1 FROM webauthn_credentials c \
         WHERE c.realm_id = r.realm_id) FROM realms r WHERE realm_id = app_realm_id()";
/// The operator of an earlier run whose passkey was never enrolled.
const WAITING_OPERATOR: &str = "SELECT s.sub FROM realm_signup_invites i \
     JOIN subjects s ON s.realm_id = i.realm_id AND s.sub = i.id AND s.status = 'active' \
     WHERE i.realm_id = app_realm_id() AND i.allowed_email = $1 ORDER BY i.created_at DESC LIMIT 1";
const CREATE_SUBJECT: &str = "INSERT INTO subjects \
         (sub, realm_id, status, home_region, declared_country) \
     VALUES ($1, app_realm_id(), 'active', $2, $3)";
const CREATE_TENANT: &str = "INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status) \
     VALUES (app_tenant_id(), app_realm_id(), 'internal_unit', $1, 'active') \
     ON CONFLICT (tenant_id) DO NOTHING";
const GRANT: &str = "INSERT INTO tenant_memberships \
         (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions, granted_by_sub) \
     VALUES ($1, app_realm_id(), app_tenant_id(), $2, 'console', 'owner', $3, $2) \
     ON CONFLICT (tenant_id, sub, app_id, role_key) WHERE revoked_at IS NULL DO NOTHING";
/// Replaces the token of an earlier run.
const STORE_TOKEN: &str = "INSERT INTO realm_signup_invites \
         (id, realm_id, code_hash, allowed_email, max_uses, expires_at) \
     VALUES ($1, app_realm_id(), $2, $3, 1, clock_timestamp() + make_interval(secs => $4)) \
     ON CONFLICT (id) DO UPDATE SET code_hash = EXCLUDED.code_hash, use_count = 0, \
         revoked_at = NULL, expires_at = EXCLUDED.expires_at \
     WHERE realm_signup_invites.realm_id = EXCLUDED.realm_id \
       AND realm_signup_invites.allowed_email = EXCLUDED.allowed_email \
     RETURNING expires_at";
/// The operator the token digest `$1` is for, if it can still be used. `FOR UPDATE` makes a
/// second one wait until the first has spent it, and then see that.
const USABLE_TOKEN: &str = "SELECT s.sub, s.session_version \
     FROM realm_signup_invites i JOIN realms r ON r.realm_id = i.realm_id \
     JOIN subjects s ON s.realm_id = i.realm_id AND s.sub = i.id \
     WHERE i.realm_id = app_realm_id() AND i.code_hash = $1 AND i.allowed_email = $2 \
       AND i.revoked_at IS NULL AND i.use_count < i.max_uses AND i.expires_at > clock_timestamp() \
       AND r.kind = 'workforce_admin' AND s.status = 'active' \
       AND NOT EXISTS (SELECT 1 FROM webauthn_credentials c WHERE c.sub = s.sub) \
     FOR UPDATE OF i";
/// Whether the locked token of `$1` still counts. [`USABLE_TOKEN`] asks that before it waits
/// for the lock, and not again if whoever held it changed nothing.
const STILL_LIVE: &str = "SELECT expires_at > clock_timestamp() FROM realm_signup_invites \
     WHERE realm_id = app_realm_id() AND id = $1";
const SPEND_TOKEN: &str = "UPDATE realm_signup_invites SET use_count = use_count + 1 \
     WHERE realm_id = app_realm_id() AND id = $1";

/// A new invitation, unless the realm is one people do not sign up to.
const CREATE_INVITE: &str = "INSERT INTO realm_signup_invites \
         (realm_id, code_hash, allowed_email, max_uses, expires_at) \
     SELECT r.realm_id, $1, $2, $3, clock_timestamp() + make_interval(secs => $4) \
     FROM realms r WHERE r.realm_id = app_realm_id() AND r.kind = 'ecosystem' RETURNING *";
/// At most `$3` of them, after the invitation `$2` if one is named.
const LIST_INVITES: &str = "SELECT * FROM realm_signup_invites \
     WHERE realm_id = app_realm_id() AND allowed_email IS DISTINCT FROM $1 \
       AND ($2::uuid IS NULL OR (created_at, id) < (SELECT i.created_at, i.id \
            FROM realm_signup_invites i WHERE i.realm_id = app_realm_id() AND i.id = $2)) \
     ORDER BY created_at DESC, id DESC LIMIT $3";
const REVOKE_INVITE: &str = "UPDATE realm_signup_invites \
     SET revoked_at = COALESCE(revoked_at, clock_timestamp()) \
     WHERE realm_id = app_realm_id() AND id = $1 AND allowed_email IS DISTINCT FROM $2 \
     RETURNING *";

/// Why nothing was done. Fixed texts: none repeats what was asked for.
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    #[error("the realm exists and is not a workforce_admin realm")]
    NotAnAdminRealm,
    #[error("the realm already has an operator passkey; the first operator exists")]
    AlreadyBootstrapped,
    /// Unknown, expired, spent, replaced by a newer one, or of an operator with a passkey.
    #[error("the bootstrap token is not valid")]
    InvalidToken,
    #[error("the realm does not take invitations")]
    RealmNotInvitable,
    #[error("no such invitation")]
    InviteNotFound,
    #[error("invalid {0}")]
    InvalidInput(&'static str),
    #[error("no random numbers are to be had")]
    Randomness,
    #[error("the database refused: {0}")]
    Storage(#[from] StorageError),
}

impl From<sqlx::Error> for BootstrapError {
    fn from(err: sqlx::Error) -> Self {
        Self::Storage(err.into())
    }
}

type Outcome<T> = Result<T, BootstrapError>;

/// 32 random bytes in base64url, to be shown to one person once. Wiped when dropped.
pub struct OneTimeSecret(Zeroizing<String>);

impl OneTimeSecret {
    fn generate() -> Outcome<(Self, [u8; 32])> {
        let mut random = Zeroizing::new([0_u8; 32]);
        rand::fill(random.as_mut_slice()).map_err(|_| BootstrapError::Randomness)?;
        let text = Zeroizing::new(URL_SAFE_NO_PAD.encode(random.as_slice()));
        let digest = sha256(text.as_bytes());
        Ok((Self(text), digest))
    }

    /// The secret itself: for the terminal or the response it was made for, and no log.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OneTimeSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OneTimeSecret([REDACTED])")
    }
}

/// Appends an audit event about `subject` by `actor` to the realm of `tx`'s transaction.
async fn audit(
    tx: &mut PgConnection,
    (subject, actor): (Option<Uuid>, Option<Uuid>),
    (auth_method, event_type): (&str, &str),
    metadata: Value,
) -> Outcome<()> {
    let actor = actor.map(|actor| actor.to_string());
    let event = NewAuditEvent {
        tenant_id: None,
        subject_sub: subject,
        actor_sub: actor.as_deref(),
        auth_method,
        event_type,
        outcome: AuditOutcome::Allow,
        ip_country: None,
        metadata,
    };
    append_audit_event(tx, &event).await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct AdminBootstrap {
    pub realm: String,
    pub home_region: String,
    pub declared_country: String,
}

#[derive(Debug)]
pub struct AdminBootstrapReceipt {
    pub realm: String,
    pub operator: Uuid,
    pub realm_created: bool,
    pub expires_at: OffsetDateTime,
    pub token: OneTimeSecret,
}

impl AdminBootstrapReceipt {
    /// Writes the receipt with the token to `out`, the operator's terminal, and is gone.
    /// # Errors
    /// Those of `out`. The token is then lost: run the bootstrap again.
    pub fn print(self, out: &mut impl Write) -> io::Result<()> {
        let at = self.expires_at.format(&Rfc3339).map_err(io::Error::other)?;
        writeln!(out, "realm: {}\noperator: {}", self.realm, self.operator)?;
        writeln!(out, "bootstrap token, shown once, valid until {at}:")?;
        writeln!(out, "{}", self.token.expose())?;
        out.flush()
    }
}

#[derive(Debug, Clone)]
pub struct BootstrapService {
    pool: PgPool,
}

/// The tenant of the first operator of `realm`: the same in every run.
fn operator_tenant(realm: &str) -> Uuid {
    let digest = sha256(format!("rustsso bootstrap tenant v1\0{realm}").as_bytes());
    let bytes = *digest.first_chunk().unwrap_or(&[0; 16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

impl BootstrapService {
    /// `pool` is the schema owner's for [`Self::create_admin_bootstrap`], which writes
    /// `realms`, and `rustsso_app`'s for everything else.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Creates the first operator of `request.realm`, all of it or nothing. Run again before
    /// a passkey was enrolled, it keeps the operator and replaces the token.
    /// # Errors
    /// [`BootstrapError`], also for a role that may not write `realms`, and for a region or
    /// country the schema does not know.
    pub async fn create_admin_bootstrap(
        &self,
        request: &AdminBootstrap,
    ) -> Outcome<AdminBootstrapReceipt> {
        let realm = request.realm.as_str();
        let (token, digest) = OneTimeSecret::generate()?;

        let mut tx = begin_tenant_tx(&self.pool, realm, operator_tenant(realm)).await?;
        sqlx::query(LOCK).execute(&mut *tx).await?;
        let created = sqlx::query(CREATE_REALM).bind(realm);
        let realm_created = created.execute(&mut *tx).await?.rows_affected() == 1;
        // The table lets no such realm relax its passkey, recovery or impersonation rules.
        let judged = sqlx::query_as(JUDGE_REALM).fetch_one(&mut *tx).await?;
        let (kind, has_passkey): (String, bool) = judged;
        if kind != "workforce_admin" {
            return Err(BootstrapError::NotAnAdminRealm);
        }
        if has_passkey {
            return Err(BootstrapError::AlreadyBootstrapped);
        }

        let waiting = sqlx::query_scalar(WAITING_OPERATOR).bind(BOOTSTRAP_MARK);
        let waiting: Option<Uuid> = waiting.fetch_optional(&mut *tx).await?;
        let (operator, region) = (waiting.unwrap_or_else(Uuid::now_v7), &request.home_region);
        if waiting.is_none() {
            let subject = sqlx::query(CREATE_SUBJECT).bind(operator).bind(region);
            let subject = subject.bind(&request.declared_country);
            subject.execute(&mut *tx).await?;
        }
        let tenant = sqlx::query(CREATE_TENANT).bind(region);
        tenant.execute(&mut *tx).await?;
        let grant = sqlx::query(GRANT).bind(Uuid::now_v7()).bind(operator);
        let grant = grant.bind([OPERATOR_PERMISSION].as_slice());
        grant.execute(&mut *tx).await?;
        let store = sqlx::query_scalar(STORE_TOKEN).bind(operator);
        let store = store.bind(digest.as_slice()).bind(BOOTSTRAP_MARK);
        let store = store.bind(BOOTSTRAP_TTL.as_seconds_f64());
        let expires_at = store.fetch_one(&mut *tx).await?;
        sqlx::query(LEAVE_TENANT).execute(&mut *tx).await?;
        let metadata = json!({ "realm_created": realm_created, "reissued": waiting.is_some() });
        let event = ("installer", "admin.bootstrap.issue");
        audit(&mut tx, (Some(operator), None), event, metadata).await?;
        tx.commit().await?;
        Ok(AdminBootstrapReceipt {
            realm: realm.to_owned(),
            operator,
            realm_created,
            expires_at,
            token,
        })
    }

    async fn usable(tx: &mut RealmTx, token: &str) -> Outcome<(Uuid, EnrollmentAuthority)> {
        let digest = sha256(token.trim().as_bytes());
        let found = sqlx::query_as(USABLE_TOKEN).bind(digest.as_slice());
        let found = found.bind(BOOTSTRAP_MARK).fetch_optional(&mut **tx).await?;
        let (sub, session_version) = found.ok_or(BootstrapError::InvalidToken)?;
        let live = sqlx::query_scalar(STILL_LIVE).bind(sub);
        if !live.fetch_one(&mut **tx).await? {
            return Err(BootstrapError::InvalidToken);
        }
        Ok((sub, EnrollmentAuthority::Session { session_version }))
    }

    /// Whom `token` lets enrol a passkey, and the authority for
    /// `WebAuthnService::start_registration`. It does not spend the token: a dismissed prompt
    /// can be repeated. [`Self::redeem`] must come before the ceremony is finished.
    /// # Errors
    /// [`BootstrapError::InvalidToken`], whatever is wrong with it.
    pub async fn check(&self, realm: &str, token: &str) -> Outcome<(Uuid, EnrollmentAuthority)> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        Self::usable(&mut tx, token).await
    }

    /// Spends `token`, for good, and returns what [`Self::check`] does, for
    /// `WebAuthnService::finish_registration`. If that fails, a new token must be made.
    /// # Errors
    /// [`BootstrapError::InvalidToken`], also for the second of two at once.
    pub async fn redeem(&self, realm: &str, token: &str) -> Outcome<(Uuid, EnrollmentAuthority)> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        let (sub, authority) = Self::usable(&mut tx, token).await?;
        sqlx::query(SPEND_TOKEN).bind(sub).execute(&mut *tx).await?;
        let event = ("bootstrap", "admin.bootstrap.redeem");
        audit(&mut tx, (Some(sub), None), event, json!({})).await?;
        tx.commit().await?;
        Ok((sub, authority))
    }
}

/// An invitation without its code, which nobody can read again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct Invite {
    pub id: Uuid,
    /// `None`: anybody who has the code.
    pub allowed_email: Option<String>,
    pub max_uses: i32,
    pub use_count: i32,
    #[serde(with = "rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
    #[serde(with = "rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug)]
pub struct CreatedInvite {
    pub invite: Invite,
    pub code: OneTimeSecret,
}

/// The invitations of realms. Whether somebody may manage them is for the caller to decide.
#[derive(Debug, Clone)]
pub struct InviteService {
    pool: PgPool,
    actor: Option<Uuid>,
}

impl InviteService {
    /// `pool` is connected as `rustsso_app` or the owner of the schema. The audit events name
    /// `actor`, the signed-in operator; there is none on the command line.
    #[must_use]
    pub fn new(pool: PgPool, actor: Option<Uuid>) -> Self {
        Self { pool, actor }
    }

    async fn audit(&self, tx: &mut PgConnection, event: &str, invite: &Invite) -> Outcome<()> {
        // Not the address: the log is kept longer than any account.
        let bound = invite.allowed_email.is_some();
        let metadata = json!({ "invite_id": invite.id, "email_bound": bound });
        let method = self.actor.map_or("installer", |_| "admin_session");
        audit(tx, (None, self.actor), (method, event), metadata).await
    }

    /// Creates an invitation for `max_uses` accounts, or only that of `allowed_email`.
    /// # Errors
    /// [`BootstrapError::RealmNotInvitable`] unless `realm` is an `ecosystem` realm.
    pub async fn create_invite(
        &self,
        realm: &str,
        allowed_email: Option<&str>,
        max_uses: u32,
        ttl: Duration,
    ) -> Outcome<CreatedInvite> {
        let email = allowed_email.map(|email| email.trim().to_lowercase());
        // The addresses the portal takes; an invitation for any other could never be used.
        let usable = |email: &String| {
            let plain = |c: char| !(c.is_control() || c.is_whitespace() || c == ':');
            let (local, domain) = email.rsplit_once('@').unwrap_or_default();
            let shaped = !local.is_empty() && domain.contains('.');
            shaped && email.len() <= 254 && email.chars().all(plain)
        };
        if !email.as_ref().is_none_or(usable) {
            return Err(BootstrapError::InvalidInput("e-mail address"));
        }
        if !(1..=MAX_INVITE_USES).contains(&max_uses) {
            return Err(BootstrapError::InvalidInput("number of uses"));
        }
        if !(MIN_INVITE_TTL..=MAX_INVITE_TTL).contains(&ttl) {
            return Err(BootstrapError::InvalidInput("lifetime"));
        }
        let (code, digest) = OneTimeSecret::generate()?;
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        let create = sqlx::query_as(CREATE_INVITE).bind(digest.as_slice());
        let create = create.bind(email).bind(i64::from(max_uses));
        let create = create.bind(ttl.as_seconds_f64());
        let invite: Option<Invite> = create.fetch_optional(&mut *tx).await?;
        let invite = invite.ok_or(BootstrapError::RealmNotInvitable)?;
        self.audit(&mut tx, "realm.invite.create", &invite).await?;
        tx.commit().await?;
        Ok(CreatedInvite { invite, code })
    }

    /// The invitations of `realm`, ended ones too, newest first.
    /// # Errors
    /// [`BootstrapError::Storage`].
    pub async fn list_invites(&self, realm: &str) -> Outcome<Vec<Invite>> {
        self.page_of_invites(realm, None, None).await
    }

    /// At most `limit` of [`Self::list_invites`], those after the invitation `after`. An
    /// `after` that is no invitation of the realm is followed by none.
    /// # Errors
    /// [`BootstrapError::Storage`].
    pub async fn page_of_invites(
        &self,
        realm: &str,
        after: Option<Uuid>,
        limit: Option<u32>,
    ) -> Outcome<Vec<Invite>> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        let list = sqlx::query_as(LIST_INVITES).bind(BOOTSTRAP_MARK);
        let list = list.bind(after).bind(limit.map(i64::from));
        let invites = list.fetch_all(&mut *tx).await?;
        tx.commit().await?;
        Ok(invites)
    }

    /// Ends the invitation `id` of `realm`, if it has not ended; accounts it created stay.
    /// # Errors
    /// [`BootstrapError::InviteNotFound`], also for an invitation of another realm.
    pub async fn revoke_invite(&self, realm: &str, id: Uuid) -> Outcome<Invite> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        let revoke = sqlx::query_as(REVOKE_INVITE).bind(id).bind(BOOTSTRAP_MARK);
        let invite: Option<Invite> = revoke.fetch_optional(&mut *tx).await?;
        let invite = invite.ok_or(BootstrapError::InviteNotFound)?;
        self.audit(&mut tx, "realm.invite.revoke", &invite).await?;
        tx.commit().await?;
        Ok(invite)
    }
}
