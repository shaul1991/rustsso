//! `REQ-01`: two realms that share nothing, and no account merge by e-mail.

use sqlx::Row as _;
use sso_crypto::hash::sha256;
use sso_domain::IdentityProvider;
use sso_oidc::{LoginResolution, resolve_login};
use sso_storage::begin_realm_tx;
use time::OffsetDateTime;
use uuid::Uuid;

use super::fixture::{ADMIN, ECOSYSTEM, Fixture, text};
use super::{Failed, Probe, Step};

/// How many subjects with one of `subs` the open transaction can see.
async fn visible(tx: &mut sqlx::PgConnection, subs: &[Uuid]) -> Result<i64, Failed> {
    sqlx::query_scalar("SELECT count(*) FROM subjects WHERE sub = ANY($1)")
        .bind(subs)
        .fetch_one(tx)
        .await
        .step("subjects can be counted under row-level security")
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
pub(super) async fn req_01(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    // The two realms are of the two kinds.
    let kinds: Vec<(String, String)> =
        sqlx::query_as("SELECT realm_id, kind FROM realms ORDER BY realm_id")
            .fetch_all(&fx.owner)
            .await
            .step("the realms are read")?;
    let expected = [(ADMIN, "workforce_admin"), (ECOSYSTEM, "ecosystem")];
    probe.ensure(
        kinds.len() == 2
            && kinds
                .iter()
                .zip(expected)
                .all(|((id, kind), (want_id, want_kind))| id == want_id && kind == want_kind),
        "the workforce_admin realm and the ecosystem realm are separate realms",
    )?;

    // The request-handling role is an ordinary role, and the tables force row-level
    // security even on their owner.
    let role = sqlx::query(
        "SELECT current_user::text AS name, rolsuper OR rolbypassrls AS unrestricted \
         FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&fx.app)
    .await
    .step("the request-handling role is read")?;
    probe.ensure(
        role.get::<String, _>("name") == "rustsso_app" && !role.get::<bool, _>("unrestricted"),
        "requests are served as rustsso_app, which cannot bypass row-level security",
    )?;
    let forced: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class WHERE relname IN ('subjects', 'identities', 'clients', \
             'refresh_token_families', 'audit_events') \
           AND relrowsecurity AND relforcerowsecurity",
    )
    .fetch_one(&fx.owner)
    .await
    .step("the row-level security flags are read")?;
    probe.ensure(
        forced == 5,
        "row-level security is forced on the realm-scoped tables",
    )?;

    // SEC-03: no context sees nothing, and a realm's context sees that realm only.
    let (operator, user) = (fx.subject(ADMIN).await?, fx.subject(ECOSYSTEM).await?);
    let both = [operator, user];
    let mut bare = fx.app.acquire().await.step("a connection is acquired")?;
    probe.ensure(
        visible(&mut bare, &both).await? == 0,
        "without a realm context no subject is visible (0 rows)",
    )?;
    drop(bare);
    for (realm, own, foreign) in [(ECOSYSTEM, user, operator), (ADMIN, operator, user)] {
        let mut tx = begin_realm_tx(&fx.app, realm)
            .await
            .step("a realm transaction opens")?;
        let sees_own = visible(&mut tx, &[own]).await? == 1;
        let sees_foreign = visible(&mut tx, &[foreign]).await?;
        // Neither can a row of the other realm be written from here.
        let moved = sqlx::query("UPDATE subjects SET locale = 'xx-XX' WHERE sub = $1")
            .bind(foreign)
            .execute(&mut *tx)
            .await
            .map_or(0, |done| done.rows_affected());
        probe.ensure(
            sees_own && sees_foreign == 0 && moved == 0,
            if realm == ECOSYSTEM {
                "the ecosystem realm sees and changes no row of the admin realm (0 rows)"
            } else {
                "the admin realm sees and changes no row of the ecosystem realm (0 rows)"
            },
        )?;
    }
    let mut unknown = begin_realm_tx(&fx.app, "no-such-realm")
        .await
        .step("a realm transaction opens")?;
    probe.ensure(
        visible(&mut unknown, &both).await? == 0,
        "an unknown realm context sees nothing (0 rows)",
    )?;
    drop(unknown);

    // SEC-01: a token of one realm is nothing in the other.
    let scopes = ["openid", "orders:read"];
    let shop = fx.client(ECOSYSTEM, &scopes, &[]).await?;
    let tokens = fx
        .sign_in(ECOSYSTEM, &shop, user, "openid orders:read")
        .await?;
    let access_token = text(&tokens, "access_token")?;
    let now = OffsetDateTime::now_utc();
    probe.ensure(
        fx.oidc()
            .verify_access_token(ECOSYSTEM, &shop.audience, access_token, now)
            .is_ok()
            && fx
                .oidc()
                .verify_access_token(ADMIN, &shop.audience, access_token, now)
                .is_err(),
        "an ecosystem token is refused by the admin realm",
    )?;

    // SEC-02: the same e-mail address from another provider is not the same person.
    let email_hash = sha256(Uuid::new_v4().as_bytes());
    let google_sub = format!("google-{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO identities \
             (identity_id, realm_id, sub, provider, provider_sub, email_hash, email_verified) \
         VALUES ($1, $2, $3, 'google', $4, $5, TRUE)",
    )
    .bind(Uuid::now_v7())
    .bind(ECOSYSTEM)
    .bind(user)
    .bind(&google_sub)
    .bind(email_hash.as_slice())
    .execute(&fx.owner)
    .await
    .step("an identity is linked")?;
    let mut tx = begin_realm_tx(&fx.app, ECOSYSTEM)
        .await
        .step("a realm transaction opens")?;
    let hash = Some(email_hash.as_slice());
    let attacker = format!("kakao-{}", Uuid::new_v4().simple());
    let mut refused = true;
    for provider in [
        IdentityProvider::Kakao,
        IdentityProvider::B2bOidc("partner".to_owned()),
    ] {
        let resolution = resolve_login(&mut tx, &provider, &attacker, hash).await;
        refused &= matches!(resolution, Ok(LoginResolution::MergeRefused));
    }
    probe.ensure(
        refused,
        "a login with an existing account's e-mail address is not merged into that account",
    )?;
    let own = resolve_login(&mut tx, &IdentityProvider::Google, &google_sub, hash).await;
    probe.ensure(
        matches!(own, Ok(LoginResolution::Known { sub }) if sub == user),
        "the account's own login still resolves to the account",
    )?;
    tx.commit().await.step("the audit record is committed")?;
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events \
         WHERE event_type = 'identity.merge_refused' AND outcome = 'deny' AND realm_id = $1",
    )
    .bind(ECOSYSTEM)
    .fetch_one(&fx.owner)
    .await
    .step("the audit log is read")?;
    probe.ensure(audited == 2, "every refused merge is in the audit log")?;

    // The same address in the other realm is a different account altogether.
    let mut tx = begin_realm_tx(&fx.app, ADMIN)
        .await
        .step("a realm transaction opens")?;
    let elsewhere = resolve_login(&mut tx, &IdentityProvider::Google, &google_sub, hash).await;
    probe.ensure(
        matches!(elsewhere, Ok(LoginResolution::New)),
        "a login of one realm is unknown in the other",
    )
}
