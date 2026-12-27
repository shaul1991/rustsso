//! Organizations, their verified e-mail domains and their members.

#![expect(clippy::missing_errors_doc, reason = "documented once, on the store")]

use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{Result, StorageError, Write};

/// Whether an organization is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum OrganizationStatus {
    Active,
    /// Kept, but routes no sign-in and gives no member a role.
    Disabled,
}

/// Role of a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum OrganizationRole {
    Member,
    Admin,
    Owner,
}

/// A row of `organizations`.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Organization {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub status: OrganizationStatus,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// A row of `organization_domains`, without the pending token's digest.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OrganizationDomain {
    pub domain: String,
    /// `None` while the claim is unproven.
    pub verified_at: Option<OffsetDateTime>,
    /// Identity provider its users sign in with.
    pub default_idp_slug: Option<String>,
}

/// A live row of `organization_memberships`.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OrganizationMember {
    pub subject_id: Uuid,
    pub role: OrganizationRole,
    /// When the current membership started.
    pub created_at: OffsetDateTime,
}

/// Where a user of a verified domain signs in.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct IdpRoute {
    pub org_id: Uuid,
    pub idp_slug: String,
}

/// Organizations of the realm of one transaction.
///
/// Changes commit with the transaction; append the audit event that describes them to it.
///
/// # Errors
///
/// [`StorageError::NotFound`] if the row, or a row it refers to, is not in this realm or not
/// live; [`StorageError::Conflict`] if a unique name is taken; [`StorageError::InvalidInput`]
/// if a value is malformed; [`StorageError::Database`] otherwise. After an error from a write
/// the transaction can only be rolled back.
#[derive(Debug)]
pub struct PgOrganizationStore<'t> {
    conn: &'t mut PgConnection,
}

impl<'t> PgOrganizationStore<'t> {
    /// `conn` must be a transaction opened with `begin_realm_tx` as `rustsso_app`. Outside of
    /// one every read is empty and every write fails.
    pub fn new(conn: &'t mut PgConnection) -> Self {
        Self { conn }
    }

    /// Creates an active organization.
    pub async fn create(&mut self, slug: &str, display_name: &str) -> Result<Organization> {
        sqlx::query_as(
            "INSERT INTO organizations (realm_id, slug, display_name) \
             VALUES (app_realm_id(), $1, $2) \
             RETURNING id, slug, display_name, status, created_at, updated_at",
        )
        .bind(slug)
        .bind(display_name)
        .fetch_one(&mut *self.conn)
        .await
        .map_err(StorageError::from_write)
    }

    /// The organization, whatever its status.
    pub async fn get(&mut self, org_id: Uuid) -> Result<Option<Organization>> {
        Ok(sqlx::query_as(
            "SELECT id, slug, display_name, status, created_at, updated_at FROM organizations \
             WHERE realm_id = app_realm_id() AND id = $1",
        )
        .bind(org_id)
        .fetch_optional(&mut *self.conn)
        .await?)
    }

    /// A page of the organizations, ordered by slug, starting after the slug `after`.
    pub async fn list(&mut self, after: Option<&str>, limit: u32) -> Result<Vec<Organization>> {
        Ok(sqlx::query_as(
            "SELECT id, slug, display_name, status, created_at, updated_at FROM organizations \
             WHERE realm_id = app_realm_id() AND ($1::text IS NULL OR slug > $1) \
             ORDER BY slug LIMIT $2",
        )
        .bind(after)
        .bind(i64::from(limit))
        .fetch_all(&mut *self.conn)
        .await?)
    }

    /// Changes the name and the status. Disabling is how an organization is removed.
    pub async fn update(
        &mut self,
        org_id: Uuid,
        display_name: &str,
        status: OrganizationStatus,
    ) -> Result<Organization> {
        sqlx::query_as(
            "UPDATE organizations SET display_name = $2, status = $3, updated_at = now() \
             WHERE realm_id = app_realm_id() AND id = $1 \
             RETURNING id, slug, display_name, status, created_at, updated_at",
        )
        .bind(org_id)
        .bind(display_name)
        .bind(status)
        .fetch_optional(&mut *self.conn)
        .await
        .map_err(StorageError::from_write)?
        .ok_or(StorageError::NotFound)
    }

    /// Claims `domain` for the organization, unverified. `token_sha256` is the digest of the
    /// random token the organization has to publish. An unverified claim, of this or another
    /// organization, is replaced: nobody can reserve a domain without proving it.
    /// A verified one is a [`StorageError::Conflict`].
    pub async fn claim_domain(
        &mut self,
        org_id: Uuid,
        domain: &str,
        token_sha256: &[u8; 32],
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO organization_domains AS d \
                 (realm_id, org_id, domain, verification_token_hash) \
             VALUES (app_realm_id(), $1, $2, $3) \
             ON CONFLICT (realm_id, domain) DO UPDATE \
             SET org_id = EXCLUDED.org_id, default_idp_slug = NULL, \
                 verification_token_hash = EXCLUDED.verification_token_hash \
             WHERE d.verified_at IS NULL",
        )
        .bind(org_id)
        .bind(domain.to_ascii_lowercase())
        .bind(token_sha256.as_slice())
        .run_one(self.conn, StorageError::Conflict)
        .await
    }

    /// Marks the domain verified. The caller has looked the token up where only the owner of
    /// the domain can publish it (DNS), and passes the digest of what it found there.
    /// [`StorageError::NotFound`] unless this organization's pending claim has that token.
    pub async fn verify_domain(
        &mut self,
        org_id: Uuid,
        domain: &str,
        token_sha256: &[u8; 32],
    ) -> Result<()> {
        sqlx::query(
            "UPDATE organization_domains SET verified_at = now(), verification_token_hash = NULL \
             WHERE realm_id = app_realm_id() AND org_id = $1 AND domain = $2 \
               AND verified_at IS NULL AND verification_token_hash = $3",
        )
        .bind(org_id)
        .bind(domain.to_ascii_lowercase())
        .bind(token_sha256.as_slice())
        .run_one(self.conn, StorageError::NotFound)
        .await
    }

    /// Chooses the identity provider for the users of a domain; `None` turns routing off.
    pub async fn set_domain_idp(
        &mut self,
        org_id: Uuid,
        domain: &str,
        idp_slug: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE organization_domains SET default_idp_slug = $3 \
             WHERE realm_id = app_realm_id() AND org_id = $1 AND domain = $2",
        )
        .bind(org_id)
        .bind(domain.to_ascii_lowercase())
        .bind(idp_slug)
        .run_one(self.conn, StorageError::NotFound)
        .await
    }

    /// Gives the domain up, so that it can be claimed again.
    pub async fn release_domain(&mut self, org_id: Uuid, domain: &str) -> Result<()> {
        sqlx::query(
            "DELETE FROM organization_domains \
             WHERE realm_id = app_realm_id() AND org_id = $1 AND domain = $2",
        )
        .bind(org_id)
        .bind(domain.to_ascii_lowercase())
        .run_one(self.conn, StorageError::NotFound)
        .await
    }

    /// The domains of the organization, verified or not, ordered by name.
    pub async fn list_domains(&mut self, org_id: Uuid) -> Result<Vec<OrganizationDomain>> {
        Ok(sqlx::query_as(
            "SELECT domain, verified_at, default_idp_slug FROM organization_domains \
             WHERE realm_id = app_realm_id() AND org_id = $1 ORDER BY domain",
        )
        .bind(org_id)
        .fetch_all(&mut *self.conn)
        .await?)
    }

    /// Where the owner of `email` signs in: the identity provider of its exact domain, if an
    /// active organization has verified it. A routing hint only; it authenticates nobody.
    pub async fn resolve_idp_by_email_domain(&mut self, email: &str) -> Result<Option<IdpRoute>> {
        let Some((_, domain)) = email.rsplit_once('@') else {
            return Ok(None);
        };
        Ok(sqlx::query_as(
            "SELECT o.id AS org_id, d.default_idp_slug AS idp_slug \
             FROM organization_domains d \
             JOIN organizations o ON o.realm_id = d.realm_id AND o.id = d.org_id \
             WHERE d.realm_id = app_realm_id() AND d.domain = $1 \
               AND d.verified_at IS NOT NULL AND d.default_idp_slug IS NOT NULL \
               AND o.status = 'active'",
        )
        .bind(domain.to_ascii_lowercase())
        .fetch_optional(&mut *self.conn)
        .await?)
    }

    /// Adds a member, adds a removed one again, or changes the role of a live one.
    pub async fn set_member(
        &mut self,
        org_id: Uuid,
        subject_id: Uuid,
        role: OrganizationRole,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO organization_memberships AS m (realm_id, org_id, subject_id, role) \
             VALUES (app_realm_id(), $1, $2, $3) \
             ON CONFLICT (realm_id, org_id, subject_id) DO UPDATE \
             SET role = EXCLUDED.role, revoked_at = NULL, \
                 created_at = CASE WHEN m.revoked_at IS NULL THEN m.created_at ELSE now() END",
        )
        .bind(org_id)
        .bind(subject_id)
        .bind(role)
        .run_one(self.conn, StorageError::Conflict)
        .await
    }

    /// Ends a membership.
    pub async fn revoke_member(&mut self, org_id: Uuid, subject_id: Uuid) -> Result<()> {
        sqlx::query(
            "UPDATE organization_memberships SET revoked_at = now() \
             WHERE realm_id = app_realm_id() AND org_id = $1 AND subject_id = $2 \
               AND revoked_at IS NULL",
        )
        .bind(org_id)
        .bind(subject_id)
        .run_one(self.conn, StorageError::NotFound)
        .await
    }

    /// The live members, ordered by subject.
    pub async fn list_members(&mut self, org_id: Uuid) -> Result<Vec<OrganizationMember>> {
        Ok(sqlx::query_as(
            "SELECT subject_id, role, created_at FROM organization_memberships \
             WHERE realm_id = app_realm_id() AND org_id = $1 AND revoked_at IS NULL \
             ORDER BY subject_id",
        )
        .bind(org_id)
        .fetch_all(&mut *self.conn)
        .await?)
    }

    /// The role the subject has right now: `None` without a live membership, and in a
    /// disabled organization.
    pub async fn member_role(
        &mut self,
        org_id: Uuid,
        subject_id: Uuid,
    ) -> Result<Option<OrganizationRole>> {
        Ok(sqlx::query_scalar(
            "SELECT m.role FROM organization_memberships m \
             JOIN organizations o ON o.realm_id = m.realm_id AND o.id = m.org_id \
             WHERE m.realm_id = app_realm_id() AND m.org_id = $1 AND m.subject_id = $2 \
               AND m.revoked_at IS NULL AND o.status = 'active'",
        )
        .bind(org_id)
        .bind(subject_id)
        .fetch_optional(&mut *self.conn)
        .await?)
    }
}
