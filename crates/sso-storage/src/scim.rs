//! SCIM 2.0 users and groups (RFC 7643, RFC 7644).
//!
//! A SCIM user is a subject with an identity at the provisioning provider, and `externalId`
//! is that identity's `provider_sub`. Names and addresses are personal data: they belong in
//! the PII vault, encrypted, and are not handled here.

#![expect(clippy::missing_errors_doc, reason = "documented once, on the store")]

use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{Result, StorageError, Write};

/// A user to provision.
#[derive(Debug, Clone, Copy)]
pub struct NewScimUser<'a> {
    /// `externalId`: the user's id at the provider.
    pub external_id: &'a str,
    /// `KR`, `JP`, `EU` or `US`.
    pub home_region: &'a str,
    pub declared_country: &'a str,
}

/// A provisioned user.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ScimUser {
    pub id: Uuid,
    pub external_id: String,
    pub active: bool,
    pub created_at: OffsetDateTime,
}

/// A row of `scim_groups`.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ScimGroup {
    pub id: Uuid,
    pub external_id: Option<String>,
    /// `displayName`, unique within the realm.
    pub display_name: String,
    /// `false` once the group was deleted.
    pub active: bool,
    pub created_at: OffsetDateTime,
    /// When it or its members last changed.
    pub updated_at: OffsetDateTime,
}

/// SCIM resources of the realm of one transaction.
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
pub struct PgScimStore<'t> {
    conn: &'t mut PgConnection,
    provider: String,
}

impl<'t> PgScimStore<'t> {
    /// `provider` is the `identities.provider` of the users this SCIM client provisions
    /// (`b2b_oidc:<id>` or `b2b_saml:<id>`). Users of any other provider do not exist for it.
    /// Groups are shared by the realm.
    ///
    /// `conn` must be a transaction opened with `begin_realm_tx` as `rustsso_app`. Outside of
    /// one every read is empty and every write fails.
    pub fn new(conn: &'t mut PgConnection, provider: impl Into<String>) -> Self {
        Self {
            conn,
            provider: provider.into(),
        }
    }

    /// Creates an active subject with its identity at the provider.
    pub async fn create_user(&mut self, user: NewScimUser<'_>) -> Result<ScimUser> {
        let id = Uuid::now_v7();
        sqlx::query(
            "WITH subject AS ( \
                 INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
                 VALUES ($1, app_realm_id(), 'active', $2, $3)) \
             INSERT INTO identities (identity_id, realm_id, sub, provider, provider_sub) \
             VALUES ($4, app_realm_id(), $1, $5, $6)",
        )
        .bind(id)
        .bind(user.home_region)
        .bind(user.declared_country)
        .bind(Uuid::now_v7())
        .bind(&self.provider)
        .bind(user.external_id)
        .run(self.conn)
        .await?;
        self.get_user(id).await?.ok_or(StorageError::NotFound)
    }

    /// The user, active or not. An erased account is not found.
    pub async fn get_user(&mut self, id: Uuid) -> Result<Option<ScimUser>> {
        Ok(self.list_users(Some(id), None, 0, 1).await?.pop())
    }

    /// A page of the users, oldest first, optionally filtered by `id eq` or `externalId eq`.
    /// `offset` is `startIndex - 1`.
    pub async fn list_users(
        &mut self,
        id: Option<Uuid>,
        external_id: Option<&str>,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<ScimUser>> {
        Ok(sqlx::query_as(
            "SELECT s.sub AS id, i.provider_sub AS external_id, s.status = 'active' AS active, \
                    s.created_at \
             FROM identities i JOIN subjects s ON s.realm_id = i.realm_id AND s.sub = i.sub \
             WHERE i.realm_id = app_realm_id() AND i.provider = $1 AND s.status <> 'deleted' \
               AND ($2::uuid IS NULL OR i.sub = $2) \
               AND ($3::text IS NULL OR i.provider_sub = $3) \
             ORDER BY s.created_at, s.sub OFFSET $4 LIMIT $5",
        )
        .bind(&self.provider)
        .bind(id)
        .bind(external_id)
        .bind(i64::from(offset))
        .bind(i64::from(limit))
        .fetch_all(&mut *self.conn)
        .await?)
    }

    /// How many users [`Self::list_users`] would page through.
    pub async fn count_users(
        &mut self,
        id: Option<Uuid>,
        external_id: Option<&str>,
    ) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) \
             FROM identities i JOIN subjects s ON s.realm_id = i.realm_id AND s.sub = i.sub \
             WHERE i.realm_id = app_realm_id() AND i.provider = $1 AND s.status <> 'deleted' \
               AND ($2::uuid IS NULL OR i.sub = $2) \
               AND ($3::text IS NULL OR i.provider_sub = $3)",
        )
        .bind(&self.provider)
        .bind(id)
        .bind(external_id)
        .fetch_one(&mut *self.conn)
        .await?)
    }

    /// Whether every one of `ids` is a user of this provider that was not erased.
    pub async fn has_users(&mut self, ids: &[Uuid]) -> Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT 1 FROM unnest($2::uuid[]) AS wanted WHERE NOT EXISTS ( \
                 SELECT 1 FROM identities i \
                 JOIN subjects s ON s.realm_id = i.realm_id AND s.sub = i.sub \
                 WHERE i.realm_id = app_realm_id() AND i.provider = $1 AND i.sub = wanted \
                   AND s.status <> 'deleted'))",
        )
        .bind(&self.provider)
        .bind(ids)
        .fetch_one(&mut *self.conn)
        .await?)
    }

    /// Sets `active`; `DELETE` is `false`. Deactivating suspends the subject, ends all its
    /// sessions, revokes its refresh tokens and, for good, the machine identities it owns.
    /// Repeating a call changes nothing.
    ///
    /// Activating lifts any suspension of the subject, also one that did not come from SCIM:
    /// the subject keeps no record of who suspended it.
    pub async fn set_user_active(&mut self, id: Uuid, active: bool) -> Result<ScimUser> {
        let changed = sqlx::query(
            "UPDATE subjects s \
             SET status = CASE WHEN $3 THEN 'active' ELSE 'suspended' END, \
                 session_version = session_version + CASE WHEN $3 THEN 0 ELSE 1 END \
             WHERE s.realm_id = app_realm_id() AND s.sub = $1 \
               AND s.status = CASE WHEN $3 THEN 'suspended' ELSE 'active' END \
               AND EXISTS (SELECT 1 FROM identities i WHERE i.realm_id = s.realm_id \
                             AND i.sub = s.sub AND i.provider = $2)",
        )
        .bind(id)
        .bind(&self.provider)
        .bind(active)
        .run(self.conn)
        .await?;
        if changed == 1 && !active {
            sqlx::query(
                "WITH nhis AS ( \
                     UPDATE nhi_principals SET revoked_at = clock_timestamp() \
                     WHERE realm_id = app_realm_id() AND owner_sub = $1 AND revoked_at IS NULL) \
                 UPDATE refresh_token_families \
                 SET revoked = TRUE, revoke_reason = 'scim_deprovisioned', updated_at = now() \
                 WHERE realm_id = app_realm_id() AND sub = $1 AND NOT revoked",
            )
            .bind(id)
            .run(self.conn)
            .await?;
        }
        self.get_user(id).await?.ok_or(StorageError::NotFound)
    }

    /// Creates a group. The name of a deleted group is free: that group comes back, with its
    /// old id and without members.
    pub async fn create_group(
        &mut self,
        display_name: &str,
        external_id: Option<&str>,
    ) -> Result<ScimGroup> {
        sqlx::query_as(
            "INSERT INTO scim_groups AS g (realm_id, display_name, external_id) \
             VALUES (app_realm_id(), $1, $2) \
             ON CONFLICT (realm_id, display_name) DO UPDATE \
             SET active = TRUE, external_id = EXCLUDED.external_id, updated_at = now() \
             WHERE NOT g.active \
             RETURNING id, external_id, display_name, active, created_at, updated_at",
        )
        .bind(display_name)
        .bind(external_id)
        .fetch_optional(&mut *self.conn)
        .await
        .map_err(StorageError::from_write)?
        .ok_or(StorageError::Conflict)
    }

    /// The group, deleted or not.
    pub async fn get_group(&mut self, id: Uuid) -> Result<Option<ScimGroup>> {
        Ok(sqlx::query_as(
            "SELECT id, external_id, display_name, active, created_at, updated_at \
             FROM scim_groups WHERE realm_id = app_realm_id() AND id = $1",
        )
        .bind(id)
        .fetch_optional(&mut *self.conn)
        .await?)
    }

    /// [`Self::get_group`], locked until the transaction ends: whoever else is about to change
    /// the group waits, and then reads what this transaction made of it.
    pub async fn lock_group_row(&mut self, id: Uuid) -> Result<Option<ScimGroup>> {
        Ok(sqlx::query_as(
            "SELECT id, external_id, display_name, active, created_at, updated_at \
             FROM scim_groups WHERE realm_id = app_realm_id() AND id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *self.conn)
        .await?)
    }

    /// A page of the live groups, ordered by name. `offset` is `startIndex - 1`.
    pub async fn list_groups(&mut self, offset: u32, limit: u32) -> Result<Vec<ScimGroup>> {
        Ok(self.find_groups(None, None, offset, limit).await?.0)
    }

    /// [`Self::list_groups`] with this `displayName` or `externalId`, if one is given, and how
    /// many there are on all pages.
    pub async fn find_groups(
        &mut self,
        display_name: Option<&str>,
        external_id: Option<&str>,
        offset: u32,
        limit: u32,
    ) -> Result<(Vec<ScimGroup>, i64)> {
        let wanted = "FROM scim_groups WHERE realm_id = app_realm_id() AND active \
                        AND ($1::text IS NULL OR display_name = $1) \
                        AND ($2::text IS NULL OR external_id = $2)";
        let page = format!(
            "SELECT id, external_id, display_name, active, created_at, updated_at {wanted} \
             ORDER BY display_name OFFSET $3 LIMIT $4"
        );
        let page = sqlx::query_as(sqlx::AssertSqlSafe(page))
            .bind(display_name)
            .bind(external_id)
            .bind(i64::from(offset))
            .bind(i64::from(limit))
            .fetch_all(&mut *self.conn)
            .await?;
        let total = sqlx::AssertSqlSafe(format!("SELECT count(*) {wanted}"));
        let total = sqlx::query_scalar(total)
            .bind(display_name)
            .bind(external_id)
            .fetch_one(&mut *self.conn)
            .await?;
        Ok((page, total))
    }

    /// Replaces the name and `externalId` of a live group. The name of a deleted group is a
    /// [`StorageError::Conflict`] here.
    pub async fn update_group(
        &mut self,
        id: Uuid,
        display_name: &str,
        external_id: Option<&str>,
    ) -> Result<ScimGroup> {
        sqlx::query_as(
            "UPDATE scim_groups SET display_name = $2, external_id = $3, updated_at = now() \
             WHERE realm_id = app_realm_id() AND id = $1 AND active \
             RETURNING id, external_id, display_name, active, created_at, updated_at",
        )
        .bind(id)
        .bind(display_name)
        .bind(external_id)
        .fetch_optional(&mut *self.conn)
        .await
        .map_err(StorageError::from_write)?
        .ok_or(StorageError::NotFound)
    }

    /// `DELETE`: removes every member and makes the group inactive.
    pub async fn deactivate_group(&mut self, id: Uuid) -> Result<()> {
        self.sync_group_members(id, &[]).await?;
        sqlx::query(
            "UPDATE scim_groups SET active = FALSE WHERE realm_id = app_realm_id() AND id = $1",
        )
        .bind(id)
        .run_one(self.conn, StorageError::NotFound)
        .await
    }

    /// `PUT`: makes `members` exactly the members of the group. Returns how many were added
    /// and how many removed.
    pub async fn sync_group_members(&mut self, id: Uuid, members: &[Uuid]) -> Result<(u64, u64)> {
        self.lock_group(id).await?;
        let removed = self.remove_members(id, members, false).await?;
        let added = self.insert_members(id, members).await?;
        Ok((added, removed))
    }

    /// `PATCH add`: returns how many were not members before.
    pub async fn add_group_members(&mut self, id: Uuid, members: &[Uuid]) -> Result<u64> {
        self.lock_group(id).await?;
        self.insert_members(id, members).await
    }

    /// `PATCH remove`: returns how many were members.
    pub async fn remove_group_members(&mut self, id: Uuid, members: &[Uuid]) -> Result<u64> {
        self.lock_group(id).await?;
        self.remove_members(id, members, true).await
    }

    /// The current members, ordered by subject.
    pub async fn group_members(&mut self, id: Uuid) -> Result<Vec<Uuid>> {
        Ok(sqlx::query_scalar(
            "SELECT subject_id FROM scim_group_members \
             WHERE realm_id = app_realm_id() AND group_id = $1 AND removed_at IS NULL \
             ORDER BY subject_id",
        )
        .bind(id)
        .fetch_all(&mut *self.conn)
        .await?)
    }

    /// Serialises membership changes of a group: two concurrent syncs end in the list of one
    /// of them, never in a mixture.
    async fn lock_group(&mut self, id: Uuid) -> Result<()> {
        sqlx::query(
            "UPDATE scim_groups SET updated_at = now() \
             WHERE realm_id = app_realm_id() AND id = $1 AND active",
        )
        .bind(id)
        .run_one(self.conn, StorageError::NotFound)
        .await
    }

    /// Removes the members that are `listed` in `members`, or those that are not.
    async fn remove_members(&mut self, id: Uuid, members: &[Uuid], listed: bool) -> Result<u64> {
        sqlx::query(
            "UPDATE scim_group_members SET removed_at = now() \
             WHERE realm_id = app_realm_id() AND group_id = $1 AND removed_at IS NULL \
               AND (subject_id = ANY ($2)) = $3",
        )
        .bind(id)
        .bind(members)
        .bind(listed)
        .run(self.conn)
        .await
    }

    async fn insert_members(&mut self, id: Uuid, members: &[Uuid]) -> Result<u64> {
        sqlx::query(
            "INSERT INTO scim_group_members AS m (realm_id, group_id, subject_id) \
             SELECT DISTINCT app_realm_id(), $1, member FROM unnest($2::uuid[]) AS member \
             ON CONFLICT (realm_id, group_id, subject_id) DO UPDATE \
             SET added_at = now(), removed_at = NULL WHERE m.removed_at IS NOT NULL",
        )
        .bind(id)
        .bind(members)
        .run(self.conn)
        .await
    }
}
