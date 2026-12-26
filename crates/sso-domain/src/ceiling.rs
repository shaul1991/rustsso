//! Delegated admin permission ceiling (`REQ-08`).

use std::collections::BTreeSet;

use thiserror::Error;
use uuid::Uuid;

use crate::{Permission, TenantId};

/// The granter's effective permissions inside one tenant, as resolved from the source of truth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GranterAuthority {
    pub sub: Uuid,
    pub tenant_id: TenantId,
    pub permissions: BTreeSet<Permission>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CeilingError {
    #[error("permissions can only be granted inside the granter's own tenant")]
    CrossTenant,
    #[error("internal admin permission {permission} can never be delegated")]
    InternalAdminDelegation { permission: Permission },
    #[error("granter does not hold {permission}")]
    ExceedsCeiling { permission: Permission },
}

pub struct PermissionCeiling;

impl PermissionCeiling {
    /// Allows a grant only when it stays inside the granter's tenant, touches nothing in the
    /// internal `admin` namespace, and every requested permission is covered by a single
    /// permission the granter holds.
    ///
    /// `admin` is refused even for a granter who holds it, and so is a bare `*`, which would
    /// include it.
    ///
    /// # Errors
    /// Returns the first [`CeilingError`] found.
    pub fn check_grant(
        granter: &GranterAuthority,
        target_tenant: TenantId,
        requested_perms: &BTreeSet<Permission>,
    ) -> Result<(), CeilingError> {
        if granter.tenant_id != target_tenant {
            return Err(CeilingError::CrossTenant);
        }
        for permission in requested_perms {
            if matches!(permission.namespace(), "admin" | "*") {
                return Err(CeilingError::InternalAdminDelegation {
                    permission: permission.clone(),
                });
            }
            if !granter
                .permissions
                .iter()
                .any(|held| held.covers(permission))
            {
                return Err(CeilingError::ExceedsCeiling {
                    permission: permission.clone(),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn perms(list: &[&str]) -> BTreeSet<Permission> {
        list.iter().map(|p| Permission::new(*p).unwrap()).collect()
    }

    fn perm(s: &str) -> Permission {
        Permission::new(s).unwrap()
    }

    const TENANT_A: TenantId = TenantId(Uuid::from_u128(0xA));
    const TENANT_B: TenantId = TenantId(Uuid::from_u128(0xB));

    fn owner(held: &[&str]) -> GranterAuthority {
        GranterAuthority {
            sub: Uuid::from_u128(1),
            tenant_id: TENANT_A,
            permissions: perms(held),
        }
    }

    #[test]
    fn grant_within_ceiling_is_allowed() {
        let granter = owner(&["products:*", "finance:read"]);
        let requested = perms(&["products:write", "products:*", "finance:read"]);
        assert_eq!(
            PermissionCeiling::check_grant(&granter, TENANT_A, &requested),
            Ok(())
        );
    }

    // SEC-17.
    #[test]
    fn cross_tenant_and_unheld_permissions_are_refused() {
        let granter = owner(&["products:*"]);
        assert_eq!(
            PermissionCeiling::check_grant(&granter, TENANT_B, &perms(&["products:read"])),
            Err(CeilingError::CrossTenant)
        );
        assert_eq!(
            PermissionCeiling::check_grant(&granter, TENANT_A, &perms(&["finance:read"])),
            Err(CeilingError::ExceedsCeiling {
                permission: perm("finance:read")
            })
        );
        assert_eq!(
            PermissionCeiling::check_grant(
                &owner(&["products:read"]),
                TENANT_A,
                &perms(&["products:*"])
            ),
            Err(CeilingError::ExceedsCeiling {
                permission: perm("products:*")
            })
        );
    }

    #[test]
    fn admin_namespace_is_never_delegable() {
        let root = owner(&["*", "admin:*"]);
        for requested in ["admin:users:read", "admin:*", "admin", "*"] {
            assert_eq!(
                PermissionCeiling::check_grant(&root, TENANT_A, &perms(&[requested])),
                Err(CeilingError::InternalAdminDelegation {
                    permission: perm(requested)
                }),
                "{requested}"
            );
        }
    }
}
