//! Which scopes a delegated or impersonating caller may hold.

use sso_domain::{Permission, Scope, is_sensitive_action};

/// Scope segments that name something only the user themselves may do.
const SENSITIVE_SEGMENTS: [&str; 15] = [
    "payout",
    "payouts",
    "payment",
    "payments",
    "admin",
    "role",
    "roles",
    "permission",
    "permissions",
    "delete",
    "erase",
    "passkey",
    "passkeys",
    "recovery",
    "impersonation",
];

/// Final scope segments that only read.
const READ_SEGMENTS: [&str; 3] = ["read", "list", "view"];

fn segments(scope: &str) -> impl DoubleEndedIterator<Item = &str> {
    scope.split([':', '.', '/'])
}

/// `true` for a scope that must never be put into a token that carries `act`: payouts and
/// payments, administration, roles and permissions, deletion, passkeys, and anything with a
/// wildcard. Matching is on whole segments, at any position, ignoring case, so an app
/// prefix (`commerce:payout:execute`) cannot hide one. The domain's own classification of
/// sensitive actions is applied on top.
pub(crate) fn is_sensitive_scope(scope: &Scope) -> bool {
    let scope = scope.as_str().to_ascii_lowercase();
    scope.contains('*')
        || segments(&scope).any(|segment| SENSITIVE_SEGMENTS.contains(&segment))
        || Permission::new(scope.as_str()).is_ok_and(|action| is_sensitive_action(&action))
}

/// `true` for a scope a read-only impersonation token may carry: its last segment is
/// `read`, `list` or `view`, and it is not sensitive. Everything else, `openid` included,
/// is left out: what is not known to be read-only is treated as a write.
pub(crate) fn is_read_only_scope(scope: &Scope) -> bool {
    let lowered = scope.as_str().to_ascii_lowercase();
    segments(&lowered)
        .next_back()
        .is_some_and(|last| READ_SEGMENTS.contains(&last))
        && !is_sensitive_scope(scope)
}

#[cfg(test)]
mod tests {
    use sso_domain::Scope;

    use super::{is_read_only_scope, is_sensitive_scope};

    fn scope(value: &str) -> Scope {
        Scope::new(value).unwrap()
    }

    #[test]
    fn sensitive_scopes_are_recognized_at_any_position_and_in_any_case() {
        for sensitive in [
            "payout:execute",
            "payout:read",
            "admin:users",
            "admin:all",
            "role:grant",
            "roles:read",
            "delete:account",
            "orders:delete",
            "passkey:register",
            "passkey:list",
            "commerce:payout:execute",
            "commerce:role:grant",
            "Payout:Execute",
            "PAYOUT:EXECUTE",
            "commerce.payout.execute",
            "commerce/admin/users",
            "payment:charge",
            "permission:update",
            "auth:policy:update",
            "commerce:*",
            "*",
            "orders:rea*",
        ] {
            assert!(is_sensitive_scope(&scope(sensitive)), "{sensitive}");
        }
        for harmless in [
            "openid",
            "orders:read",
            "orders:write",
            "commerce:orders:read",
            "roleplay:read",
            "administrator-notes:read",
            "payouts-report",
        ] {
            assert!(!is_sensitive_scope(&scope(harmless)), "{harmless}");
        }
    }

    #[test]
    fn only_plain_read_scopes_are_read_only() {
        for read_only in [
            "orders:read",
            "commerce:orders:list",
            "profile:view",
            "Orders:Read",
        ] {
            assert!(is_read_only_scope(&scope(read_only)), "{read_only}");
        }
        for other in [
            "openid",
            "orders:write",
            "orders",
            "read:orders",
            "orders:readwrite",
            "payout:read",
            "admin:read",
            "passkey:list",
            "commerce:*",
        ] {
            assert!(!is_read_only_scope(&scope(other)), "{other}");
        }
    }
}
