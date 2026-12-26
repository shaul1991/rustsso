//! Clients, their region policy and redirect URI matching (`REQ-02`, `REQ-10`, `REQ-11`).

use std::collections::BTreeSet;

use thiserror::Error;
use time::OffsetDateTime;

use crate::{
    Audience, ClientId, CountryCode, Permission, Realm, RealmId, RealmKind, RegionCode, Scope,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientTier {
    FirstParty,
    ThirdPartyUntrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CrossRegionAccess {
    Deny,
    RequireTransferConsent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessDecision {
    Allow,
    /// The subject may proceed only after agreeing to a cross-border data transfer.
    RequireTransferConsent,
    Deny,
}

/// Opt-in regional availability of one app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionPolicy {
    pub supported_regions: BTreeSet<RegionCode>,
    /// Countries a subject may have declared at sign-up. Not matched against request IPs.
    pub allowed_countries: BTreeSet<CountryCode>,
    pub cross_region_access: CrossRegionAccess,
}

impl RegionPolicy {
    /// Decides access from the subject's `home_region` alone.
    ///
    /// `ip_country` is accepted so call sites cannot pass it in place of the home region, and is
    /// deliberately ignored: a KR user travelling abroad must not be blocked. Reacting to a
    /// sudden IP change is a step-up concern handled elsewhere, never a denial here.
    #[must_use]
    pub fn evaluate_access(
        &self,
        subject_home_region: &RegionCode,
        _ip_country: Option<&CountryCode>,
        has_transfer_consent: bool,
    ) -> AccessDecision {
        if self.supported_regions.contains(subject_home_region) {
            return AccessDecision::Allow;
        }
        match self.cross_region_access {
            CrossRegionAccess::Deny => AccessDecision::Deny,
            CrossRegionAccess::RequireTransferConsent if has_transfer_consent => {
                AccessDecision::Allow
            }
            CrossRegionAccess::RequireTransferConsent => AccessDecision::RequireTransferConsent,
        }
    }

    /// Sign-up gate on the country the subject declared. An empty list allows nobody.
    #[must_use]
    pub fn allows_declared_country(&self, declared_country: &CountryCode) -> bool {
        self.allowed_countries.contains(declared_country)
    }
}

/// An OAuth client reconciled from `apps/*.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub client_id: ClientId,
    pub realm_id: RealmId,
    pub tier: ClientTier,
    pub audience: Audience,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: BTreeSet<Scope>,
    pub region_policy: RegionPolicy,
    /// RFC 8693 target audiences this client may exchange a token for.
    pub allowed_exchange_auds: BTreeSet<Audience>,
    /// Pairwise `sub` seed; mandatory for untrusted third-party clients.
    pub pairwise_sector: Option<String>,
    /// Actions that must bypass caches and be checked against the source of truth.
    pub authoritative_actions: BTreeSet<Permission>,
    /// End of the inbound legacy API key window; `None` means legacy keys are not accepted.
    pub legacy_sunset_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ClientError {
    #[error("client belongs to a different realm")]
    RealmMismatch,
    #[error("untrusted third-party clients are not allowed in the workforce admin realm")]
    UntrustedClientInAdminRealm,
    #[error("untrusted third-party clients need a pairwise sector")]
    MissingPairwiseSector,
    #[error("redirect URI #{index} is not acceptable: {reason}")]
    InvalidRedirectUri {
        index: usize,
        reason: RedirectUriError,
    },
}

impl Client {
    /// Checks the client against the realm it is registered in.
    ///
    /// # Errors
    /// Returns the first [`ClientError`] found.
    pub fn validate(&self, realm: &Realm) -> Result<(), ClientError> {
        if self.realm_id != realm.realm_id {
            return Err(ClientError::RealmMismatch);
        }
        if self.tier == ClientTier::ThirdPartyUntrusted {
            if realm.kind == RealmKind::WorkforceAdmin {
                return Err(ClientError::UntrustedClientInAdminRealm);
            }
            if self.pairwise_sector.as_deref().is_none_or(str::is_empty) {
                return Err(ClientError::MissingPairwiseSector);
            }
        }
        for (index, uri) in self.redirect_uris.iter().enumerate() {
            RedirectUriValidator::validate_shape(uri)
                .map_err(|reason| ClientError::InvalidRedirectUri { index, reason })?;
        }
        Ok(())
    }

    /// `true` when `action` must be decided without caches. A wildcard action that could reach
    /// an authoritative one counts as authoritative.
    #[must_use]
    pub fn is_authoritative(&self, action: &Permission) -> bool {
        self.authoritative_actions
            .iter()
            .any(|a| a.covers(action) || action.covers(a))
    }

    #[must_use]
    pub fn accepts_legacy_keys_at(&self, now: OffsetDateTime) -> bool {
        self.legacy_sunset_at.is_some_and(|sunset| now < sunset)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RedirectUriError {
    #[error("empty")]
    Empty,
    #[error("too long")]
    TooLong,
    #[error("contains a wildcard")]
    Wildcard,
    #[error("contains a fragment")]
    Fragment,
    #[error("contains whitespace, control, non-ASCII or backslash characters")]
    ForbiddenCharacter,
    #[error("scheme must be https (or http for loopback)")]
    UnsupportedScheme,
    #[error("http is only allowed for loopback hosts")]
    InsecureHttp,
    #[error("contains userinfo")]
    UserInfo,
    #[error("host or port is malformed")]
    InvalidAuthority,
    #[error("path contains traversal or encoded separators")]
    PathTraversal,
    #[error("does not exactly match a registered redirect URI")]
    NotRegistered,
}

/// Redirect URI checks. Matching is byte-for-byte; nothing is normalised, decoded or prefixed.
pub struct RedirectUriValidator;

impl RedirectUriValidator {
    const MAX_LEN: usize = 2048;

    /// Accepts `requested` only if it is well-formed *and* identical to a registered URI.
    ///
    /// The shape check runs first so a sloppy registration (a stored `*`, a traversal path) can
    /// never be redeemed, even by an identical request.
    ///
    /// # Errors
    /// Returns the [`RedirectUriError`] describing why `requested` was refused.
    pub fn validate_exact<S: AsRef<str>>(
        registered: &[S],
        requested: &str,
    ) -> Result<(), RedirectUriError> {
        Self::validate_shape(requested)?;
        if registered.iter().any(|uri| uri.as_ref() == requested) {
            Ok(())
        } else {
            Err(RedirectUriError::NotRegistered)
        }
    }

    /// Structural rules every redirect URI must meet, at registration and at use.
    ///
    /// # Errors
    /// Returns the first [`RedirectUriError`] found.
    pub fn validate_shape(uri: &str) -> Result<(), RedirectUriError> {
        if uri.is_empty() {
            return Err(RedirectUriError::Empty);
        }
        if uri.len() > Self::MAX_LEN {
            return Err(RedirectUriError::TooLong);
        }
        for byte in uri.bytes() {
            match byte {
                b'*' => return Err(RedirectUriError::Wildcard),
                b'#' => return Err(RedirectUriError::Fragment),
                b'\\' => return Err(RedirectUriError::ForbiddenCharacter),
                0x21..=0x7e => {}
                _ => return Err(RedirectUriError::ForbiddenCharacter),
            }
        }
        let (rest, plain_http) = if let Some(rest) = uri.strip_prefix("https://") {
            (rest, false)
        } else if let Some(rest) = uri.strip_prefix("http://") {
            (rest, true)
        } else {
            return Err(RedirectUriError::UnsupportedScheme);
        };
        let (authority, tail) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        if authority.contains('@') {
            return Err(RedirectUriError::UserInfo);
        }
        let host = host_of(authority).ok_or(RedirectUriError::InvalidAuthority)?;
        if plain_http && !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
            return Err(RedirectUriError::InsecureHttp);
        }
        let path = tail.split('?').next().unwrap_or_default();
        let lowered = path.to_ascii_lowercase();
        if path.contains("//")
            || path.split('/').any(|segment| matches!(segment, "." | ".."))
            || ["%2e", "%2f", "%5c"]
                .iter()
                .any(|encoded| lowered.contains(encoded))
        {
            return Err(RedirectUriError::PathTraversal);
        }
        Ok(())
    }
}

/// Splits `host[:port]` and returns the host when both parts are well-formed.
fn host_of(authority: &str) -> Option<&str> {
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let (host, after) = authority.split_at(end + 1);
        let literal = &host[1..end];
        if literal.is_empty() || !literal.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return None;
        }
        (host, after)
    } else {
        let (host, port) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        let label_ok = |label: &str| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        if !host.split('.').all(label_ok) {
            return None;
        }
        (host, port)
    };
    let port_ok = match port.strip_prefix(':') {
        None => port.is_empty(),
        Some(digits) => {
            !digits.is_empty() && digits.len() <= 5 && digits.bytes().all(|b| b.is_ascii_digit())
        }
    };
    port_ok.then_some(host)
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;
    use crate::{MfaPolicy, RealmSpec};

    const CALLBACK: &str = "https://commerce.example.com/auth/callback";

    fn region(code: &str) -> RegionCode {
        RegionCode::new(code).unwrap()
    }

    fn country(code: &str) -> CountryCode {
        CountryCode::new(code).unwrap()
    }

    fn kr_only(cross_region_access: CrossRegionAccess) -> RegionPolicy {
        RegionPolicy {
            supported_regions: BTreeSet::from([region("KR")]),
            allowed_countries: BTreeSet::from([country("KR")]),
            cross_region_access,
        }
    }

    fn realm(id: &str, kind: RealmKind) -> Realm {
        Realm::new(RealmSpec {
            realm_id: RealmId::new(id).unwrap(),
            kind,
            mfa_policy: MfaPolicy::RequiredPasskey,
            session_idle_sec: 900,
            prevent_email_merge: true,
            allow_self_recovery: false,
            impersonation_max_sec: 900,
            sms_daily_cap: 0,
        })
        .unwrap()
    }

    fn client() -> Client {
        Client {
            client_id: ClientId::new("miniapp-commerce").unwrap(),
            realm_id: RealmId::new("ecosystem").unwrap(),
            tier: ClientTier::FirstParty,
            audience: Audience::new("api:miniapp-commerce").unwrap(),
            redirect_uris: vec![CALLBACK.into()],
            allowed_scopes: BTreeSet::new(),
            region_policy: kr_only(CrossRegionAccess::Deny),
            allowed_exchange_auds: BTreeSet::new(),
            pairwise_sector: None,
            authoritative_actions: BTreeSet::from([Permission::new("payout:execute").unwrap()]),
            legacy_sunset_at: None,
        }
    }

    // SEC-22: a KR user on a German IP passes; a US user is shut out of a KR-only app.
    #[test]
    fn home_region_decides_not_ip_country() {
        let policy = kr_only(CrossRegionAccess::Deny);
        let de = country("DE");
        assert_eq!(
            policy.evaluate_access(&region("KR"), Some(&de), false),
            AccessDecision::Allow
        );
        let kr = country("KR");
        assert_eq!(
            policy.evaluate_access(&region("US"), Some(&kr), false),
            AccessDecision::Deny
        );
        assert_eq!(
            policy.evaluate_access(&region("US"), Some(&kr), true),
            AccessDecision::Deny
        );
    }

    #[test]
    fn unsupported_region_can_be_opened_by_transfer_consent() {
        let policy = kr_only(CrossRegionAccess::RequireTransferConsent);
        assert_eq!(
            policy.evaluate_access(&region("US"), None, false),
            AccessDecision::RequireTransferConsent
        );
        assert_eq!(
            policy.evaluate_access(&region("US"), None, true),
            AccessDecision::Allow
        );
    }

    #[test]
    fn declared_country_gate_is_fail_closed() {
        let policy = kr_only(CrossRegionAccess::Deny);
        assert!(policy.allows_declared_country(&country("KR")));
        assert!(!policy.allows_declared_country(&country("DE")));
        let empty = RegionPolicy {
            allowed_countries: BTreeSet::new(),
            ..policy
        };
        assert!(!empty.allows_declared_country(&country("KR")));
    }

    #[test]
    fn exact_match_is_accepted() {
        assert_eq!(
            RedirectUriValidator::validate_exact(&[CALLBACK], CALLBACK),
            Ok(())
        );
        let loopback = "http://127.0.0.1:8080/cb";
        assert_eq!(
            RedirectUriValidator::validate_exact(&[loopback], loopback),
            Ok(())
        );
        let v6 = "http://[::1]:8080/cb";
        assert_eq!(RedirectUriValidator::validate_exact(&[v6], v6), Ok(()));
    }

    // SEC-05: open redirect, path traversal, sub-domain spoofing.
    #[test]
    fn near_misses_are_rejected() {
        use RedirectUriError as E;
        let cases = [
            ("https://evil.com/auth/callback", E::NotRegistered),
            (
                "https://commerce.example.com.evil.com/auth/callback",
                E::NotRegistered,
            ),
            (
                "https://evil.commerce.example.com/auth/callback",
                E::NotRegistered,
            ),
            (
                "https://commerce.example.com/auth/callback/",
                E::NotRegistered,
            ),
            (
                "https://commerce.example.com/auth/callback?next=x",
                E::NotRegistered,
            ),
            (
                "https://commerce.example.com:443/auth/callback",
                E::NotRegistered,
            ),
            (
                "https://COMMERCE.example.com/auth/callback",
                E::NotRegistered,
            ),
            (
                "https://commerce.example.com@evil.com/auth/callback",
                E::UserInfo,
            ),
            (
                "https://commerce.example.com/auth/../auth/callback",
                E::PathTraversal,
            ),
            (
                "https://commerce.example.com/auth/./callback",
                E::PathTraversal,
            ),
            (
                "https://commerce.example.com/auth/%2e%2e/callback",
                E::PathTraversal,
            ),
            (
                "https://commerce.example.com/auth/%2E%2E%2Fcallback",
                E::PathTraversal,
            ),
            ("https://commerce.example.com//evil.com", E::PathTraversal),
            (
                "https://commerce.example.com/auth/callback#frag",
                E::Fragment,
            ),
            ("https://*.example.com/auth/callback", E::Wildcard),
            (
                "https://commerce.example.com\\@evil.com/",
                E::ForbiddenCharacter,
            ),
            (
                "https://commerce.example.com/auth/callback\n",
                E::ForbiddenCharacter,
            ),
            (
                "https://commerce.example.com/auth/callback ",
                E::ForbiddenCharacter,
            ),
            (
                "https://commérce.example.com/auth/callback",
                E::ForbiddenCharacter,
            ),
            ("http://commerce.example.com/auth/callback", E::InsecureHttp),
            ("http://localhost.evil.com/cb", E::InsecureHttp),
            (
                "HTTPS://commerce.example.com/auth/callback",
                E::UnsupportedScheme,
            ),
            ("javascript:alert(1)", E::UnsupportedScheme),
            ("//evil.com/auth/callback", E::UnsupportedScheme),
            ("https:///auth/callback", E::InvalidAuthority),
            ("https://commerce..example.com/cb", E::InvalidAuthority),
            ("https://commerce.example.com:/cb", E::InvalidAuthority),
            ("https://commerce.example.com:80a/cb", E::InvalidAuthority),
            ("https://[::1/cb", E::InvalidAuthority),
            ("https://ex%61mple.com/cb", E::InvalidAuthority),
            ("", E::Empty),
        ];
        for (requested, expected) in cases {
            assert_eq!(
                RedirectUriValidator::validate_exact(&[CALLBACK], requested),
                Err(expected),
                "{requested:?}"
            );
        }
        let long = format!("https://a.example/{}", "a".repeat(2048));
        assert_eq!(
            RedirectUriValidator::validate_exact(&[&long], &long),
            Err(E::TooLong)
        );
    }

    #[test]
    fn a_bad_registration_cannot_be_redeemed_by_an_identical_request() {
        for stored in ["*", "https://*.example.com/cb", "https://a.example/x/../cb"] {
            assert!(RedirectUriValidator::validate_exact(&[stored], stored).is_err());
        }
    }

    #[test]
    fn client_validation() {
        let eco = realm("ecosystem", RealmKind::Ecosystem);
        assert_eq!(client().validate(&eco), Ok(()));
        assert_eq!(
            client().validate(&realm("admin", RealmKind::WorkforceAdmin)),
            Err(ClientError::RealmMismatch)
        );

        let third_party = Client {
            tier: ClientTier::ThirdPartyUntrusted,
            ..client()
        };
        assert_eq!(
            third_party.validate(&eco),
            Err(ClientError::MissingPairwiseSector)
        );
        let with_sector = Client {
            pairwise_sector: Some("sector-a".into()),
            ..third_party
        };
        assert_eq!(with_sector.validate(&eco), Ok(()));

        let in_admin = Client {
            realm_id: RealmId::new("admin").unwrap(),
            ..with_sector
        };
        assert_eq!(
            in_admin.validate(&realm("admin", RealmKind::WorkforceAdmin)),
            Err(ClientError::UntrustedClientInAdminRealm)
        );

        let wildcard = Client {
            redirect_uris: vec![CALLBACK.into(), "*".into()],
            ..client()
        };
        assert_eq!(
            wildcard.validate(&eco),
            Err(ClientError::InvalidRedirectUri {
                index: 1,
                reason: RedirectUriError::Wildcard
            })
        );
    }

    #[test]
    fn authoritative_actions_and_legacy_window() {
        let perm = |s| Permission::new(s).unwrap();
        let c = client();
        assert!(c.is_authoritative(&perm("payout:execute")));
        assert!(c.is_authoritative(&perm("payout:*")));
        assert!(!c.is_authoritative(&perm("orders:read")));

        let t0 = OffsetDateTime::UNIX_EPOCH;
        assert!(!c.accepts_legacy_keys_at(t0));
        let legacy = Client {
            legacy_sunset_at: Some(t0 + Duration::days(30)),
            ..c
        };
        assert!(legacy.accepts_legacy_keys_at(t0));
        assert!(!legacy.accepts_legacy_keys_at(t0 + Duration::days(30)));
    }
}
