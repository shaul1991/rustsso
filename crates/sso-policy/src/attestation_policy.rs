//! Which `WebAuthn` authenticators a realm or client accepts.
//!
//! This module judges facts; it does not parse or verify attestation. The caller verifies the
//! statement (signature, certificate chain, metadata) and reports the result as
//! [`AttestationTrust`]. Assertions carry no attestation, so at login the caller combines the
//! facts stored at registration with the fresh `user_verified` and backup flags.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::engine::{PolicyDocument, PolicyEngine, check_version, string_serde};

/// Authenticator model id: a UUID in hyphenated form, holding its 16 raw bytes (`Uuid::into_bytes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Aaguid(pub [u8; 16]);

impl Aaguid {
    /// The all-zero id reported by authenticators that do not disclose their model.
    pub const UNKNOWN: Self = Self([0; 16]);
}

impl FromStr for Aaguid {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        u128::from_str_radix(&text.replace('-', ""), 16)
            .map(|value| Self(value.to_be_bytes()))
            .ok()
            // Only the canonical grouping survives the round trip.
            .filter(|aaguid| aaguid.to_string().eq_ignore_ascii_case(text))
            .ok_or_else(|| format!("invalid AAGUID {text:?}"))
    }
}

impl fmt::Display for Aaguid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = format!("{:032x}", u128::from_be_bytes(self.0));
        let (head, node) = hex.split_at(20);
        write!(f, "{}-{}-{}-", &head[..8], &head[8..12], &head[12..16])?;
        write!(f, "{}-{node}", &head[16..])
    }
}

string_serde!(Aaguid);

/// Written as `{mode: hardware_only}` or `{mode: allowed_aaguids, aaguids: [...]}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "aaguids", deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum AttestationMode {
    Any,
    /// Device-bound authenticators with verified attestation; no synced or syncable passkeys.
    HardwareOnly,
    /// Only these models, proven by verified attestation.
    AllowedAaguids(BTreeSet<Aaguid>),
    /// Everything but these models. An undisclosed model is rejected as well. Without verified
    /// attestation the model is self-reported, so use an allowlist against a hostile client.
    DeniedAaguids(BTreeSet<Aaguid>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatorPolicy {
    pub attestation: AttestationMode,
    #[serde(default = "crate::model::default_true")]
    pub require_user_verification: bool,
}

/// Policies per realm and, optionally, per client. Both apply, so a client can only tighten
/// its realm's policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatorPolicies {
    pub schema_version: u32,
    pub realms: BTreeMap<String, AuthenticatorPolicy>,
    #[serde(default)]
    pub clients: BTreeMap<String, AuthenticatorPolicy>,
}

/// Result of the caller's cryptographic verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationTrust {
    /// No statement, or one that was not verified.
    Unverified,
    /// Signed by the credential key itself; proves nothing about the model.
    SelfAttested,
    /// Signature valid and chained to a trusted root of the model's vendor.
    ChainVerified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationStatement {
    pub trust: AttestationTrust,
    /// Model id from the attestation certificate extension, when it has one.
    pub certificate_aaguid: Option<Aaguid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatorFacts {
    pub aaguid: Aaguid,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub attestation: AttestationStatement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "violation", rename_all = "snake_case")]
pub enum AuthenticatorViolation {
    #[error("the realm has no authenticator policy")]
    UnknownRealm,
    #[error("user verification is required")]
    UserVerificationRequired,
    #[error("a backed-up credential must also be backup-eligible")]
    InconsistentBackupFlags,
    #[error("synced or backup-eligible passkeys are not accepted")]
    BackupEligible,
    #[error("a verified attestation is required")]
    AttestationNotVerified,
    #[error("the attestation certificate is for another model, {certificate}")]
    AaguidMismatch { certificate: Aaguid },
    #[error("the authenticator does not disclose its model")]
    AaguidUnknown,
    #[error("authenticator model {aaguid} is not on the allowlist")]
    AaguidNotAllowed { aaguid: Aaguid },
    #[error("authenticator model {aaguid} is denied")]
    AaguidDenied { aaguid: Aaguid },
}

impl PolicyDocument for AuthenticatorPolicies {
    const NAME: &'static str = "attestation_policy";

    fn validate(&self) -> Result<(), String> {
        check_version(self.schema_version)?;
        for (id, policy) in self.realms.iter().chain(&self.clients) {
            if let AttestationMode::AllowedAaguids(set) | AttestationMode::DeniedAaguids(set) =
                &policy.attestation
                && (set.is_empty() || set.contains(&Aaguid::UNKNOWN))
            {
                return Err(format!("{id:?}: aaguids must be non-empty and non-zero"));
            }
        }
        Ok(())
    }
}

impl AuthenticatorPolicies {
    /// Loads a policy document written in YAML or JSON.
    ///
    /// # Errors
    /// If it does not parse, or has an unsupported version, an empty AAGUID list, or one with
    /// the all-zero AAGUID.
    pub fn from_yaml(text: &str) -> Result<Self, Error> {
        Ok(PolicyEngine::from_yaml(text)?.policy)
    }

    /// Applies the realm's policy and, if there is one, the client's.
    ///
    /// # Errors
    /// Every distinct violation. A realm without a policy accepts nothing.
    pub fn check(
        &self,
        realm: &str,
        client_id: Option<&str>,
        facts: &AuthenticatorFacts,
    ) -> Result<(), Vec<AuthenticatorViolation>> {
        let Some(realm_policy) = self.realms.get(realm) else {
            return Err(vec![AuthenticatorViolation::UnknownRealm]);
        };
        let mut violations = Vec::new();
        let client_policy = client_id.and_then(|id| self.clients.get(id));
        for policy in std::iter::once(realm_policy).chain(client_policy) {
            for violation in policy.violations(facts) {
                if !violations.contains(&violation) {
                    violations.push(violation);
                }
            }
        }
        let accepted = violations.is_empty();
        accepted.then_some(()).ok_or(violations)
    }
}

impl AuthenticatorPolicy {
    fn violations(&self, facts: &AuthenticatorFacts) -> Vec<AuthenticatorViolation> {
        let mut violations = Vec::new();
        if self.require_user_verification && !facts.user_verified {
            violations.push(AuthenticatorViolation::UserVerificationRequired);
        }
        if facts.backup_state && !facts.backup_eligible {
            violations.push(AuthenticatorViolation::InconsistentBackupFlags);
        }
        let hardware_only = self.attestation == AttestationMode::HardwareOnly;
        if hardware_only && (facts.backup_eligible || facts.backup_state) {
            violations.push(AuthenticatorViolation::BackupEligible);
        }
        let aaguid = facts.aaguid;
        let allowlist = matches!(self.attestation, AttestationMode::AllowedAaguids(_));
        let must_verify = hardware_only || allowlist;
        let statement = check_attestation_statement(&facts.attestation, aaguid, must_verify);
        violations.extend(statement.err());
        match &self.attestation {
            AttestationMode::AllowedAaguids(allowed) if !allowed.contains(&aaguid) => {
                violations.push(AuthenticatorViolation::AaguidNotAllowed { aaguid });
            }
            AttestationMode::DeniedAaguids(_) if aaguid == Aaguid::UNKNOWN => {
                violations.push(AuthenticatorViolation::AaguidUnknown);
            }
            AttestationMode::DeniedAaguids(denied) if denied.contains(&aaguid) => {
                violations.push(AuthenticatorViolation::AaguidDenied { aaguid });
            }
            _ => {}
        }
        violations
    }
}

/// Checks that a statement is consistent with the authenticator's claimed model and, with
/// `must_verify`, that it is chained to a trusted root.
///
/// # Errors
/// The first problem found.
pub fn check_attestation_statement(
    statement: &AttestationStatement,
    claimed: Aaguid,
    must_verify: bool,
) -> Result<(), AuthenticatorViolation> {
    if let Some(certificate) = statement.certificate_aaguid
        && certificate != claimed
    {
        return Err(AuthenticatorViolation::AaguidMismatch { certificate });
    }
    if must_verify && statement.trust != AttestationTrust::ChainVerified {
        return Err(AuthenticatorViolation::AttestationNotVerified);
    }
    Ok(())
}
