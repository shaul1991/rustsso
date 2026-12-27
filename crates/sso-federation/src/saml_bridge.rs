//! SAML 2.0 enterprise assertion bridge: service-provider metadata, and a
//! signed SAML response in, a [`BrokeredIdentity`] out.
//!
//! The response checks are those of the crate's one SAML validator (`saml.rs`), which the
//! tenant broker uses too: DTD, entity, comment and processing-instruction refusal, exactly
//! one signed `Assertion`, `Issuer`, `Destination`, `Recipient`, `AudienceRestriction`,
//! `InResponseTo`, the validity window and the assertion-id replay store. The bridge adds
//! the single-use request id, the provider configuration and the claim mapping.
//!
//! # XML signature
//! Signature cryptography is the [`XmlSignatureVerifier`] port, and
//! [`XmlDsigVerifier`](crate::XmlDsigVerifier) is its implementation: exclusive C14N, SHA-2
//! digests, RSA-SHA256 and ECDSA-P256-SHA256. The validator decides *which* bytes
//! the signature must cover and hands them to the port as byte ranges of the one assertion
//! it then reads; the port canonicalises them, checks the digest and the RSA or ECDSA
//! signature with a key pinned in [`SamlProviderConfig::key_pins`], and names that key.
//! There is no unsigned mode: a response whose assertion carries no acceptable signature
//! never reaches the port. The contract tests plug in a real ECDSA P-256 verifier that
//! compares the ranges byte for byte, which is exact for documents already in canonical form.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sso_crypto::hash::sha256;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::Error;
use crate::broker::SAML_EMAIL_ATTRIBUTES;
use crate::broker::external::{
    BrokeredIdentity, ClaimMappingRule, SingleUseStore, admit_email, random_token,
};
use crate::keyed::MonotonicClock;
use crate::replay::AssertionReplayStore;
pub use crate::saml::SamlSignatureVerifier as XmlSignatureVerifier;
use crate::saml::{SamlResponseValidator, SamlSpConfig};
use crate::trust::{IdpTrustContext, KeyPin};

/// How long a request id issued by [`begin_saml_request`] may be answered.
pub const SAML_REQUEST_TTL: Duration = Duration::minutes(10);

/// One external SAML 2.0 identity provider of a realm, and this service provider's side of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlProviderConfig {
    /// This provider's name inside the realm; part of the key of every brokered identity.
    pub provider_id: String,
    /// The realm the provider is registered in.
    pub realm_id: String,
    /// The tenant the provider belongs to; part of the trust context the signature port sees.
    pub tenant_id: Uuid,
    /// The identity provider's entity id: the exact `Issuer`.
    pub idp_entity_id: String,
    /// This service provider's entity id: the exact `Audience`.
    pub sp_entity_id: String,
    /// The assertion consumer service URL (`https`): the exact `Destination` and `Recipient`.
    pub acs_url: String,
    /// Allowed clock skew in seconds, at most [`MAX_CLOCK_SKEW_SECS`](crate::MAX_CLOCK_SKEW_SECS).
    pub clock_skew_secs: u32,
    /// The only keys the provider's signatures may be made with. Never empty.
    pub key_pins: BTreeSet<KeyPin>,
    /// Whether the provider vouches that the e-mail addresses it asserts are verified. SAML
    /// has no `email_verified`; off unless the operator knows it to hold for this provider.
    pub idp_verifies_email: bool,
    /// If not empty, the only e-mail domains that may sign in (requires `idp_verifies_email`).
    pub allowed_email_domains: BTreeSet<String>,
    /// Groups, roles and the account-linking opt-in. `groups_claim` names an attribute.
    pub claim_mapping: ClaimMappingRule,
}

/// What a request id stands for until its response redeems it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSamlRequest {
    realm_id: String,
    provider_id: String,
}

/// What a validated SAML response asserts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SamlAssertionClaims {
    /// The assertion's `ID`, now consumed.
    pub assertion_id: String,
    /// The subject's `NameID`.
    pub name_id: String,
    /// Attribute values by attribute `Name`.
    pub attributes: BTreeMap<String, Vec<String>>,
    /// End of the assertion's validity.
    pub not_on_or_after: OffsetDateTime,
    /// The mapped identity.
    pub identity: BrokeredIdentity,
}

impl SamlProviderConfig {
    fn validator<C: MonotonicClock>(
        &self,
        verifier: Arc<dyn XmlSignatureVerifier>,
        replay: Arc<AssertionReplayStore<C>>,
    ) -> Result<SamlResponseValidator<C>, Error> {
        if self.provider_id.is_empty() || self.realm_id.is_empty() || self.key_pins.is_empty() {
            return Err(Error::InvalidConfig("SAML provider, realm and key_pins"));
        }
        if !self.acs_url.starts_with("https://") {
            return Err(Error::InvalidConfig("the SAML ACS URL must be https"));
        }
        let trust = IdpTrustContext {
            realm_id: self.realm_id.clone(),
            tenant_id: self.tenant_id,
            fed_id: self.provider_id.clone(),
            issuer: self.idp_entity_id.clone(),
            key_pins: self.key_pins.clone(),
        };
        let sp = SamlSpConfig {
            enable_saml: true,
            sp_entity_id: self.sp_entity_id.clone(),
            acs_url: self.acs_url.clone(),
            clock_skew_secs: self.clock_skew_secs,
        };
        SamlResponseValidator::new(sp, trust, Some(verifier), replay)
    }

    /// The SAML 2.0 metadata of this service provider: its entity id and its HTTP-POST
    /// assertion consumer service, with `WantAssertionsSigned="true"`.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] if the entity id is empty or the ACS URL is not `https`.
    pub fn sp_metadata_xml(&self) -> Result<String, Error> {
        if self.sp_entity_id.is_empty() || !self.acs_url.starts_with("https://") {
            return Err(Error::InvalidConfig("SAML entity id and https ACS URL"));
        }
        let escape = |value: &str| {
            value
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
        };
        Ok(format!(
            concat!(
                r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}">"#,
                r#"<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" "#,
                r#"protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">"#,
                "<md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>",
                r#"<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" "#,
                r#"Location="{}" index="0" isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>"#,
            ),
            escape(&self.sp_entity_id),
            escape(&self.acs_url),
        ))
    }
}

/// Issues the `ID` of an authentication request to `config`'s provider: 256 random bits,
/// redeemable once within [`SAML_REQUEST_TTL`] by the response that names it in `InResponseTo`.
///
/// # Errors
/// [`Error::ReplayStoreSaturated`] if the store is full.
pub async fn begin_saml_request<S: SingleUseStore<PendingSamlRequest>>(
    config: &SamlProviderConfig,
    requests: &S,
    now: OffsetDateTime,
) -> Result<String, Error> {
    // An XML `ID` may not start with a digit.
    let request_id = format!("_{}", random_token()?);
    let pending = PendingSamlRequest {
        realm_id: config.realm_id.clone(),
        provider_id: config.provider_id.clone(),
    };
    let expires_at = now + SAML_REQUEST_TTL;
    let key = sha256(request_id.as_bytes());
    requests.put(key, pending, expires_at).await?;
    Ok(request_id)
}

/// Validates the SAML response `xml` as the answer to the request `in_response_to` and maps
/// its assertion to a [`BrokeredIdentity`].
///
/// `in_response_to` is redeemed first, once: an unknown, expired or already answered request
/// id, or one issued for another realm or provider, refuses the response, and the id is
/// spent whatever the response turns out to be. Then every check listed in the module
/// documentation runs, the assertion id is consumed in `replay`, and the e-mail policy and
/// the [`ClaimMappingRule`] are applied. The e-mail address is the first of the well-known
/// e-mail attributes present; the `NameID` is the identity's `provider_sub`.
///
/// # Errors
/// [`Error::SamlAssertionRejected`], [`Error::SamlXxeRejected`], [`Error::SamlMalformed`],
/// [`Error::SamlSignatureUnverified`], [`Error::SamlReplay`], [`Error::ReplayStoreSaturated`],
/// [`Error::EmailNotVerified`], [`Error::EmailDomainNotAllowed`] or [`Error::InvalidConfig`].
pub async fn validate_saml_assertion<S, C>(
    config: &SamlProviderConfig,
    verifier: Arc<dyn XmlSignatureVerifier>,
    replay: Arc<AssertionReplayStore<C>>,
    requests: &S,
    xml: &str,
    in_response_to: &str,
    now: OffsetDateTime,
) -> Result<SamlAssertionClaims, Error>
where
    S: SingleUseStore<PendingSamlRequest>,
    C: MonotonicClock,
{
    let validator = config.validator(verifier, replay)?;
    let key = sha256(in_response_to.as_bytes());
    let issued_for = |pending: &PendingSamlRequest| {
        pending.realm_id == config.realm_id && pending.provider_id == config.provider_id
    };
    if !requests
        .take(key, now)
        .await
        .is_some_and(|p| issued_for(&p))
    {
        return Err(Error::SamlAssertionRejected("InResponseTo"));
    }
    let assertion = validator.validate(&config.realm_id, xml, in_response_to, now)?;

    let values = |name: &str| assertion.attributes.get(name).map(Vec::as_slice);
    let email = SAML_EMAIL_ATTRIBUTES
        .iter()
        .find_map(|name| values(name)?.first())
        .map(String::as_str);
    let email_ok = config.idp_verifies_email;
    let email = admit_email(email, email_ok, false, &config.allowed_email_domains)?;
    let rule = &config.claim_mapping;
    let groups = rule.groups_claim.as_deref().and_then(values);
    let groups = groups.unwrap_or_default().iter().map(String::as_str);
    let key = (&*config.realm_id, &*config.provider_id, &*assertion.name_id);
    let identity = rule.map(key, email, email_ok, groups);
    Ok(SamlAssertionClaims {
        assertion_id: assertion.assertion_id,
        name_id: assertion.name_id,
        attributes: assertion.attributes,
        not_on_or_after: assertion.not_on_or_after,
        identity,
    })
}
