//! Opt-in SAML 2.0 response validation (`SEC-22`): parsing and condition checks only.
//!
//! The cryptography of XML signature verification is a port ([`SamlSignatureVerifier`]);
//! *which* bytes the signature must cover is decided here and handed to the port as byte
//! ranges of the one assertion that is then read. Without a port, every response is refused.

use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use roxmltree::{Document, Node, ParsingOptions};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::Error;
use crate::keyed::{MonotonicClock, SystemClock};
use crate::replay::AssertionReplayStore;
use crate::trust::{IdpTrustContext, KeyPin};

const PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
pub(crate) const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const ENVELOPED_SIGNATURE: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
pub(crate) const EXCLUSIVE_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// `SignatureMethod` algorithms a response may name. No SHA-1, no HMAC.
const SIGNATURE_METHODS: [&str; 6] = [
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
];
/// `DigestMethod` algorithms a response may name.
const DIGEST_METHODS: [&str; 3] = [
    "http://www.w3.org/2001/04/xmlenc#sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512",
];

/// Largest SAML response accepted, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Longest an assertion may remain valid from the moment it is presented.
pub const MAX_ASSERTION_LIFETIME: Duration = Duration::minutes(10);
/// Largest clock skew a [`SamlSpConfig`] may allow, in seconds.
pub const MAX_CLOCK_SKEW_SECS: u32 = 60;

const MAX_NODES: u32 = 10_000;
const MAX_ID_LEN: usize = 256;
const MAX_ATTRIBUTES: usize = 64;

/// The signature of a SAML response did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamlSignatureInvalid;

/// The one signature the validator will rely on, located in the document.
///
/// The validator has already established that `assertion` is the only `Assertion` of the
/// response and a direct child of it, that `signature` is its direct child, and that the
/// signature has exactly one `Reference`, to `#` + the assertion's `ID`, with no transform
/// other than enveloped-signature and exclusive canonicalisation. The ranges are byte ranges
/// into `document`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignedAssertion<'a> {
    /// The registered identity provider the response was presented for: realm, tenant,
    /// `fed_id`, issuer and the pins of the only keys its signature may be made with.
    pub trust: &'a IdpTrustContext,
    /// The whole response.
    pub document: &'a str,
    /// The `Assertion` element: the bytes the digest must cover, less `signature`.
    pub assertion: Range<usize>,
    /// The `ds:Signature` element inside `assertion`.
    pub signature: Range<usize>,
    /// The `ds:SignedInfo` element inside `signature`: the bytes the signature value covers.
    pub signed_info: Range<usize>,
    /// `SignatureMethod/@Algorithm`, one of the RSA / ECDSA SHA-2 methods.
    pub signature_method: &'a str,
    /// `DigestMethod/@Algorithm`, one of the SHA-2 digests.
    pub digest_method: &'a str,
    /// The text of `DigestValue` (base64).
    pub digest_value: &'a str,
    /// The text of `SignatureValue` (base64).
    pub signature_value: &'a str,
}

/// Verifies the XML signature of a SAML assertion against the key pinned for an identity
/// provider.
pub trait SamlSignatureVerifier: Send + Sync {
    /// Verifies `signed` with a key pinned for the provider `signed.trust`, and returns the
    /// [`KeyPin`] of the key that verified it:
    ///
    /// 1. the digest (`digest_method`) of the canonical form of
    ///    `document[assertion]` with `document[signature]` removed equals `digest_value`;
    /// 2. `signature_value` is a valid `signature_method` signature, by the pinned key, of
    ///    the canonical form of `document[signed_info]`.
    ///
    /// The key must be chosen for the whole of `signed.trust` (realm, tenant, `fed_id`), from
    /// the keys in `signed.trust.key_pins`, and never by the issuer string alone: another
    /// tenant's provider may publish the same issuer. The validator refuses the response
    /// unless the returned pin is one of `signed.trust.key_pins`. Compute the RFC 7638
    /// thumbprint of the key that verified the signature with [`KeyPin::of_saml_ec_key`]
    /// or [`KeyPin::of_saml_rsa_key`].
    ///
    /// An implementation must take the element to verify from these ranges. It must not
    /// resolve the `Reference` itself, look the element up by `ID`, or use a key found in
    /// the document's `KeyInfo`: any of those reopens signature wrapping.
    ///
    /// # Errors
    /// [`SamlSignatureInvalid`] if either check fails or the algorithms are not supported.
    fn verify(&self, signed: &SignedAssertion<'_>) -> Result<KeyPin, SamlSignatureInvalid>;
}

/// The service-provider side of one tenant's SAML federation.
///
/// Built by the broker from the tenant's `federated_idps` row and from nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SamlSpConfig {
    /// SAML is refused unless the tenant opted in.
    pub enable_saml: bool,
    /// This service provider's entity id: the required `Audience`.
    pub sp_entity_id: String,
    /// The assertion consumer service URL: the required `Destination` and `Recipient`.
    pub acs_url: String,
    /// Allowed clock skew in seconds, at most [`MAX_CLOCK_SKEW_SECS`].
    pub clock_skew_secs: u32,
}

/// What a validated response asserts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlAssertion {
    /// The assertion's `ID`, now consumed.
    pub assertion_id: String,
    /// The subject's `NameID`: the `provider_sub` of the federated identity.
    pub name_id: String,
    /// Attribute values by attribute `Name`.
    pub attributes: BTreeMap<String, Vec<String>>,
    /// End of the assertion's validity.
    pub not_on_or_after: OffsetDateTime,
}

/// Validates SAML 2.0 responses for one tenant's identity provider.
pub(crate) struct SamlResponseValidator<C = SystemClock> {
    config: SamlSpConfig,
    trust: IdpTrustContext,
    verifier: Option<Arc<dyn SamlSignatureVerifier>>,
    replay: Arc<AssertionReplayStore<C>>,
}

impl<C> std::fmt::Debug for SamlResponseValidator<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlResponseValidator")
            .field("config", &self.config)
            .field("has_signature_verifier", &self.verifier.is_some())
            .finish_non_exhaustive()
    }
}

impl<C: MonotonicClock> SamlResponseValidator<C> {
    /// `verifier` is the XML signature port; with `None` every response is refused.
    /// `replay` is shared by every validator of the process.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] if an identifier is empty or the skew exceeds
    /// [`MAX_CLOCK_SKEW_SECS`].
    pub(crate) fn new(
        config: SamlSpConfig,
        trust: IdpTrustContext,
        verifier: Option<Arc<dyn SamlSignatureVerifier>>,
        replay: Arc<AssertionReplayStore<C>>,
    ) -> Result<Self, Error> {
        if trust.issuer.is_empty() || config.sp_entity_id.is_empty() || config.acs_url.is_empty() {
            return Err(Error::InvalidConfig(
                "SAML entity ids and ACS URL are required",
            ));
        }
        if config.clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(Error::InvalidConfig(
                "SAML clock skew is at most 60 seconds",
            ));
        }
        Ok(Self {
            config,
            trust,
            verifier,
            replay,
        })
    }

    /// Validates the SAML response `xml` received in `realm` as the answer to the
    /// authentication request `expected_in_response_to`, and consumes its assertion id.
    ///
    /// In order:
    /// 1. the tenant must have SAML enabled;
    /// 2. a document with `<!DOCTYPE` or `<!ENTITY` is refused before it is parsed, and the
    ///    parser itself refuses DTDs, so no entity is ever expanded or fetched;
    /// 3. comments, processing instructions, duplicate `ID`s anywhere in the document,
    ///    encrypted assertions and anything but exactly one `Assertion` directly under the
    ///    `Response` are refused;
    /// 4. that `Assertion` must carry, as a direct child, the one `ds:Signature` relied on:
    ///    a single `Reference` whose `URI` is `#` + the assertion's `ID`, transforms limited
    ///    to enveloped-signature and exclusive canonicalisation, SHA-2 algorithms only. Any
    ///    other `ds:Signature` in the document, except one directly under the `Response`
    ///    (which is ignored), is refused. The signature port is then given the byte ranges
    ///    of exactly that assertion and signature ([`SignedAssertion`]), and everything read
    ///    afterwards is read from that same assertion node;
    /// 5. `Destination`, `InResponseTo`, the status, `Issuer`, `NotBefore` /
    ///    `NotOnOrAfter`, the conditions and the subject confirmation must all hold: an
    ///    unknown condition, an empty or inverted validity window, and a
    ///    `SubjectConfirmation` that is not bearer or lacks, or fails, any of `Recipient`,
    ///    `InResponseTo`, `NotOnOrAfter` (and `NotBefore`, if it has one) refuse the response;
    /// 6. the assertion `ID` must not have been used before in the realm.
    ///
    /// identity provider-initiated responses (no `InResponseTo`) are not accepted.
    ///
    /// # Errors
    /// [`Error::SamlDisabled`], [`Error::SamlXxeRejected`], [`Error::SamlMalformed`],
    /// [`Error::SamlSignatureUnverified`], [`Error::SamlAssertionRejected`],
    /// [`Error::SamlReplay`] or [`Error::ReplayStoreSaturated`] for the first check that
    /// fails.
    pub(crate) fn validate(
        &self,
        realm: &str,
        xml: &str,
        expected_in_response_to: &str,
        now: OffsetDateTime,
    ) -> Result<SamlAssertion, Error> {
        if !self.config.enable_saml {
            return Err(Error::SamlDisabled);
        }
        if expected_in_response_to.is_empty() {
            return Err(Error::InvalidInput("in_response_to"));
        }
        let document = parse_response(xml)?;
        let Some(verifier) = self.verifier.as_deref() else {
            return Err(Error::SamlSignatureUnverified);
        };
        let (response, assertion) = single_assertion(&document)?;
        id_of(response)?;
        let assertion_id = id_of(assertion)?;

        let signed = signed_assertion(&self.trust, xml, response, assertion)?;
        let signed_with = verifier
            .verify(&signed)
            .map_err(|SamlSignatureInvalid| Error::SamlSignatureUnverified)?;
        // The port names the key it used, and that key must be one pinned in this provider's
        // row. A port that found a key by issuer alone, and so used the key of another
        // tenant's provider with the same issuer, is not believed.
        if !self.trust.pins(&signed_with) {
            return Err(Error::SamlSignatureUnverified);
        }

        self.check_response(response, expected_in_response_to)?;
        let not_on_or_after = self.check_conditions(assertion, now)?;
        let name_id = self.check_subject(assertion, expected_in_response_to, now)?;
        let attributes = attributes_of(assertion)?;

        // Last, so that only a response that is valid in every other respect uses up its id.
        self.replay.consume(realm, assertion_id)?;
        Ok(SamlAssertion {
            assertion_id: assertion_id.to_owned(),
            name_id,
            attributes,
            not_on_or_after,
        })
    }

    fn skew(&self) -> Duration {
        Duration::seconds(i64::from(self.config.clock_skew_secs))
    }

    fn check_response(&self, response: Node<'_, '_>, in_response_to: &str) -> Result<(), Error> {
        if response.attribute("Destination") != Some(self.config.acs_url.as_str()) {
            return Err(Error::SamlAssertionRejected("Destination"));
        }
        if response.attribute("InResponseTo") != Some(in_response_to) {
            return Err(Error::SamlAssertionRejected("InResponseTo"));
        }
        let status = only_child(response, PROTOCOL_NS, "Status")?
            .ok_or(Error::SamlMalformed("Status is missing"))?;
        let code = only_child(status, PROTOCOL_NS, "StatusCode")?
            .ok_or(Error::SamlMalformed("StatusCode is missing"))?;
        if code.attribute("Value") != Some(STATUS_SUCCESS) {
            return Err(Error::SamlAssertionRejected("Status"));
        }
        if let Some(issuer) = only_child(response, ASSERTION_NS, "Issuer")?
            && text_of(issuer)? != self.trust.issuer
        {
            return Err(Error::SamlAssertionRejected("Issuer"));
        }
        Ok(())
    }

    /// Returns the assertion's `NotOnOrAfter`.
    fn check_conditions(
        &self,
        assertion: Node<'_, '_>,
        now: OffsetDateTime,
    ) -> Result<OffsetDateTime, Error> {
        let issuer = only_child(assertion, ASSERTION_NS, "Issuer")?
            .ok_or(Error::SamlMalformed("Issuer is missing"))?;
        if text_of(issuer)? != self.trust.issuer {
            return Err(Error::SamlAssertionRejected("Issuer"));
        }

        let conditions = only_child(assertion, ASSERTION_NS, "Conditions")?
            .ok_or(Error::SamlMalformed("Conditions is missing"))?;
        let not_before = instant_of(conditions, "NotBefore")?
            .ok_or(Error::SamlAssertionRejected("NotBefore"))?;
        let not_on_or_after = instant_of(conditions, "NotOnOrAfter")?
            .ok_or(Error::SamlAssertionRejected("NotOnOrAfter"))?;
        if not_before >= not_on_or_after {
            return Err(Error::SamlAssertionRejected("NotBefore"));
        }
        if now + self.skew() < not_before {
            return Err(Error::SamlAssertionRejected("NotBefore"));
        }
        if now - self.skew() >= not_on_or_after || not_on_or_after - now > MAX_ASSERTION_LIFETIME {
            return Err(Error::SamlAssertionRejected("NotOnOrAfter"));
        }

        // Every condition must be understood and must hold. Every restriction must name this
        // service provider; one that does not, or none at all, means the assertion was not
        // issued for it.
        let mut restricted = false;
        for condition in conditions.children() {
            if condition.is_text() && condition.text().is_some_and(|text| text.trim().is_empty()) {
                continue;
            }
            if is(condition, ASSERTION_NS, "AudienceRestriction") {
                let mut names_us = false;
                for audience in condition.children().filter(Node::is_element) {
                    if !is(audience, ASSERTION_NS, "Audience") {
                        return Err(Error::SamlAssertionRejected("AudienceRestriction"));
                    }
                    names_us |= text_of(audience)? == self.config.sp_entity_id;
                }
                if !names_us {
                    return Err(Error::SamlAssertionRejected("AudienceRestriction"));
                }
                restricted = true;
            } else if is(condition, ASSERTION_NS, "OneTimeUse") {
                // Honoured unconditionally: every assertion id is consumed.
            } else {
                // `ProxyRestriction`, a `Condition` extension, or anything else: a
                // condition that is not evaluated cannot be assumed to hold.
                return Err(Error::SamlAssertionRejected("Conditions"));
            }
        }
        if !restricted {
            return Err(Error::SamlAssertionRejected("AudienceRestriction"));
        }
        Ok(not_on_or_after)
    }

    /// Returns the `NameID`.
    fn check_subject(
        &self,
        assertion: Node<'_, '_>,
        in_response_to: &str,
        now: OffsetDateTime,
    ) -> Result<String, Error> {
        let subject = only_child(assertion, ASSERTION_NS, "Subject")?
            .ok_or(Error::SamlMalformed("Subject is missing"))?;
        let name_id = only_child(subject, ASSERTION_NS, "NameID")?
            .ok_or(Error::SamlMalformed("NameID is missing"))?;
        let name_id = text_of(name_id)?;
        if name_id.is_empty() || name_id.len() > MAX_ID_LEN {
            return Err(Error::SamlMalformed("NameID"));
        }

        // Every confirmation must be a bearer confirmation that holds in full: one that
        // cannot be checked is not skipped in favour of another.
        let rejected = Error::SamlAssertionRejected("SubjectConfirmation");
        let mut confirmed = false;
        for confirmation in children(subject, ASSERTION_NS, "SubjectConfirmation") {
            if confirmation.attribute("Method") != Some(BEARER) {
                return Err(rejected);
            }
            let Some(data) = only_child(confirmation, ASSERTION_NS, "SubjectConfirmationData")?
            else {
                return Err(rejected);
            };
            let Some(not_on_or_after) = instant_of(data, "NotOnOrAfter")? else {
                return Err(rejected);
            };
            // The Web SSO profile forbids `NotBefore` here. If one is sent anyway it must
            // describe a window that is open now.
            let not_before = instant_of(data, "NotBefore")?;
            let window_is_open = now - self.skew() < not_on_or_after
                && not_before.is_none_or(|not_before| {
                    not_before < not_on_or_after && now + self.skew() >= not_before
                });
            if !window_is_open
                || data.attribute("Recipient") != Some(self.config.acs_url.as_str())
                || data.attribute("InResponseTo") != Some(in_response_to)
            {
                return Err(rejected);
            }
            confirmed = true;
        }
        if !confirmed {
            return Err(rejected);
        }
        Ok(name_id.to_owned())
    }
}

/// Whether the raw document contains `<!DOCTYPE` or `<!ENTITY`, in any letter case.
fn declares_dtd_or_entity(xml: &[u8]) -> bool {
    let contains = |needle: &[u8]| {
        xml.windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
    };
    contains(b"<!DOCTYPE") || contains(b"<!ENTITY")
}

/// Parses `xml` with DTDs refused, by this function and by the parser, and nodes limited.
pub(crate) fn parse_response(xml: &str) -> Result<Document<'_>, Error> {
    if xml.len() > MAX_RESPONSE_BYTES {
        return Err(Error::SamlMalformed("response is too large"));
    }
    if declares_dtd_or_entity(xml.as_bytes()) {
        return Err(Error::SamlXxeRejected);
    }
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_NODES,
        ..ParsingOptions::default()
    };
    Document::parse_with_options(xml, options).map_err(|err| match err {
        roxmltree::Error::DtdDetected => Error::SamlXxeRejected,
        _ => Error::SamlMalformed("not well-formed XML"),
    })
}

/// The `Response` root and its one `Assertion`, after the structural checks that make the
/// document unambiguous.
pub(crate) fn single_assertion<'a, 'input>(
    document: &'a Document<'input>,
) -> Result<(Node<'a, 'input>, Node<'a, 'input>), Error> {
    let mut ids = HashSet::new();
    let mut assertions = 0_usize;
    for node in document.descendants() {
        // A comment splits the text of an element in two, and a reader that takes only the
        // first part sees a different NameID than the one that was signed.
        if node.is_comment() || node.is_pi() {
            return Err(Error::SamlMalformed("comments and processing instructions"));
        }
        if !node.is_element() {
            continue;
        }
        if let Some(id) = node.attribute("ID")
            && !ids.insert(id)
        {
            return Err(Error::SamlMalformed("duplicate ID"));
        }
        if node.tag_name().namespace() == Some(ASSERTION_NS) {
            match node.tag_name().name() {
                "Assertion" => assertions += 1,
                "EncryptedAssertion" | "EncryptedID" => {
                    return Err(Error::SamlMalformed("encrypted elements are not supported"));
                }
                _ => {}
            }
        }
    }

    let response = document.root_element();
    if !is(response, PROTOCOL_NS, "Response") {
        return Err(Error::SamlMalformed("root element is not a Response"));
    }
    let assertion = only_child(response, ASSERTION_NS, "Assertion")?
        .ok_or(Error::SamlMalformed("Assertion is missing"))?;
    // One directly under the Response and none anywhere else (extensions, signature objects).
    if assertions != 1 {
        return Err(Error::SamlMalformed("more than one Assertion"));
    }
    Ok((response, assertion))
}

/// Locates the signature of `assertion` and checks that it can only be a signature over that
/// very element.
pub(crate) fn signed_assertion<'a>(
    trust: &'a IdpTrustContext,
    xml: &'a str,
    response: Node<'a, '_>,
    assertion: Node<'a, '_>,
) -> Result<SignedAssertion<'a>, Error> {
    const UNVERIFIED: Error = Error::SamlSignatureUnverified;
    let dsig = |parent: Node<'a, '_>, name: &'static str| {
        only_child(parent, DSIG_NS, name)
            .ok()
            .flatten()
            .ok_or(UNVERIFIED)
    };
    let algorithm = |node: Node<'a, '_>| node.attribute("Algorithm").ok_or(UNVERIFIED);
    // The element's children, which must all be XML signature elements named in `allowed`.
    let only = |parent: Node<'a, '_>, allowed: &[&str]| {
        parent.children().filter(Node::is_element).all(|child| {
            child.tag_name().namespace() == Some(DSIG_NS)
                && allowed.contains(&child.tag_name().name())
        })
    };

    // A signature anywhere but directly under the assertion or the response belongs to
    // something else that was smuggled in.
    let misplaced = response.descendants().any(|node| {
        is(node, DSIG_NS, "Signature")
            && node.parent() != Some(assertion)
            && node.parent() != Some(response)
    });
    if misplaced {
        return Err(UNVERIFIED);
    }

    let signature = dsig(assertion, "Signature")?;
    // No `Object`: nothing the signature covers may live inside the signature.
    if !only(signature, &["SignedInfo", "SignatureValue", "KeyInfo"]) {
        return Err(UNVERIFIED);
    }
    let signed_info = dsig(signature, "SignedInfo")?;
    if !only(
        signed_info,
        &["CanonicalizationMethod", "SignatureMethod", "Reference"],
    ) {
        return Err(UNVERIFIED);
    }
    if algorithm(dsig(signed_info, "CanonicalizationMethod")?)? != EXCLUSIVE_C14N {
        return Err(UNVERIFIED);
    }
    let signature_method = algorithm(dsig(signed_info, "SignatureMethod")?)?;
    if !SIGNATURE_METHODS.contains(&signature_method) {
        return Err(UNVERIFIED);
    }

    // Exactly one reference, and it is to the assertion that will be read.
    let reference = dsig(signed_info, "Reference")?;
    let refers_to_assertion = reference
        .attribute("URI")
        .and_then(|uri| uri.strip_prefix('#'))
        .is_some_and(|id| Some(id) == assertion.attribute("ID"));
    if !refers_to_assertion || !only(reference, &["Transforms", "DigestMethod", "DigestValue"]) {
        return Err(UNVERIFIED);
    }
    let transforms = dsig(reference, "Transforms")?;
    if !only(transforms, &["Transform"]) {
        return Err(UNVERIFIED);
    }
    let mut enveloped = false;
    for transform in children(transforms, DSIG_NS, "Transform") {
        match algorithm(transform)? {
            ENVELOPED_SIGNATURE => enveloped = true,
            EXCLUSIVE_C14N => {}
            // XPath, XSLT, base64, inclusive c14n: each lets the signed bytes differ from
            // the element that is read.
            _ => return Err(UNVERIFIED),
        }
    }
    if !enveloped {
        return Err(UNVERIFIED);
    }
    let digest_method = algorithm(dsig(reference, "DigestMethod")?)?;
    if !DIGEST_METHODS.contains(&digest_method) {
        return Err(UNVERIFIED);
    }
    let value = |node: Node<'a, '_>| {
        text_of(node)
            .ok()
            .filter(|value| !value.is_empty())
            .ok_or(UNVERIFIED)
    };

    Ok(SignedAssertion {
        trust,
        document: xml,
        assertion: assertion.range(),
        signature: signature.range(),
        signed_info: signed_info.range(),
        signature_method,
        digest_method,
        digest_value: value(dsig(reference, "DigestValue")?)?,
        signature_value: value(dsig(signature, "SignatureValue")?)?,
    })
}

pub(crate) fn is(node: Node<'_, '_>, namespace: &str, name: &str) -> bool {
    node.is_element()
        && node.tag_name().namespace() == Some(namespace)
        && node.tag_name().name() == name
}

pub(crate) fn children<'a, 'input>(
    parent: Node<'a, 'input>,
    namespace: &'static str,
    name: &'static str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    parent
        .children()
        .filter(move |child| is(*child, namespace, name))
}

/// The one child element of that name, `None` if there is none.
fn only_child<'a, 'input>(
    parent: Node<'a, 'input>,
    namespace: &'static str,
    name: &'static str,
) -> Result<Option<Node<'a, 'input>>, Error> {
    let mut matching = children(parent, namespace, name);
    let first = matching.next();
    if matching.next().is_some() {
        return Err(Error::SamlMalformed("repeated element"));
    }
    Ok(first)
}

fn id_of<'a>(node: Node<'a, '_>) -> Result<&'a str, Error> {
    match node.attribute("ID") {
        Some(id) if !id.is_empty() && id.len() <= MAX_ID_LEN => Ok(id),
        _ => Err(Error::SamlMalformed("ID")),
    }
}

/// The element's whole text. An element with child elements, or with text in several pieces,
/// has no single value and is refused.
fn text_of<'a>(node: Node<'a, '_>) -> Result<&'a str, Error> {
    let mut parts = node.children();
    match (parts.next(), parts.next()) {
        (None, _) => Ok(""),
        (Some(text), None) if text.is_text() => Ok(text.text().unwrap_or_default().trim()),
        _ => Err(Error::SamlMalformed("element content is not plain text")),
    }
}

fn instant_of(
    node: Node<'_, '_>,
    attribute: &'static str,
) -> Result<Option<OffsetDateTime>, Error> {
    node.attribute(attribute)
        .map(|value| {
            OffsetDateTime::parse(value, &Rfc3339)
                .map_err(|_| Error::SamlMalformed("timestamp is not an RFC 3339 instant"))
        })
        .transpose()
}

fn attributes_of(assertion: Node<'_, '_>) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut attributes = BTreeMap::<String, Vec<String>>::new();
    for statement in children(assertion, ASSERTION_NS, "AttributeStatement") {
        for attribute in children(statement, ASSERTION_NS, "Attribute") {
            let Some(name) = attribute.attribute("Name").filter(|name| !name.is_empty()) else {
                return Err(Error::SamlMalformed("Attribute without a Name"));
            };
            if attributes.len() >= MAX_ATTRIBUTES && !attributes.contains_key(name) {
                return Err(Error::SamlMalformed("too many attributes"));
            }
            let values = attributes.entry(name.to_owned()).or_default();
            for value in children(attribute, ASSERTION_NS, "AttributeValue") {
                values.push(text_of(value)?.to_owned());
            }
        }
    }
    Ok(attributes)
}

#[cfg(test)]
pub(crate) mod tests;
