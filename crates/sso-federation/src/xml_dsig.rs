//! The built-in [`XmlSignatureVerifier`](crate::XmlSignatureVerifier): XML-DSig with the crate's
//! XML parser and `aws-lc-rs`, without libxml2 or xmlsec. It accepts one profile:
//!
//! - `SignedInfo` and the assertion in Exclusive C14N without comments, with an optional
//!   `InclusiveNamespaces PrefixList`;
//! - exactly the transforms enveloped-signature, then Exclusive C14N;
//! - SHA-256, SHA-384 or SHA-512 digests, never SHA-1;
//! - RSA-SHA256 (PKCS #1 v1.5, 2048 bits or more) or ECDSA-P256-SHA256 signatures, by a key
//!   registered here *and* pinned for the provider the response was presented for.
//!
//! # Signature wrapping
//! The verifier never looks an element up by `ID`. It repeats the validator's structural checks
//! (one `Assertion`, one `Reference` to it, no DTD, comment or duplicate `ID`) and requires
//! that they lead to the byte ranges it was handed: what is digested is what is read.

use std::collections::{BTreeMap, HashSet};

use aws_lc_rs::digest::{Algorithm, SHA256, SHA384, SHA512, digest};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ParsedPublicKey, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    RsaSubjectPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use roxmltree::{Attribute, Node};
use sso_crypto::hash::constant_time_eq;

use crate::Error;
use crate::saml::{
    DSIG_NS, EXCLUSIVE_C14N, SamlSignatureInvalid, SamlSignatureVerifier, SignedAssertion,
    children, is, parse_response, signed_assertion, single_assertion,
};
use crate::trust::KeyPin;

const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const DIGESTS: [(&str, &Algorithm); 3] = [
    ("http://www.w3.org/2001/04/xmlenc#sha256", &SHA256),
    ("http://www.w3.org/2001/04/xmldsig-more#sha384", &SHA384),
    ("http://www.w3.org/2001/04/xmlenc#sha512", &SHA512),
];
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Deepest element nesting that is canonicalised.
const MAX_DEPTH: usize = 128;
/// Most prefixes an `InclusiveNamespaces PrefixList` may name.
const MAX_INCLUSIVE_PREFIXES: usize = 32;
/// The `SubjectPublicKeyInfo` of an uncompressed P-256 key up to its 64 coordinate bytes.
const P256_SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// A signing key of an identity provider, as its operator registered it.
#[derive(Debug)]
struct TrustedKey {
    /// The one `SignatureMethod` the key verifies.
    method: &'static str,
    key: ParsedPublicKey,
    pin: KeyPin,
    spki: Vec<u8>,
    /// The DER certificate, if that is what was registered.
    certificate: Option<Vec<u8>>,
}

impl TrustedKey {
    fn new(spki: &[u8], certificate: Option<&[u8]>) -> Result<Self, Error> {
        const INVALID: Error = Error::InvalidConfig("SAML signing key must be RSA 2048+ or P-256");
        let (method, key, pin) = if spki.starts_with(&P256_SPKI_PREFIX) {
            let point = &spki[P256_SPKI_PREFIX.len() - 1..];
            // The prefix fixes the curve; a point of another curve's length is no P-256 key.
            if point.len() != 65 {
                return Err(INVALID);
            }
            let key = ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point);
            (ECDSA_SHA256, key, KeyPin::of_saml_ec_key(point)?)
        } else {
            let parsed = RsaSubjectPublicKey::from_der(spki).map_err(|_| INVALID)?;
            let components = RsaPublicKeyComponents::from(&parsed);
            if components.n.len() < 256 {
                return Err(INVALID);
            }
            let key = components.to_parsed_public_key(&RSA_PKCS1_2048_8192_SHA256);
            (RSA_SHA256, key, KeyPin::of_saml_rsa_key(&parsed))
        };
        Ok(Self {
            method,
            key: key.map_err(|_| INVALID)?,
            pin,
            spki: spki.to_vec(),
            certificate: certificate.map(<[u8]>::to_vec),
        })
    }

    /// Whether `embedded`, a certificate from `KeyInfo`, is the registered one: the same
    /// bytes, or, where only a public key was registered, a certificate of that key.
    fn is_certified_by(&self, embedded: &[u8]) -> bool {
        match &self.certificate {
            Some(certificate) => certificate == embedded,
            None => certificate_spki(embedded).is_some_and(|spki| spki == self.spki),
        }
    }
}

/// Verifies XML signatures of SAML assertions with registered identity-provider keys. The
/// default has no keys and refuses every signature.
///
/// Register the certificate or public key of every provider, then put the [`KeyPin`]s this
/// returns into the provider's `key_pins`. A registered key verifies nothing for a provider
/// that does not pin it, so one verifier serves every realm and tenant.
///
/// A certificate is a container for a public key here: its validity period, issuer and
/// extensions are not evaluated, and trust ends when its pin is removed. A certificate
/// embedded in the signature's `KeyInfo` never supplies a key; if one is present and is not
/// the registered certificate, the signature is refused.
#[derive(Debug, Default)]
pub struct XmlDsigVerifier {
    keys: Vec<TrustedKey>,
}

impl XmlDsigVerifier {
    /// Registers an X.509 certificate: DER, or one PEM `CERTIFICATE` block.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] if it is not one certificate of an RSA key of at least 2048
    /// bits or of a P-256 key.
    pub fn add_certificate(&mut self, certificate: &[u8]) -> Result<KeyPin, Error> {
        const INVALID: Error = Error::InvalidConfig("SAML signing certificate");
        let der = der_or_pem(certificate, "CERTIFICATE").ok_or(INVALID)?;
        let spki = certificate_spki(&der).ok_or(INVALID)?;
        Ok(self.add(TrustedKey::new(spki, Some(&der))?))
    }

    /// Registers a `SubjectPublicKeyInfo`: DER, or one PEM `PUBLIC KEY` block.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] if it is not an RSA key of at least 2048 bits or a P-256 key.
    pub fn add_public_key(&mut self, spki: &[u8]) -> Result<KeyPin, Error> {
        let der = der_or_pem(spki, "PUBLIC KEY");
        let der = der.ok_or(Error::InvalidConfig("SAML signing public key"))?;
        Ok(self.add(TrustedKey::new(&der, None)?))
    }

    fn add(&mut self, key: TrustedKey) -> KeyPin {
        let pin = key.pin;
        self.keys.push(key);
        pin
    }

    fn check(&self, signed: &SignedAssertion<'_>) -> Option<KeyPin> {
        let document = parse_response(signed.document).ok()?;
        let (response, assertion) = single_assertion(&document).ok()?;
        // The same document must lead to the same assertion, signature and values.
        if signed_assertion(signed.trust, signed.document, response, assertion).ok()? != *signed
            || !ids_are_unique(response)
        {
            return None;
        }
        let signature = child(assertion, "Signature")?;
        let signed_info = child(signature, "SignedInfo")?;
        let reference = child(signed_info, "Reference")?;

        // `HMACOutputLength` and other parameters have no meaning for these algorithms.
        let parameterless = [
            child(signed_info, "SignatureMethod")?,
            child(reference, "DigestMethod")?,
        ];
        let transforms: Vec<_> =
            children(child(reference, "Transforms")?, DSIG_NS, "Transform").collect();
        // Exclusive C14N is the last transform or the digest would be over inclusive C14N;
        // `signed_assertion` has established that the other one is enveloped-signature.
        let [enveloped, c14n] = transforms[..] else {
            return None;
        };
        if c14n.attribute("Algorithm") != Some(EXCLUSIVE_C14N)
            || enveloped.has_children()
            || parameterless.iter().any(Node::has_children)
        {
            return None;
        }

        let method = child(signed_info, "CanonicalizationMethod")?;
        let (signed_info_prefixes, prefixes) =
            (inclusive_prefixes(method)?, inclusive_prefixes(c14n)?);

        // The signature first. The checks above leave `SignedInfo` a handful of elements, so an
        // unauthenticated sender cannot make this expensive; the assertion can be large, but
        // is canonicalised only once a pinned key has vouched for its digest.
        let message = canonicalize(signed_info, None, &signed_info_prefixes)?;
        let value = decode_base64(signed.signature_value)?;
        let certificates = embedded_certificates(signature)?;
        let key = self.keys.iter().find(|key| {
            signed.trust.pins(&key.pin)
                && certificates.iter().all(|cert| key.is_certified_by(cert))
                && key.method == signed.signature_method
                && key.key.verify_sig(&message, &value).is_ok()
        })?;

        let mut digests = DIGESTS.iter();
        let (_, algorithm) = digests.find(|(uri, _)| *uri == signed.digest_method)?;
        let covered = canonicalize(assertion, Some(signature), &prefixes)?;
        let expected = decode_base64(signed.digest_value)?;
        constant_time_eq(digest(algorithm, &covered).as_ref(), &expected).then_some(key.pin)
    }
}

impl SamlSignatureVerifier for XmlDsigVerifier {
    fn verify(&self, signed: &SignedAssertion<'_>) -> Result<KeyPin, SamlSignatureInvalid> {
        self.check(signed).ok_or(SamlSignatureInvalid)
    }
}

/// The one XML signature element `name` directly under `parent`.
fn child<'a, 'input>(parent: Node<'a, 'input>, name: &'static str) -> Option<Node<'a, 'input>> {
    let mut found = children(parent, DSIG_NS, name);
    found.next().filter(|_| found.next().is_none())
}

/// Whether no two elements share an identifier, in any spelling an XML library might resolve
/// a `Reference` by: `ID` (SAML), `Id` (XML-DSig), `id` and `xml:id`.
fn ids_are_unique(root: Node<'_, '_>) -> bool {
    let mut ids = HashSet::new();
    root.descendants()
        .flat_map(|node| node.attributes())
        .filter(|a| a.namespace().is_none_or(|ns| ns == XML_NS))
        .filter(|a| a.name().eq_ignore_ascii_case("id"))
        .all(|a| ids.insert(a.value()))
}

/// The prefixes of the optional `InclusiveNamespaces` of a canonicalisation element, with the
/// default namespace as `""`. `None` if the element has any other content.
fn inclusive_prefixes<'a>(method: Node<'a, '_>) -> Option<Vec<&'a str>> {
    let mut prefixes = Vec::new();
    let mut seen = false;
    for node in method.children() {
        if node.is_text() && node.text().is_some_and(|text| text.trim().is_empty()) {
            continue;
        }
        if seen || !is(node, EXCLUSIVE_C14N, "InclusiveNamespaces") || node.has_children() {
            return None;
        }
        seen = true;
        for prefix in node.attribute("PrefixList")?.split_ascii_whitespace() {
            prefixes.push(if prefix == "#default" { "" } else { prefix });
        }
    }
    (prefixes.len() <= MAX_INCLUSIVE_PREFIXES).then_some(prefixes)
}

/// Every `X509Certificate` in the signature's `KeyInfo`, as DER.
fn embedded_certificates(signature: Node<'_, '_>) -> Option<Vec<Vec<u8>>> {
    signature
        .descendants()
        .filter(|node| is(*node, DSIG_NS, "X509Certificate"))
        .map(|node| {
            let mut content = node.children();
            let text = content.next()?.text()?;
            content.next().is_none().then(|| decode_base64(text))?
        })
        .collect()
}

/// Base64 with the line breaks XML allows in it.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let compact: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    STANDARD.decode(compact).ok()
}

/// Exclusive XML Canonicalization 1.0 without comments of the subtree `root`, less `omitted`.
///
/// `None` for a document that has no canonical form here: a comment or processing
/// instruction, a prefix bound to the empty namespace, or nesting beyond [`MAX_DEPTH`].
fn canonicalize(
    root: Node<'_, '_>,
    omitted: Option<Node<'_, '_>>,
    inclusive: &[&str],
) -> Option<Vec<u8>> {
    let mut out = String::new();
    write_element(root, omitted, inclusive, &BTreeMap::new(), 0, &mut out)?;
    Some(out.into_bytes())
}

/// Writes `node`. `rendered` maps the prefixes the output ancestors declare to their
/// namespaces; the default namespace is the prefix `""`.
fn write_element<'t>(
    node: Node<'t, '_>,
    omitted: Option<Node<'_, '_>>,
    inclusive: &[&str],
    rendered: &BTreeMap<&'t str, &'t str>,
    depth: usize,
    out: &mut String,
) -> Option<()> {
    if depth > MAX_DEPTH {
        return None;
    }
    // The parser resolves prefixes away, and a namespace can have several, so names are
    // taken from the source. Without DTDs every element and attribute is literally there.
    let source = node.document().input_text();
    let tag = source.get(node.range())?.strip_prefix('<')?;
    let name = tag
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>'))
        .next()?;
    let mut attributes: Vec<_> = node.attributes().collect();
    // By namespace URI, then local name; attributes without a namespace come first.
    attributes.sort_unstable_by_key(|a| (a.namespace(), a.name()));
    let qname = |a: &Attribute<'_, '_>| source.get(a.range_qname());

    let mut declared = BTreeMap::new();
    let mut in_scope = rendered.clone();
    let mut declare = |prefix: &'t str| {
        if prefix == "xml" {
            return Some(());
        }
        let uri = node.lookup_namespace_uri((!prefix.is_empty()).then_some(prefix));
        let uri = uri.unwrap_or_default();
        if uri.is_empty() && !prefix.is_empty() {
            return None;
        }
        if in_scope.get(prefix).copied().unwrap_or_default() != uri {
            in_scope.insert(prefix, uri);
            declared.insert(prefix, uri);
        }
        Some(())
    };
    declare(name.split_once(':').map_or("", |(prefix, _)| prefix))?;
    for attribute in &attributes {
        // Without a prefix it is in no namespace, not in the default one.
        if let Some((prefix, _)) = qname(attribute)?.split_once(':') {
            declare(prefix)?;
        }
    }
    for namespace in node.namespaces() {
        let prefix = namespace.name().unwrap_or_default();
        if inclusive.contains(&prefix) {
            declare(prefix)?;
        }
    }

    out.extend(["<", name]);
    for (prefix, uri) in &declared {
        let colon = if prefix.is_empty() { "" } else { ":" };
        out.extend([" xmlns", colon, prefix, "=\""]);
        push_escaped(out, uri, true);
    }
    for attribute in &attributes {
        out.extend([" ", qname(attribute)?, "=\""]);
        push_escaped(out, attribute.value(), true);
    }
    out.push('>');
    for child in node.children().filter(|child| Some(*child) != omitted) {
        if child.is_element() {
            write_element(child, omitted, inclusive, &in_scope, depth + 1, out)?;
        } else if child.is_text() {
            push_escaped(out, child.text()?, false);
        } else {
            return None;
        }
    }
    out.extend(["</", name, ">"]);
    Some(())
}

/// Writes character data, or the rest of an attribute after its opening quote.
fn push_escaped(out: &mut String, text: &str, attribute: bool) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '\r' => out.push_str("&#xD;"),
            '>' if !attribute => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            '\t' if attribute => out.push_str("&#x9;"),
            '\n' if attribute => out.push_str("&#xA;"),
            c => out.push(c),
        }
    }
    if attribute {
        out.push('"');
    }
}

/// `input` if it is not PEM; otherwise the content of its one block, which must be a `label`.
fn der_or_pem(input: &[u8], label: &str) -> Option<Vec<u8>> {
    if input.first() == Some(&0x30) {
        return Some(input.to_vec());
    }
    let body = std::str::from_utf8(input)
        .ok()?
        .trim()
        .strip_prefix(&format!("-----BEGIN {label}-----"))?
        .strip_suffix(&format!("-----END {label}-----"))?;
    decode_base64(body)
}

/// The tag, the content and the whole encoding of a DER element, and what follows it.
type DerElement<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// Splits the first element off `input`. Definite lengths only, as DER requires.
fn der_element(input: &[u8]) -> Option<DerElement<'_>> {
    let (&tag, after_tag) = input.split_first()?;
    let (&first, after_length) = after_tag.split_first()?;
    let (length, content) = match first {
        0..=0x7f => (usize::from(first), after_length),
        0x81..=0x84 => {
            let (length, content) = after_length.split_at_checked(usize::from(first & 0x7f))?;
            let length = length.iter().try_fold(0_usize, |n, byte| {
                n.checked_mul(256)?.checked_add((*byte).into())
            })?;
            (length, content)
        }
        _ => return None,
    };
    let (content, rest) = content.split_at_checked(length)?;
    let (whole, _) = input.split_at_checked(input.len() - rest.len())?;
    Some((tag, content, whole, rest))
}

/// The `SubjectPublicKeyInfo` of an X.509 certificate (RFC 5280 section 4.1).
fn certificate_spki(certificate: &[u8]) -> Option<&[u8]> {
    const SEQUENCE: u8 = 0x30;
    const VERSION: u8 = 0xa0;
    let (SEQUENCE, certificate, _, []) = der_element(certificate)? else {
        return None;
    };
    let (SEQUENCE, mut fields, _, _) = der_element(certificate)? else {
        return None;
    };
    if let (VERSION, _, _, rest) = der_element(fields)? {
        fields = rest;
    }
    // serialNumber, signature, issuer, validity, subject.
    for tag in [0x02, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE] {
        let (found, _, _, rest) = der_element(fields)?;
        if found != tag {
            return None;
        }
        fields = rest;
    }
    match der_element(fields)? {
        (SEQUENCE, _, spki, _) => Some(spki),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
