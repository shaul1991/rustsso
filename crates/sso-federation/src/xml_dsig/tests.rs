use std::sync::Arc;

use aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY;
use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    RSA_PKCS1_SHA256,
};
use roxmltree::Document;
use serde_json::json;
use uuid::Uuid;

use super::*;
use crate::replay::AssertionReplayStore;
use crate::saml::tests::{config, now};
use crate::saml::{SamlAssertion, SamlResponseValidator};
use crate::trust::IdpTrustContext;

const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const SHA256_URI: &str = DIGESTS[0].0;

// Signed by the XML signature implementation of the JDK, not by this module: pretty-printed
// documents with inherited, shadowed and unused namespaces, escapes, CDATA, a `PrefixList`,
// wrapped base64 and an embedded certificate. The keys no longer exist.
const JDK_RSA: &str = include_str!("testdata/jdk-rsa-sha256.xml");
const JDK_EC: &str = include_str!("testdata/jdk-ecdsa-sha256.xml");

/// A response in no canonical form. `{SIG}` is where the signature goes.
const RESPONSE: &str = r#"<?xml version="1.0"?>
<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
   ID="_r" Destination="https://sso.example.com/realms/ecosystem/federation/acme/callback" InResponseTo="_req-7f3a">
  <p:Status><p:StatusCode Value='urn:oasis:names:tc:SAML:2.0:status:Success'/></p:Status>
  <Assertion Version = "2.0" ID="_a"><Issuer>https://idp.partner.example/saml</Issuer>{SIG}
    <Subject><NameID>employee-4711</NameID><SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <SubjectConfirmationData Recipient="https://sso.example.com/realms/ecosystem/federation/acme/callback" InResponseTo="_req-7f3a" NotOnOrAfter="2027-01-15T08:05:00Z" /></SubjectConfirmation></Subject>
    <Conditions NotOnOrAfter="2027-01-15T08:05:00Z" NotBefore="2027-01-15T07:59:30Z"><AudienceRestriction><Audience>https://sso.example.com/realms/ecosystem</Audience></AudienceRestriction></Conditions>
  </Assertion>
</p:Response>"#;

enum Signer {
    Rsa(RsaKeyPair),
    Ec(EcdsaKeyPair),
}

impl Signer {
    fn rsa() -> Self {
        Self::Rsa(RsaKeyPair::generate(KeySize::Rsa2048).unwrap())
    }

    fn ec() -> Self {
        Self::Ec(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
    }

    fn method(&self) -> &'static str {
        match self {
            Self::Rsa(_) => RSA_SHA256,
            Self::Ec(_) => ECDSA_SHA256,
        }
    }

    fn spki(&self) -> Vec<u8> {
        let der: PublicKeyX509Der<'_> = match self {
            Self::Rsa(key) => key.public_key().as_der().unwrap(),
            Self::Ec(key) => key.public_key().as_der().unwrap(),
        };
        der.as_ref().to_vec()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match self {
            Self::Rsa(key) => {
                let mut signature = vec![0; key.public_modulus_len()];
                key.sign(&RSA_PKCS1_SHA256, &rng, message, &mut signature)
                    .unwrap();
                signature
            }
            Self::Ec(key) => key.sign(&rng, message).unwrap().as_ref().to_vec(),
        }
    }

    /// `RESPONSE` with a genuine signature of its assertion, whose template went through
    /// `edit` before it was signed. Whatever `edit` did, the signature is valid for the result.
    fn respond(&self, digest_uri: &str, edit: impl Fn(String) -> String) -> String {
        let known = DIGESTS.iter().find(|(uri, _)| *uri == digest_uri);
        let algorithm = known.map_or(&SHA1_FOR_LEGACY_USE_ONLY, |(_, algorithm)| *algorithm);
        let document = RESPONSE;
        let covered = c14n_of(&document.replace("{SIG}", ""), "Assertion", &[]);
        let digest = STANDARD.encode(digest(algorithm, &covered));
        let signature = edit(format!(
            r##"<ds:Signature><ds:SignedInfo>
  <ds:CanonicalizationMethod Algorithm="{EXCLUSIVE_C14N}"/><ds:SignatureMethod Algorithm="{}"/>
  <ds:Reference URI="#_a"><ds:Transforms><ds:Transform Algorithm="{DSIG_NS}enveloped-signature"/><ds:Transform Algorithm="{EXCLUSIVE_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{digest_uri}"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference>
</ds:SignedInfo><ds:SignatureValue>{{VALUE}}</ds:SignatureValue></ds:Signature>"##,
            self.method()
        ));
        let document = document.replace("{SIG}", &signature);
        let value = self.sign(&c14n_of(&document, "SignedInfo", &[]));
        document.replace("{VALUE}", &STANDARD.encode(value))
    }

    fn validate(&self, xml: &str) -> Result<SamlAssertion, Error> {
        let mut verifier = XmlDsigVerifier::default();
        let pin = verifier.add_public_key(&self.spki()).unwrap();
        validate(verifier, pin, xml)
    }

    fn refuses(&self, xml: &str, case: &str) {
        let result = self.validate(xml);
        assert!(result.is_err(), "{case}: {result:?}");
    }
}

fn c14n_of(xml: &str, element: &str, inclusive: &[&str]) -> Vec<u8> {
    let document = Document::parse(xml).unwrap();
    let mut nodes = document.descendants();
    let node = nodes.find(|node| node.tag_name().name() == element);
    canonicalize(node.unwrap(), None, inclusive).unwrap()
}

/// Presents `xml` to the crate's SAML validator, for a provider that pins `pin`.
fn validate(verifier: XmlDsigVerifier, pin: KeyPin, xml: &str) -> Result<SamlAssertion, Error> {
    let pins = json!({ "key_pins": [pin.to_hex()] });
    let issuer = "https://idp.partner.example/saml";
    let trust = IdpTrustContext::from_row("ecosystem", Uuid::nil(), "acme", issuer, &pins);
    let replay = Arc::new(AssertionReplayStore::new(8));
    SamlResponseValidator::new(config(), trust?, Some(Arc::new(verifier)), replay)?.validate(
        "ecosystem",
        xml,
        "_req-7f3a",
        now(),
    )
}

/// The certificate embedded in a document of the JDK, as the operator registers it.
fn pem_of(xml: &str) -> String {
    let base64 = between(xml, "X509Certificate>", "</").replace("&#13;", "");
    format!("-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n")
}

/// Presents `xml` to a provider registered with the certificate embedded in `registered`.
fn with_certificate(registered: &str, xml: &str) -> Result<SamlAssertion, Error> {
    let mut verifier = XmlDsigVerifier::default();
    let pin = verifier.add_certificate(pem_of(registered).as_bytes());
    validate(verifier, pin.unwrap(), xml)
}

/// `xml` with its one `from` replaced.
fn swap(xml: &str, from: &str, to: &str) -> String {
    assert_eq!(xml.matches(from).count(), 1, "{from}");
    xml.replace(from, to)
}

fn between<'x>(xml: &'x str, from: &str, to: &str) -> &'x str {
    let (_, rest) = xml.split_once(from).unwrap();
    rest.split_once(to).unwrap().0
}

// The expected text is the output of `xmllint --exc-c14n`.
#[test]
fn canonical_form_matches_libxml2_and_the_recommendation() {
    let source = r#"<?xml version="1.0"?>
<p:root xmlns:p="urn:p" xmlns="urn:d" xmlns:unused="urn:u" xmlns:q="urn:q" xmlns:inc="urn:inc">
<p:sig   z='1' b="x &lt; &amp; &quot; &#10;&#9;&#13; > '" q:a = "2" p:a="3" xml:lang="ko"><child  /><e xmlns=""><f xmlns="urn:d"/><g/></e><![CDATA[a<b & c>]]>t &gt; &#13;é<q:x xmlns:q="urn:q"><q:y xmlns:q="urn:q2" q:k="v"/><q:z/></q:x><inc:i/><p:w xmlns:p="urn:p"/><r xmlns:q="urn:other"/>
</p:sig></p:root>"#;
    let expected = r#"<p:root xmlns:p="urn:p">
<p:sig xmlns:q="urn:q" b="x &lt; &amp; &quot; &#xA;&#x9;&#xD; > '" z="1" xml:lang="ko" p:a="3" q:a="2"><child xmlns="urn:d"></child><e><f xmlns="urn:d"></f><g></g></e>a&lt;b &amp; c&gt;t &gt; &#xD;é<q:x><q:y xmlns:q="urn:q2" q:k="v"></q:y><q:z></q:z></q:x><inc:i xmlns:inc="urn:inc"></inc:i><p:w></p:w><r xmlns="urn:d"></r>
</p:sig></p:root>"#;
    let text = |xml: &str, element, inclusive: &[&str]| {
        String::from_utf8(c14n_of(xml, element, inclusive)).unwrap()
    };
    assert_eq!(text(source, "root", &[]), expected);
    // A canonical document is its own canonical form.
    assert_eq!(text(expected, "root", &[]), expected);

    // An example of the Exclusive C14N recommendation, section 2.2: a subtree does not depend
    // on its context, unless a `PrefixList` asks for it.
    let first = r#"<n0:local xmlns:n0="foo:bar" xmlns:n3="ftp://example.org"><n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"/></n1:elem2></n0:local>"#;
    let subtree = r#"<n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"></n3:stuff></n1:elem2>"#;
    assert_eq!(text(first, "elem2", &[]), subtree);
    let inclusive = r#"<n1:elem2 xmlns:n0="foo:bar" xmlns:n1="http://example.net" xmlns:n3="ftp://example.org" xml:lang="en"><n3:stuff></n3:stuff></n1:elem2>"#;
    assert_eq!(text(first, "elem2", &["n0", "n3", "absent"]), inclusive);
    let defaults = r#"<a xmlns="urn:a"><b:b xmlns:b="urn:b"><b:c xmlns=""/></b:b></a>"#;
    let inclusive = r#"<b:b xmlns="urn:a" xmlns:b="urn:b"><b:c xmlns=""></b:c></b:b>"#;
    assert_eq!(text(defaults, "b", &[""]), inclusive);

    // What has no canonical form is refused.
    let nested = |depth| "<a>".repeat(depth) + &"</a>".repeat(depth);
    let refused = |xml: &str| {
        let document = Document::parse(xml).unwrap();
        canonicalize(document.root_element(), None, &[]).is_none()
    };
    assert!(!refused(&nested(MAX_DEPTH)) && refused(&nested(MAX_DEPTH + 2)));
    for xml in ["<a><!-- --></a>", "<a><?pi?></a>", r#"<p:a xmlns:p=""/>"#] {
        assert!(refused(xml), "{xml}");
    }
}

#[test]
fn signatures_made_by_the_jdk_verify_and_tampering_breaks_them() {
    for xml in [JDK_RSA, JDK_EC] {
        let assertion = with_certificate(xml, xml).unwrap();
        assert_eq!(assertion.name_id, "employee-4711");
        let name = "김 & Søn <R&D> \r<raw> & \"cdata\"";
        assert_eq!(assertion.attributes["displayName"], [name]);
        assert_eq!(assertion.attributes["groups"], ["eng", ""]);

        for (from, to) in [
            (">employee-4711<", ">administrator<"),
            (">eng<", ">ops<"),
            (r#"z:hint="1""#, r#"z:hint="2""#),
            ("&#10;", " "),
            (r#"Name="groups""#, r#"Name="roles""#),
            (r#"xmlns:z="urn:example:z""#, r#"xmlns:z="urn:example:y""#),
            // Whitespace between elements is content too.
            ("\n  </Assertion>", "</Assertion>"),
            ("sha256\"/>", "sha384\"/>"),
        ] {
            let result = with_certificate(xml, &swap(xml, from, to));
            let refused = matches!(result, Err(Error::SamlSignatureUnverified));
            assert!(refused, "{from}: {result:?}");
        }
        for value in ["DigestValue>", "SignatureValue>"] {
            let first = between(xml, value, "<").chars().next().unwrap();
            let other = if first == 'A' { 'B' } else { 'A' };
            let edited = swap(xml, &format!("{value}{first}"), &format!("{value}{other}"));
            assert!(with_certificate(xml, &edited).is_err(), "{value}");
        }
    }
    // The namespaces a `PrefixList` names are signed although no element uses them.
    let rebound = swap(JDK_RSA, "http://www.w3.org/2001/XMLSchema\"", "urn:evil\"");
    assert!(with_certificate(JDK_RSA, &rebound).is_err());
}

#[test]
fn both_algorithms_verify_with_every_sha2_digest() {
    for signer in [Signer::rsa(), Signer::ec()] {
        for (digest_uri, _) in DIGESTS {
            let xml = signer.respond(digest_uri, |signature| signature);
            assert_eq!(signer.validate(&xml).unwrap().name_id, "employee-4711");
            signer.refuses(&swap(&xml, "employee-4711", "administrator"), digest_uri);
        }
    }
}

// Every signature here is genuine: the key of the provider signed exactly these algorithms and
// transforms.
#[test]
fn weaker_or_ambiguous_signature_profiles_are_refused() {
    let transform = |name: &str| format!(r#"<ds:Transform Algorithm="{name}"/>"#);
    let enveloped = transform(&format!("{DSIG_NS}enveloped-signature"));
    let c14n = transform(EXCLUSIVE_C14N);
    let both = format!("{enveloped}{c14n}");
    for signer in [Signer::rsa(), Signer::ec()] {
        signer.refuses(&signer.respond(SHA1, |s| s), "SHA-1 digest");
        let method = signer.method();
        let sha1 = method.replace("sha256", "sha1");
        let sha1_core = format!("{DSIG_NS}rsa-sha1");
        let hmac = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
        let sha384 = method.replace("sha256", "sha384");
        for other in [&*sha1, &*sha1_core, hmac, &*sha384] {
            let xml = signer.respond(SHA256_URI, |s| swap(&s, method, other));
            signer.refuses(&xml, other);
        }
        for transforms in [
            enveloped.clone(),
            c14n.clone(),
            format!("{c14n}{enveloped}"),
            format!("{both}{c14n}"),
            format!("{enveloped}{enveloped}"),
        ] {
            let xml = signer.respond(SHA256_URI, |s| swap(&s, &both, &transforms));
            signer.refuses(&xml, &transforms);
        }
        let parameter = format!(
            r#"SignatureMethod Algorithm="{method}"><ds:HMACOutputLength>1</ds:HMACOutputLength></ds:SignatureMethod>"#
        );
        let plain = format!(r#"SignatureMethod Algorithm="{method}"/>"#);
        let xml = signer.respond(SHA256_URI, |s| swap(&s, &plain, &parameter));
        signer.refuses(&xml, "HMACOutputLength");
        let xml = signer.respond(SHA256_URI, |s| {
            let reference = between(&s, "<ds:Reference", "</ds:SignedInfo>").to_owned();
            let end = "</ds:SignedInfo>";
            swap(&s, end, &format!("<ds:Reference{reference}{end}"))
        });
        signer.refuses(&xml, "two references");
        for uri in ["", "#_r", "_a", "#xpointer(id('_a'))"] {
            let xml = signer.respond(SHA256_URI, |s| swap(&s, "#_a", uri));
            signer.refuses(&xml, uri);
        }
    }

    // `PrefixList` is honoured, and is the only parameter of the canonicalisation.
    let signer = Signer::ec();
    let canonicalization = format!(r#"CanonicalizationMethod Algorithm="{EXCLUSIVE_C14N}"/>"#);
    let with = |content: &str| {
        let element = format!(
            r#"CanonicalizationMethod Algorithm="{EXCLUSIVE_C14N}">{content}</ds:CanonicalizationMethod>"#
        );
        signer.respond(SHA256_URI, |s| swap(&s, &canonicalization, &element))
    };
    let list = |prefixes: &str| {
        format!(r#"<x:InclusiveNamespaces xmlns:x="{EXCLUSIVE_C14N}" PrefixList="{prefixes}"/>"#)
    };
    // `absent` and `ds` add nothing, so the signature of the plain form is right.
    assert!(signer.validate(&with(&list("absent ds"))).is_ok());
    let too_many = list(&"n ".repeat(MAX_INCLUSIVE_PREFIXES + 1));
    let two = list("absent").repeat(2);
    for content in ["<x/>", "text", &too_many, &two, &list("p")] {
        signer.refuses(&with(content), content);
    }
}

#[test]
fn wrapped_moved_and_cloned_assertions_are_refused() {
    for signer in [Signer::rsa(), Signer::ec()] {
        let xml = signer.respond(SHA256_URI, |s| s);
        let body = between(&xml, "<Assertion", "</Assertion>");
        let genuine = format!("<Assertion{body}</Assertion>");
        let signature = format!(
            "<ds:Signature>{}</ds:Signature>",
            between(&xml, "<ds:Signature>", "</ds:Signature>")
        );
        let evil = genuine
            .replace(&signature, "")
            .replace("employee-4711", "administrator");
        let renamed = evil.replace(r#"ID="_a""#, r#"ID="_evil""#);
        let into = |assertion: &str, inside: &str| {
            swap(assertion, "</Issuer>", &format!("</Issuer>{inside}"))
        };
        let end = "</ds:Signature>";
        let object = swap(
            &signature,
            end,
            &format!("<ds:Object>{genuine}</ds:Object>{end}"),
        );
        let hidden = format!("<p:Extensions>{genuine}</p:Extensions>");
        let two = signature.repeat(2);
        for (case, body) in [
            ("unsigned sibling first", format!("{renamed}{genuine}")),
            ("unsigned sibling last", format!("{genuine}{renamed}")),
            ("clone with the same ID", format!("{evil}{genuine}")),
            ("identical clone", format!("{genuine}{genuine}")),
            ("original in Extensions", format!("{hidden}{renamed}")),
            ("original there, same ID", format!("{hidden}{evil}")),
            ("original inside the forgery", into(&renamed, &genuine)),
            ("original inside Object", into(&renamed, &object)),
            ("signature moved to the forgery", into(&renamed, &signature)),
            ("signature moved, same ID", into(&evil, &signature)),
            ("signature beside it", format!("{signature}{evil}")),
            ("no signature", evil.clone()),
            ("only the signature left", signature.clone()),
            ("original wrapped away", hidden.clone()),
            ("two signatures", swap(&genuine, &signature, &two)),
        ] {
            signer.refuses(&swap(&xml, &genuine, &body), case);
        }
    }
}

#[test]
fn duplicate_ids_dtds_and_comments_are_refused() {
    let signer = Signer::ec();
    let xml = signer.respond(SHA256_URI, |s| s);
    let status = "<p:Status>";
    // Outside the signed assertion, so the signature itself stays valid.
    let with_id = |id: &str| swap(&xml, status, &format!("<p:Status {id}>"));
    assert!(signer.validate(&with_id(r#"ID="_s""#)).is_ok());
    for id in ["ID", "Id", "id", "xml:id"] {
        for value in ["_a", "_r"] {
            let attribute = format!(r#"{id}="{value}""#);
            signer.refuses(&with_id(&attribute), &attribute);
        }
    }
    for (from, to) in [
        ("<p:Response", "<!DOCTYPE r><p:Response"),
        ("<p:Response", "<!DOCTYPE r [<!ENTITY e 'x'>]><p:Response"),
        ("<p:Response", "<!doctype r><p:Response"),
        (status, "<p:Status><!ENTITY e 'x'>"),
        ("employee-4711", "employee<!-- -->-4711"),
        ("employee-4711", "employee<?pi?>-4711"),
        (status, "<p:Status><!-- -->"),
    ] {
        signer.refuses(&swap(&xml, from, to), to);
    }
}

#[test]
fn only_a_registered_and_pinned_key_is_trusted() {
    let unverified = |result: Result<SamlAssertion, Error>, case: &str| {
        let refused = matches!(result, Err(Error::SamlSignatureUnverified));
        assert!(refused, "{case}: {result:?}");
    };
    // The response carries a certificate and is correctly signed by its key: not enough.
    unverified(with_certificate(JDK_RSA, JDK_EC), "untrusted KeyInfo");
    unverified(with_certificate(JDK_EC, JDK_RSA), "untrusted KeyInfo");

    // Registered for another provider, and not pinned for this one.
    let mut verifier = XmlDsigVerifier::default();
    let ec = verifier.add_certificate(pem_of(JDK_EC).as_bytes()).unwrap();
    let rsa = verifier
        .add_certificate(pem_of(JDK_RSA).as_bytes())
        .unwrap();
    assert_ne!(ec, rsa);
    unverified(validate(verifier, rsa, JDK_EC), "not pinned");
    unverified(validate(XmlDsigVerifier::default(), ec, JDK_EC), "no key");

    // A genuine signature next to a certificate that is not the registered one.
    let embedded = between(JDK_EC, "<X509Certificate>", "</X509Certificate>");
    let foreign = between(JDK_RSA, "X509Certificate>", "</");
    let edited = swap(JDK_EC, embedded, foreign);
    unverified(with_certificate(JDK_EC, &edited), "foreign certificate");
    let edited = swap(JDK_EC, embedded, "AAAA");
    unverified(with_certificate(JDK_EC, &edited), "malformed certificate");
    let certificate = format!("<X509Certificate>{embedded}</X509Certificate>");
    let two = format!("{certificate}<X509Certificate>{foreign}</X509Certificate>");
    let edited = swap(JDK_EC, &certificate, &two);
    unverified(with_certificate(JDK_EC, &edited), "additional certificate");
    let edited = swap(JDK_EC, &certificate, "");
    assert!(with_certificate(JDK_EC, &edited).is_ok());

    // Registered as a bare public key: a certificate of that very key is no contradiction.
    for xml in [JDK_EC, JDK_RSA] {
        let der = der_or_pem(pem_of(xml).as_bytes(), "CERTIFICATE").unwrap();
        let mut verifier = XmlDsigVerifier::default();
        let pin = verifier.add_public_key(certificate_spki(&der).unwrap());
        let pin = pin.unwrap();
        assert!(validate(verifier, pin, xml).is_ok());
        let mut from_der = XmlDsigVerifier::default();
        assert_eq!(from_der.add_certificate(&der).unwrap(), pin);
        // No prefix of a certificate is a certificate, and none makes the reader panic.
        assert!((0..der.len()).all(|end| from_der.add_certificate(&der[..end]).is_err()));
    }
}

#[test]
fn unsupported_keys_cannot_be_registered() {
    // `AlgorithmIdentifier` and `RSAPublicKey` of a 1024-bit modulus.
    let rsa_1024 = decode_base64("MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ==");
    let mut rsa_1024 = rsa_1024.unwrap();
    rsa_1024.extend([&[0][..], &[0xc5; 128], &[2, 3, 1, 0, 1]].concat());
    assert!(RsaSubjectPublicKey::from_der(&rsa_1024).is_ok());
    let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
    let p384: PublicKeyX509Der<'_> = p384.public_key().as_der().unwrap();
    let (mut off_curve, mut longer) = (Signer::ec().spki(), Signer::ec().spki());
    *off_curve.last_mut().unwrap() ^= 1;
    longer.push(0);
    let certificate = pem_of(JDK_EC).into_bytes();
    let mut verifier = XmlDsigVerifier::default();
    for key in [rsa_1024, off_curve, longer, certificate, vec![], vec![0x30]] {
        assert!(verifier.add_public_key(&key).is_err(), "{key:x?}");
    }
    assert!(verifier.add_public_key(p384.as_ref()).is_err());
    assert!(verifier.keys.is_empty());
}
