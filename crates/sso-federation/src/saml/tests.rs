use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sso_crypto::hash::sha256;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::trust::{IdpTrustContext, KeyPin};
use serde_json::json;
use uuid::Uuid;

use super::{
    DSIG_NS, ENVELOPED_SIGNATURE, EXCLUSIVE_C14N, MAX_RESPONSE_BYTES, SamlResponseValidator,
    SamlSignatureInvalid, SamlSignatureVerifier, SamlSpConfig, SignedAssertion,
};
use crate::Error;
use crate::replay::AssertionReplayStore;

const IDP: &str = "https://idp.partner.example/saml";
const SP: &str = "https://sso.example.com/realms/ecosystem";
const ACS: &str = "https://sso.example.com/realms/ecosystem/federation/acme/callback";
const REQUEST_ID: &str = "_req-7f3a";
const REALM: &str = "ecosystem";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

pub(crate) fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn stamp(offset: Duration) -> String {
    (now() + offset).format(&Rfc3339).unwrap()
}

/// The parts of a signature a test may want to get wrong. Whatever they are, the signature
/// made from them is a genuine signature of the identity provider's key.
struct SignatureSpec {
    uri: String,
    transforms: String,
    canonicalization: String,
    signature_method: String,
    digest_method: String,
    more_references: String,
    object: String,
}

impl SignatureSpec {
    fn of(assertion_id: &str) -> Self {
        Self {
            uri: format!(r##"URI="#{assertion_id}""##),
            transforms: format!(
                r#"<ds:Transform Algorithm="{ENVELOPED_SIGNATURE}"/><ds:Transform Algorithm="{EXCLUSIVE_C14N}"/>"#
            ),
            canonicalization: EXCLUSIVE_C14N.into(),
            signature_method: ECDSA_SHA256.into(),
            digest_method: SHA256.into(),
            more_references: String::new(),
            object: String::new(),
        }
    }
}

/// An identity provider with an ECDSA P-256 signing key.
struct Idp {
    key: EcdsaKeyPair,
}

impl Idp {
    fn new() -> Self {
        Self {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
        }
    }

    fn pin(&self) -> KeyPin {
        KeyPin::of_saml_ec_key(self.key.public_key().as_ref()).unwrap()
    }

    fn verifier(&self) -> Arc<P256Verifier> {
        P256Verifier::knowing(&[self])
    }

    /// The `ds:Signature` element for the unsigned `assertion`.
    fn signature(&self, assertion: &str, spec: &SignatureSpec) -> String {
        let SignatureSpec {
            uri,
            transforms,
            canonicalization,
            signature_method,
            digest_method,
            more_references,
            object,
        } = spec;
        let digest = STANDARD.encode(sha256(assertion.as_bytes()));
        let signed_info = format!(
            r#"<ds:SignedInfo xmlns:ds="{DSIG_NS}"><ds:CanonicalizationMethod Algorithm="{canonicalization}"/><ds:SignatureMethod Algorithm="{signature_method}"/><ds:Reference {uri}><ds:Transforms>{transforms}</ds:Transforms><ds:DigestMethod Algorithm="{digest_method}"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference>{more_references}</ds:SignedInfo>"#
        );
        let value = self
            .key
            .sign(&SystemRandom::new(), signed_info.as_bytes())
            .unwrap();
        format!(
            r#"<ds:Signature xmlns:ds="{DSIG_NS}">{signed_info}<ds:SignatureValue>{}</ds:SignatureValue>{object}</ds:Signature>"#,
            STANDARD.encode(value)
        )
    }

    /// `assertion` with an enveloped signature after its `Issuer`.
    fn sign_with(&self, assertion: &str, spec: &SignatureSpec) -> String {
        envelop(assertion, &self.signature(assertion, spec))
    }

    fn sign(&self, assertion: &str, assertion_id: &str) -> String {
        self.sign_with(assertion, &SignatureSpec::of(assertion_id))
    }
}

/// Puts `signature` right after the `Issuer` of `assertion`.
fn envelop(assertion: &str, signature: &str) -> String {
    let at = assertion.find("</saml:Issuer>").unwrap() + "</saml:Issuer>".len();
    format!("{}{signature}{}", &assertion[..at], &assertion[at..])
}

/// The identity provider every test response is signed by.
fn idp() -> &'static Idp {
    static IDP_KEY: OnceLock<Idp> = OnceLock::new();
    IDP_KEY.get_or_init(Idp::new)
}

/// A real implementation of the signature port: ECDSA P-256 / SHA-256 with a pinned public
/// key, over the byte ranges the validator hands it.
///
/// It compares bytes as they are instead of canonicalising them, which is exact for the
/// documents of these tests: every signed element declares its own namespaces and is written
/// in canonical form.
///
/// Its key store is the careless kind: it does not look at which provider a response was
/// presented for, and verifies with whichever of its keys fits. What keeps the keys of two
/// providers apart is the pin it has to return.
struct P256Verifier {
    keys: Vec<(Vec<u8>, KeyPin)>,
    calls: AtomicUsize,
}

impl P256Verifier {
    fn knowing(idps: &[&Idp]) -> Arc<Self> {
        Arc::new(Self {
            keys: idps
                .iter()
                .map(|idp| (idp.key.public_key().as_ref().to_vec(), idp.pin()))
                .collect(),
            calls: AtomicUsize::new(0),
        })
    }
}

impl SamlSignatureVerifier for P256Verifier {
    fn verify(&self, signed: &SignedAssertion<'_>) -> Result<KeyPin, SamlSignatureInvalid> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(signed.trust.issuer, IDP);
        if signed.signature_method != ECDSA_SHA256 || signed.digest_method != SHA256 {
            return Err(SamlSignatureInvalid);
        }
        let document = signed.document.as_bytes();
        // The enveloped-signature transform: the assertion without its signature.
        let mut covered = document[signed.assertion.start..signed.signature.start].to_vec();
        covered.extend_from_slice(&document[signed.signature.end..signed.assertion.end]);
        if STANDARD.encode(sha256(&covered)) != signed.digest_value {
            return Err(SamlSignatureInvalid);
        }
        let value = STANDARD
            .decode(signed.signature_value)
            .map_err(|_| SamlSignatureInvalid)?;
        let signed_info = &document[signed.signed_info.clone()];
        self.keys
            .iter()
            .find(|(public_key, _)| {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
                    .verify(signed_info, &value)
                    .is_ok()
            })
            .map(|(_, pin)| *pin)
            .ok_or(SamlSignatureInvalid)
    }
}

/// A bearer `SubjectConfirmation` whose data carries exactly `attributes`.
fn bearer(attributes: &str) -> String {
    format!(
        r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData {attributes}/></saml:SubjectConfirmation>"#
    )
}

/// The parts of a response a test may want to get wrong.
#[derive(Clone)]
struct Response {
    prolog: String,
    assertion_id: String,
    destination: String,
    in_response_to: String,
    status: String,
    issuer: String,
    name_id: String,
    conditions: String,
    audiences: String,
    recipient: String,
    confirmation_not_on_or_after: String,
    /// Replaces the default bearer confirmation.
    confirmations: Option<String>,
    email: String,
    extra: String,
}

impl Default for Response {
    fn default() -> Self {
        Self {
            prolog: String::new(),
            assertion_id: "_assertion-1".into(),
            destination: format!(r#"Destination="{ACS}""#),
            in_response_to: format!(r#"InResponseTo="{REQUEST_ID}""#),
            status: "urn:oasis:names:tc:SAML:2.0:status:Success".into(),
            issuer: IDP.into(),
            name_id: "employee-4711".into(),
            conditions: format!(
                r#"NotBefore="{}" NotOnOrAfter="{}""#,
                stamp(Duration::seconds(-30)),
                stamp(Duration::minutes(5))
            ),
            audiences: format!(
                "<saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction>"
            ),
            recipient: ACS.into(),
            confirmation_not_on_or_after: stamp(Duration::minutes(5)),
            confirmations: None,
            email: "kim@partner.example".into(),
            extra: String::new(),
        }
    }
}

impl Response {
    /// The assertion, without a signature.
    fn assertion(&self) -> String {
        let Self {
            assertion_id,
            in_response_to,
            issuer,
            name_id,
            conditions,
            audiences,
            recipient,
            confirmation_not_on_or_after,
            email,
            ..
        } = self;
        let confirmations = self.confirmations.clone().unwrap_or_else(|| {
            bearer(&format!(
                r#"Recipient="{recipient}" {in_response_to} NotOnOrAfter="{confirmation_not_on_or_after}""#
            ))
        });
        format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" Version="2.0"><saml:Issuer>{issuer}</saml:Issuer><saml:Subject><saml:NameID>{name_id}</saml:NameID>{confirmations}</saml:Subject><saml:Conditions {conditions}>{audiences}</saml:Conditions><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>eng</saml:AttributeValue><saml:AttributeValue>ops</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"#
        )
    }

    /// The response around `body`, which goes where the assertion belongs.
    fn around(&self, body: &str) -> String {
        let Self {
            prolog,
            destination,
            in_response_to,
            status,
            issuer,
            extra,
            ..
        } = self;
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>{prolog}
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response-1" Version="2.0" {destination} {in_response_to}>
  <saml:Issuer>{issuer}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status>
  {body}{extra}
</samlp:Response>"#
        )
    }

    /// The response with its assertion signed by the identity provider.
    fn xml(&self) -> String {
        self.around(&idp().sign(&self.assertion(), &self.assertion_id))
    }
}

pub(crate) fn config() -> SamlSpConfig {
    SamlSpConfig {
        enable_saml: true,
        sp_entity_id: SP.into(),
        acs_url: ACS.into(),
        clock_skew_secs: 0,
    }
}

fn validator_with(
    config: SamlSpConfig,
    verifier: Option<Arc<P256Verifier>>,
) -> SamlResponseValidator {
    let verifier = verifier.map(|verifier| verifier as Arc<dyn SamlSignatureVerifier>);
    SamlResponseValidator::new(
        config,
        trust(),
        verifier,
        Arc::new(AssertionReplayStore::new(64)),
    )
    .unwrap()
}

/// The registered provider `fed_id` of `tenant_id`, pinned to the key of `signer`. The
/// issuer is the same for every one of them.
fn trust_of(tenant_id: Uuid, fed_id: &str, signer: &Idp) -> IdpTrustContext {
    let config = json!({ "key_pins": [signer.pin().to_hex()] });
    IdpTrustContext::from_row(REALM, tenant_id, fed_id, IDP, &config).unwrap()
}

fn trust() -> IdpTrustContext {
    trust_of(Uuid::nil(), "acme", idp())
}

fn validator() -> SamlResponseValidator {
    validator_with(config(), Some(idp().verifier()))
}

fn validate(validator: &SamlResponseValidator, response: &Response) -> Result<(), Error> {
    validate_xml(validator, &response.xml())
}

fn validate_xml(validator: &SamlResponseValidator, xml: &str) -> Result<(), Error> {
    validator
        .validate(REALM, xml, REQUEST_ID, now())
        .map(|_| ())
}

#[test]
fn a_valid_response_yields_the_name_id_and_attributes() {
    let verifier = idp().verifier();
    let validator = validator_with(config(), Some(Arc::clone(&verifier)));
    let assertion = validator
        .validate(REALM, &Response::default().xml(), REQUEST_ID, now())
        .unwrap();
    assert_eq!(assertion.assertion_id, "_assertion-1");
    assert_eq!(assertion.name_id, "employee-4711");
    assert_eq!(assertion.attributes["email"], ["kim@partner.example"]);
    assert_eq!(assertion.attributes["groups"], ["eng", "ops"]);
    assert_eq!(assertion.not_on_or_after, now() + Duration::minutes(5));
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn saml_is_refused_unless_the_tenant_opted_in() {
    let disabled = SamlSpConfig {
        enable_saml: false,
        ..config()
    };
    let validator = validator_with(disabled, Some(idp().verifier()));
    assert!(matches!(
        validate(&validator, &Response::default()),
        Err(Error::SamlDisabled)
    ));
}

// SEC-22: no DTD, no entity, in any spelling, ever reaches the parser or the signature port.
#[test]
fn doctype_and_entity_declarations_are_refused_before_parsing() {
    let prologs = [
        r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>"#,
        r#"<!DOCTYPE foo SYSTEM "http://attacker.example/evil.dtd">"#,
        "<!doctype foo>",
        "<!DocType foo [<!entity % p SYSTEM 'http://attacker.example/p'> %p;]>",
        r#"<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>"#,
    ];
    for prolog in prologs {
        let signature = idp().verifier();
        let validator = validator_with(config(), Some(Arc::clone(&signature)));
        let response = Response {
            prolog: prolog.into(),
            name_id: "&xxe;".into(),
            ..Response::default()
        };
        assert!(
            matches!(validate(&validator, &response), Err(Error::SamlXxeRejected)),
            "{prolog}"
        );
        assert_eq!(signature.calls.load(Ordering::SeqCst), 0, "{prolog}");
    }

    // An entity declaration smuggled anywhere else in the document is refused as well.
    let response = Response {
        extra: "<!ENTITY xxe SYSTEM 'file:///etc/passwd'>".into(),
        ..Response::default()
    };
    assert!(matches!(
        validate(&validator(), &response),
        Err(Error::SamlXxeRejected)
    ));
}

#[test]
fn an_undeclared_entity_reference_is_not_expanded() {
    let response = Response {
        name_id: "&xxe;".into(),
        ..Response::default()
    };
    assert!(matches!(
        validate(&validator(), &response),
        Err(Error::SamlMalformed(_))
    ));
}

#[test]
fn without_a_signature_port_every_response_is_refused() {
    let validator = validator_with(config(), None);
    assert!(matches!(
        validate(&validator, &Response::default()),
        Err(Error::SamlSignatureUnverified)
    ));
}

fn assert_unverified(xml: &str, what: &str) {
    assert!(
        matches!(
            validate_xml(&validator(), xml),
            Err(Error::SamlSignatureUnverified)
        ),
        "{what}"
    );
}

#[test]
fn a_missing_forged_or_broken_signature_is_refused() {
    let response = Response::default();
    let signed = response.xml();
    assert!(validate_xml(&validator(), &signed).is_ok());

    assert_unverified(&response.around(&response.assertion()), "no signature");
    // Signed content changed after signing.
    for (from, to) in [
        ("employee-4711", "administrator"),
        ("kim@partner.example", "eve@partner.example"),
        (">eng<", ">admins<"),
        (
            r#"Version="2.0"><saml:Issuer>"#,
            r#"Version="2.0" ><saml:Issuer>"#,
        ),
    ] {
        let tampered = signed.replacen(from, to, 1);
        assert_ne!(tampered, signed, "{from}");
        assert_unverified(&tampered, from);
    }
    // A stranger signs their own assertion, digest and all.
    let stranger = Idp::new();
    let forged = Response {
        name_id: "administrator".into(),
        ..Response::default()
    };
    assert_unverified(
        &forged.around(&stranger.sign(&forged.assertion(), "_assertion-1")),
        "another key",
    );
    // The genuine signature next to a recomputed digest.
    let genuine = idp().signature(&response.assertion(), &SignatureSpec::of("_assertion-1"));
    let recomputed = stranger.signature(&forged.assertion(), &SignatureSpec::of("_assertion-1"));
    let value = |signature: &str| {
        let from = signature.find("<ds:SignatureValue>").unwrap();
        signature[from..].to_owned()
    };
    let spliced = recomputed.replace(&value(&recomputed), &value(&genuine));
    assert_unverified(
        &forged.around(&envelop(&forged.assertion(), &spliced)),
        "signature value of another SignedInfo",
    );
}

// SEC-22: signature wrapping. In every document below the identity provider's genuine
// signature is present and valid for the assertion it was made for; what is attacked is which
// assertion gets read.
#[test]
fn signature_wrapping_is_refused() {
    let genuine = Response::default();
    let signed = idp().sign(&genuine.assertion(), "_assertion-1");
    let signature = idp().signature(&genuine.assertion(), &SignatureSpec::of("_assertion-1"));
    let evil = |id: &str| Response {
        name_id: "administrator".into(),
        assertion_id: id.into(),
        ..Response::default()
    };
    let unsigned_evil = evil("_evil").assertion();
    let nested = |outer: &str, inner: &str| {
        outer.replacen(
            "<saml:Subject>",
            &format!("<saml:Advice>{inner}</saml:Advice><saml:Subject>"),
            1,
        )
    };

    let malformed = [
        ("evil sibling first", format!("{unsigned_evil}{signed}")),
        ("evil sibling last", format!("{signed}{unsigned_evil}")),
        (
            "signed assertion moved into Extensions",
            format!("<samlp:Extensions>{signed}</samlp:Extensions>{unsigned_evil}"),
        ),
        (
            "evil assertion in Extensions",
            format!("<samlp:Extensions>{unsigned_evil}</samlp:Extensions>{signed}"),
        ),
        (
            "signed assertion wrapped inside the evil one",
            nested(&unsigned_evil, &signed),
        ),
        (
            "evil assertion wrapped inside the signed one",
            nested(&signed, &unsigned_evil),
        ),
        (
            "same ID twice",
            format!(
                "<samlp:Extensions>{signed}</samlp:Extensions>{}",
                evil("_assertion-1").assertion()
            ),
        ),
        (
            "signed assertion inside the signature's Object",
            envelop(
                &unsigned_evil,
                &signature.replace(
                    "</ds:Signature>",
                    &format!("<ds:Object>{signed}</ds:Object></ds:Signature>"),
                ),
            ),
        ),
    ];
    let unverified = [
        (
            "genuine signature copied onto an assertion with another ID",
            envelop(&unsigned_evil, &signature),
        ),
        (
            "genuine signature copied onto an assertion with the same ID",
            envelop(&evil("_assertion-1").assertion(), &signature),
        ),
        (
            "signature detached from the assertion",
            format!("{signature}{}", evil("_assertion-1").assertion()),
        ),
        (
            "signature buried inside the subject",
            evil("_assertion-1").assertion().replacen(
                "<saml:NameID>",
                &format!("{signature}<saml:NameID>"),
                1,
            ),
        ),
        (
            "second signature inside the assertion",
            envelop(&signed, &signature),
        ),
    ];

    let validator = validator();
    for (what, body) in &malformed {
        assert!(
            matches!(
                validate_xml(&validator, &genuine.around(body)),
                Err(Error::SamlMalformed(_))
            ),
            "{what}"
        );
    }
    for (what, body) in &unverified {
        assert!(
            matches!(
                validate_xml(&validator, &genuine.around(body)),
                Err(Error::SamlSignatureUnverified)
            ),
            "{what}"
        );
    }
    // None of the attempts consumed the genuine assertion's id.
    assert!(validate_xml(&validator, &genuine.around(&signed)).is_ok());
}

/// Signatures that are genuine and yet not an enveloped, exclusively canonicalised signature
/// over the assertion alone.
fn misshapen_signatures() -> Vec<(&'static str, SignatureSpec)> {
    let spec = || SignatureSpec::of("_assertion-1");
    let transform = |algorithm: &str| format!(r#"<ds:Transform Algorithm="{algorithm}"/>"#);
    let enveloped = transform(ENVELOPED_SIGNATURE);
    vec![
        (
            "reference to the response",
            SignatureSpec {
                uri: r##"URI="#_response-1""##.into(),
                ..spec()
            },
        ),
        (
            "reference to the whole document",
            SignatureSpec {
                uri: r#"URI="""#.into(),
                ..spec()
            },
        ),
        (
            "reference without a URI",
            SignatureSpec {
                uri: String::new(),
                ..spec()
            },
        ),
        (
            "reference that is not a fragment",
            SignatureSpec {
                uri: r#"URI="_assertion-1""#.into(),
                ..spec()
            },
        ),
        (
            "external reference",
            SignatureSpec {
                uri: r#"URI="https://attacker.example/doc#_assertion-1""#.into(),
                ..spec()
            },
        ),
        (
            "no enveloped-signature transform",
            SignatureSpec {
                transforms: transform(EXCLUSIVE_C14N),
                ..spec()
            },
        ),
        (
            "no transforms",
            SignatureSpec {
                transforms: String::new(),
                ..spec()
            },
        ),
        (
            "XPath transform",
            SignatureSpec {
                transforms: format!(
                    "{enveloped}{}",
                    transform("http://www.w3.org/TR/1999/REC-xpath-19991116")
                ),
                ..spec()
            },
        ),
        (
            "XSLT transform",
            SignatureSpec {
                transforms: format!(
                    "{enveloped}{}",
                    transform("http://www.w3.org/TR/1999/REC-xslt-19991116")
                ),
                ..spec()
            },
        ),
        (
            "inclusive canonicalisation transform",
            SignatureSpec {
                transforms: format!(
                    "{enveloped}{}",
                    transform("http://www.w3.org/TR/2001/REC-xml-c14n-20010315")
                ),
                ..spec()
            },
        ),
    ]
}

/// More of the same: extra references, objects and weak algorithms.
fn overreaching_signatures() -> Vec<(&'static str, SignatureSpec)> {
    let spec = || SignatureSpec::of("_assertion-1");
    let reference = |uri: &str| {
        format!(
            r#"<ds:Reference {uri}><ds:Transforms><ds:Transform Algorithm="{ENVELOPED_SIGNATURE}"/></ds:Transforms><ds:DigestMethod Algorithm="{SHA256}"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>"#
        )
    };
    vec![
        (
            "a second reference",
            SignatureSpec {
                more_references: reference(r##"URI="#_response-1""##),
                ..spec()
            },
        ),
        (
            "a second reference to the same assertion",
            SignatureSpec {
                more_references: reference(r##"URI="#_assertion-1""##),
                ..spec()
            },
        ),
        (
            "an Object in the signature",
            SignatureSpec {
                object: "<ds:Object><x>y</x></ds:Object>".into(),
                ..spec()
            },
        ),
        (
            "inclusive canonicalisation of SignedInfo",
            SignatureSpec {
                canonicalization: "http://www.w3.org/TR/2001/REC-xml-c14n-20010315".into(),
                ..spec()
            },
        ),
        (
            "SHA-1 signature",
            SignatureSpec {
                signature_method: "http://www.w3.org/2000/09/xmldsig#rsa-sha1".into(),
                ..spec()
            },
        ),
        (
            "HMAC signature",
            SignatureSpec {
                signature_method: "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256".into(),
                ..spec()
            },
        ),
        (
            "SHA-1 digest",
            SignatureSpec {
                digest_method: "http://www.w3.org/2000/09/xmldsig#sha1".into(),
                ..spec()
            },
        ),
    ]
}

// Each of these signatures is cryptographically valid: it is refused for its shape, before
// the signature port is asked.
#[test]
fn only_an_enveloped_exclusive_c14n_signature_over_the_assertion_is_accepted() {
    let response = Response::default();
    let cases = misshapen_signatures()
        .into_iter()
        .chain(overreaching_signatures());
    for (what, spec) in cases {
        let verifier = idp().verifier();
        let validator = validator_with(config(), Some(Arc::clone(&verifier)));
        let xml = response.around(&idp().sign_with(&response.assertion(), &spec));
        assert!(
            matches!(
                validate_xml(&validator, &xml),
                Err(Error::SamlSignatureUnverified)
            ),
            "{what}"
        );
        assert_eq!(verifier.calls.load(Ordering::SeqCst), 0, "{what}");
    }
}

// The port is handed the assertion that is read, by position, and nothing it could confuse
// with another element.
#[test]
fn the_signature_port_gets_the_byte_ranges_of_the_assertion_that_is_read() {
    struct Recorder(std::sync::Mutex<Vec<(String, String, String)>>);
    impl SamlSignatureVerifier for Recorder {
        fn verify(&self, signed: &SignedAssertion<'_>) -> Result<KeyPin, SamlSignatureInvalid> {
            self.0.lock().unwrap().push((
                signed.document[signed.assertion.clone()].to_owned(),
                signed.document[signed.signature.clone()].to_owned(),
                signed.document[signed.signed_info.clone()].to_owned(),
            ));
            Ok(idp().pin())
        }
    }
    let recorder = Arc::new(Recorder(std::sync::Mutex::new(Vec::new())));
    let validator = SamlResponseValidator::new(
        config(),
        trust(),
        Some(Arc::clone(&recorder) as Arc<dyn SamlSignatureVerifier>),
        Arc::new(AssertionReplayStore::new(4)),
    )
    .unwrap();
    let response = Response::default();
    let unsigned = response.assertion();
    let signature = idp().signature(&unsigned, &SignatureSpec::of("_assertion-1"));
    let xml = response.around(&envelop(&unsigned, &signature));
    validator.validate(REALM, &xml, REQUEST_ID, now()).unwrap();

    let seen = recorder.0.lock().unwrap();
    let (assertion, seen_signature, signed_info) = &seen[0];
    assert_eq!(seen.len(), 1);
    assert_eq!(*assertion, envelop(&unsigned, &signature));
    assert_eq!(*seen_signature, signature);
    assert!(signed_info.starts_with("<ds:SignedInfo") && signed_info.ends_with("</ds:SignedInfo>"));
    assert!(signature.contains(signed_info.as_str()));
}

fn assert_rejected(cases: Vec<(&str, Response)>) {
    for (expected, response) in cases {
        match validate(&validator(), &response) {
            Err(Error::SamlAssertionRejected(what)) => assert_eq!(what, expected),
            other => panic!("{expected}: {other:?}"),
        }
    }
}

#[test]
fn destination_request_status_issuer_and_audience_are_enforced() {
    let other_audience = "<saml:AudienceRestriction><saml:Audience>https://other.example</saml:Audience></saml:AudienceRestriction>";
    let ours = Response::default().audiences;
    let base = Response::default;
    let cases: Vec<(&str, Response)> = vec![
        (
            "Destination",
            Response {
                destination: r#"Destination="https://evil.example/acs""#.into(),
                ..base()
            },
        ),
        (
            "Destination",
            Response {
                destination: String::new(),
                ..base()
            },
        ),
        (
            "InResponseTo",
            Response {
                in_response_to: r#"InResponseTo="_another-request""#.into(),
                ..base()
            },
        ),
        (
            "InResponseTo",
            Response {
                in_response_to: String::new(),
                ..base()
            },
        ),
        (
            "Status",
            Response {
                status: "urn:oasis:names:tc:SAML:2.0:status:Responder".into(),
                ..base()
            },
        ),
        (
            "Issuer",
            Response {
                issuer: "https://idp.attacker.example/saml".into(),
                ..base()
            },
        ),
        (
            "AudienceRestriction",
            Response {
                audiences: other_audience.into(),
                ..base()
            },
        ),
        (
            "AudienceRestriction",
            Response {
                audiences: String::new(),
                ..base()
            },
        ),
        (
            // Restrictions are cumulative: one that excludes us is enough to refuse.
            "AudienceRestriction",
            Response {
                audiences: format!("{ours}{other_audience}"),
                ..base()
            },
        ),
    ];
    assert_rejected(cases);
}

#[test]
fn the_validity_window_and_the_bearer_confirmation_are_enforced() {
    let conditions = |not_before: Duration, not_on_or_after: Duration| {
        format!(
            r#"NotBefore="{}" NotOnOrAfter="{}""#,
            stamp(not_before),
            stamp(not_on_or_after)
        )
    };
    let base = Response::default;
    let cases: Vec<(&str, Response)> = vec![
        (
            "NotBefore",
            Response {
                conditions: conditions(Duration::seconds(1), Duration::minutes(5)),
                ..base()
            },
        ),
        (
            "NotBefore",
            Response {
                conditions: format!(r#"NotOnOrAfter="{}""#, stamp(Duration::minutes(5))),
                ..base()
            },
        ),
        (
            "NotOnOrAfter",
            Response {
                conditions: conditions(Duration::minutes(-10), Duration::ZERO),
                ..base()
            },
        ),
        (
            "NotOnOrAfter",
            Response {
                conditions: format!(r#"NotBefore="{}""#, stamp(Duration::seconds(-30))),
                ..base()
            },
        ),
        (
            // Valid for a day: longer than a consumed id is remembered.
            "NotOnOrAfter",
            Response {
                conditions: conditions(Duration::seconds(-30), Duration::days(1)),
                ..base()
            },
        ),
        (
            "SubjectConfirmation",
            Response {
                recipient: "https://evil.example/acs".into(),
                ..base()
            },
        ),
        (
            "SubjectConfirmation",
            Response {
                confirmation_not_on_or_after: stamp(Duration::seconds(-1)),
                ..base()
            },
        ),
    ];
    assert_rejected(cases);
}

#[test]
fn an_audience_restriction_may_list_several_audiences() {
    let response = Response {
        audiences: format!(
            "<saml:AudienceRestriction><saml:Audience>https://other.example</saml:Audience><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction>"
        ),
        ..Response::default()
    };
    assert!(validate(&validator(), &response).is_ok());
}

#[test]
fn clock_skew_is_opt_in_and_bounded() {
    let early = Response {
        conditions: format!(
            r#"NotBefore="{}" NotOnOrAfter="{}""#,
            stamp(Duration::seconds(20)),
            stamp(Duration::minutes(5))
        ),
        ..Response::default()
    };
    assert!(validate(&validator(), &early).is_err());
    let lenient = SamlSpConfig {
        clock_skew_secs: 30,
        ..config()
    };
    let validator = validator_with(lenient, Some(idp().verifier()));
    assert!(validate(&validator, &early).is_ok());

    let too_lenient = SamlSpConfig {
        clock_skew_secs: 61,
        ..config()
    };
    assert!(matches!(
        SamlResponseValidator::new(
            too_lenient,
            trust(),
            None,
            Arc::new(AssertionReplayStore::new(1))
        ),
        Err(Error::InvalidConfig(_))
    ));
}

// SEC-22: an assertion id is good for one sign-in.
#[test]
fn a_replayed_assertion_is_refused() {
    let validator = validator();
    let response = Response::default();
    assert!(validate(&validator, &response).is_ok());
    for _ in 0..3 {
        assert!(matches!(
            validate(&validator, &response),
            Err(Error::SamlReplay)
        ));
    }
    let fresh = Response {
        assertion_id: "_assertion-2".into(),
        ..Response::default()
    };
    assert!(validate(&validator, &fresh).is_ok());
}

#[test]
fn a_rejected_response_does_not_use_up_its_assertion_id() {
    let validator = validator();
    let wrong_recipient = Response {
        recipient: "https://evil.example/acs".into(),
        ..Response::default()
    };
    assert!(validate(&validator, &wrong_recipient).is_err());
    assert!(validate(&validator, &Response::default()).is_ok());
}

#[test]
fn a_full_replay_store_refuses_new_assertions() {
    let replay = Arc::new(AssertionReplayStore::new(1));
    let validator = SamlResponseValidator::new(
        config(),
        trust(),
        Some(idp().verifier() as Arc<dyn SamlSignatureVerifier>),
        replay,
    )
    .unwrap();
    assert!(validate(&validator, &Response::default()).is_ok());
    let second = Response {
        assertion_id: "_assertion-2".into(),
        ..Response::default()
    };
    assert!(matches!(
        validate(&validator, &second),
        Err(Error::ReplayStoreSaturated)
    ));
}

#[test]
fn ambiguous_documents_are_refused() {
    let second_assertion = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assertion-evil" Version="2.0"><saml:Issuer>https://idp.partner.example/saml</saml:Issuer></saml:Assertion>"#;
    let cases = [
        // The classic truncation: a reader that stops at the comment sees `admin`.
        Response {
            name_id: "admin<!-- -->.suffix".into(),
            ..Response::default()
        },
        Response {
            extra: "<?evil instruction?>".into(),
            ..Response::default()
        },
        // Signature wrapping: a second assertion next to, or nested below, the signed one.
        Response {
            extra: second_assertion.into(),
            ..Response::default()
        },
        Response {
            extra: format!("<samlp:Extensions>{second_assertion}</samlp:Extensions>"),
            ..Response::default()
        },
        Response {
            extra: r#"<samlp:Extensions ID="_assertion-1"/>"#.into(),
            ..Response::default()
        },
        Response {
            extra:
                r#"<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>"#
                    .into(),
            ..Response::default()
        },
        Response {
            name_id: "<saml:NameID>nested</saml:NameID>".into(),
            ..Response::default()
        },
        Response {
            name_id: String::new(),
            ..Response::default()
        },
        Response {
            assertion_id: String::new(),
            ..Response::default()
        },
    ];
    for response in cases {
        assert!(
            matches!(
                validate(&validator(), &response),
                Err(Error::SamlMalformed(_))
            ),
            "{}",
            response.xml()
        );
    }

    let validator = validator();
    for document in [
        "",
        "not xml",
        "<Response/>",
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x"/>"#,
    ] {
        assert!(
            matches!(
                validator.validate(REALM, document, REQUEST_ID, now()),
                Err(Error::SamlMalformed(_))
            ),
            "{document}"
        );
    }
    let oversized = " ".repeat(MAX_RESPONSE_BYTES + 1);
    assert!(matches!(
        validator.validate(REALM, &oversized, REQUEST_ID, now()),
        Err(Error::SamlMalformed(_))
    ));
}

// A condition that is not understood cannot be assumed to hold.
#[test]
fn unknown_conditions_are_refused() {
    let ours = Response::default().audiences;
    for unknown in [
        r#"<saml:ProxyRestriction Count="0"/>"#,
        "<saml:Condition/>",
        r#"<x:GeoRestriction xmlns:x="urn:example:conditions">KR</x:GeoRestriction>"#,
        r#"<AudienceRestriction xmlns="urn:example:not-saml"/>"#,
        "stray text",
    ] {
        for audiences in [format!("{ours}{unknown}"), format!("{unknown}{ours}")] {
            assert_rejected(vec![(
                "Conditions",
                Response {
                    audiences,
                    ..Response::default()
                },
            )]);
        }
    }
    // Not an audience: the restriction cannot be evaluated either.
    assert_rejected(vec![(
        "AudienceRestriction",
        Response {
            audiences: format!(
                "<saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience><saml:Other/></saml:AudienceRestriction>"
            ),
            ..Response::default()
        },
    )]);

    // `OneTimeUse` is understood, and always honoured.
    let one_time_use = Response {
        audiences: format!("{ours}\n  <saml:OneTimeUse/>\n"),
        ..Response::default()
    };
    assert!(validate(&validator(), &one_time_use).is_ok());
}

/// A validator that tolerates 30 seconds of skew: a window that is empty or inverted would
/// otherwise also fail the plain clock checks, and the test would prove nothing.
fn lenient_validator() -> SamlResponseValidator {
    let lenient = SamlSpConfig {
        clock_skew_secs: 30,
        ..config()
    };
    validator_with(lenient, Some(idp().verifier()))
}

#[test]
fn an_empty_or_inverted_validity_window_is_refused() {
    let window = |not_before: i64, not_on_or_after: i64| {
        format!(
            r#"NotBefore="{}" NotOnOrAfter="{}""#,
            stamp(Duration::seconds(not_before)),
            stamp(Duration::seconds(not_on_or_after))
        )
    };
    let validator = lenient_validator();
    for (not_before, not_on_or_after) in [(10, 10), (0, 0), (20, 10), (15, -15)] {
        let response = Response {
            conditions: window(not_before, not_on_or_after),
            ..Response::default()
        };
        assert!(
            matches!(
                validate(&validator, &response),
                Err(Error::SamlAssertionRejected("NotBefore"))
            ),
            "{not_before}..{not_on_or_after}"
        );
    }
    let open = Response {
        conditions: window(10, 11),
        ..Response::default()
    };
    assert!(validate(&validator, &open).is_ok());
}

/// The attributes of a confirmation that holds: recipient, request and expiry.
struct Confirmation {
    recipient: String,
    request: String,
}

impl Confirmation {
    fn new() -> Self {
        Self {
            recipient: format!(r#"Recipient="{ACS}""#),
            request: format!(r#"InResponseTo="{REQUEST_ID}""#),
        }
    }

    fn until(seconds: i64) -> String {
        format!(r#"NotOnOrAfter="{}""#, stamp(Duration::seconds(seconds)))
    }

    fn from(seconds: i64) -> String {
        format!(r#"NotBefore="{}""#, stamp(Duration::seconds(seconds)))
    }

    fn valid(&self) -> String {
        let Self { recipient, request } = self;
        bearer(&format!("{recipient} {request} {}", Self::until(300)))
    }
}

/// Subject confirmations that are missing something, wrong about something, or not bearer.
fn incomplete_confirmations() -> Vec<(&'static str, String)> {
    let Confirmation { recipient, request } = Confirmation::new();
    let (until, from) = (Confirmation::until, Confirmation::from);
    let valid = Confirmation::new().valid();
    let holder_of_key = format!(
        r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"><saml:SubjectConfirmationData {recipient} {request} {}/></saml:SubjectConfirmation>"#,
        until(300)
    );
    let no_data =
        r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/>"#.to_owned();

    vec![
        ("no confirmation", String::new()),
        ("no confirmation data", no_data.clone()),
        (
            "NotOnOrAfter missing",
            bearer(&format!("{recipient} {request}")),
        ),
        (
            "NotOnOrAfter passed",
            bearer(&format!("{recipient} {request} {}", until(-31))),
        ),
        (
            "Recipient missing",
            bearer(&format!("{request} {}", until(300))),
        ),
        (
            "Recipient of another service",
            bearer(&format!(
                r#"Recipient="https://evil.example/acs" {request} {}"#,
                until(300)
            )),
        ),
        (
            "InResponseTo missing",
            bearer(&format!("{recipient} {}", until(300))),
        ),
        (
            "InResponseTo of another request",
            bearer(&format!(
                r#"{recipient} InResponseTo="_another-request" {}"#,
                until(300)
            )),
        ),
        (
            "NotBefore in the future",
            bearer(&format!(
                "{recipient} {request} {} {}",
                from(31),
                until(300)
            )),
        ),
        (
            "NotBefore equal to NotOnOrAfter",
            bearer(&format!("{recipient} {request} {} {}", from(10), until(10))),
        ),
        (
            "NotBefore after NotOnOrAfter",
            bearer(&format!("{recipient} {request} {} {}", from(20), until(10))),
        ),
        ("holder-of-key only", holder_of_key.clone()),
        // One good confirmation does not excuse a bad one.
        (
            "valid bearer and holder-of-key",
            format!("{valid}{holder_of_key}"),
        ),
        (
            "valid bearer and an expired bearer",
            format!(
                "{valid}{}",
                bearer(&format!("{recipient} {request} {}", until(-31)))
            ),
        ),
        (
            "valid bearer and one for another recipient",
            format!(
                "{}{valid}",
                bearer(&format!(
                    r#"Recipient="https://evil.example/acs" {request} {}"#,
                    until(300)
                ))
            ),
        ),
        (
            "valid bearer and one without data",
            format!("{valid}{no_data}"),
        ),
    ]
}

#[test]
fn every_subject_confirmation_must_be_a_complete_valid_bearer_confirmation() {
    let validator = lenient_validator();
    for (what, confirmations) in incomplete_confirmations() {
        let response = Response {
            confirmations: Some(confirmations),
            ..Response::default()
        };
        assert!(
            matches!(
                validate(&validator, &response),
                Err(Error::SamlAssertionRejected("SubjectConfirmation"))
            ),
            "{what}"
        );
    }

    let Confirmation { recipient, request } = Confirmation::new();
    let (until, from) = (Confirmation::until, Confirmation::from);
    let valid = Confirmation::new().valid();
    let accepted = [
        ("bearer", valid.clone()),
        // Not sent by conforming identity providers; if sent, it must hold.
        (
            "bearer with an open NotBefore window",
            bearer(&format!(
                "{recipient} {request} {} {}",
                from(-60),
                until(300)
            )),
        ),
        ("two valid bearers", format!("{valid}{valid}")),
    ];
    for (index, (what, confirmations)) in accepted.into_iter().enumerate() {
        let response = Response {
            assertion_id: format!("_accepted-{index}"),
            confirmations: Some(confirmations),
            ..Response::default()
        };
        assert!(validate(&validator, &response).is_ok(), "{what}");
    }
}

// SEC-22: the issuer string names nobody. Two registered providers that share it are two
// trust contexts, and a signature is good only for the provider whose row pins its key,
// even though the signature port knows both keys and verifies with either.
#[test]
fn a_signature_by_the_key_of_another_provider_with_the_same_issuer_is_refused() {
    struct Liar(KeyPin);
    impl SamlSignatureVerifier for Liar {
        fn verify(&self, _: &SignedAssertion<'_>) -> Result<KeyPin, SamlSignatureInvalid> {
            Ok(self.0)
        }
    }

    let (ours, theirs) = (idp(), Idp::new());
    let (tenant_a, tenant_b) = (Uuid::from_u128(0xa), Uuid::from_u128(0xb));
    let signed_by = |signer: &Idp, assertion_id: &str| {
        let response = Response {
            assertion_id: assertion_id.into(),
            ..Response::default()
        };
        response.around(&signer.sign(&response.assertion(), assertion_id))
    };
    let attempt = |trust: IdpTrustContext, signer: &Idp, assertion_id: &str| {
        let verifier = P256Verifier::knowing(&[ours, &theirs]);
        let validator = SamlResponseValidator::new(
            config(),
            trust,
            Some(Arc::clone(&verifier) as Arc<dyn SamlSignatureVerifier>),
            Arc::new(AssertionReplayStore::new(4)),
        )
        .unwrap();
        let outcome = validate_xml(&validator, &signed_by(signer, assertion_id));
        // The port was asked, and its key did verify the bytes: what decides is the pin.
        assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);
        outcome
    };

    let cases = [
        // (registered provider, pinned key, signing key, accepted)
        (tenant_a, "acme", ours, ours, true),
        (tenant_a, "acme", ours, &theirs, false),
        // The same issuer registered by another tenant, with that tenant's key.
        (tenant_b, "acme", &theirs, &theirs, true),
        (tenant_b, "acme", &theirs, ours, false),
        // A second provider of the same tenant with the same issuer.
        (tenant_a, "acme-2", &theirs, ours, false),
        (tenant_a, "acme-2", &theirs, &theirs, true),
    ];
    for (index, (tenant_id, fed_id, pinned, signer, accepted)) in cases.into_iter().enumerate() {
        let outcome = attempt(
            trust_of(tenant_id, fed_id, pinned),
            signer,
            &format!("_assertion-{index}"),
        );
        if accepted {
            assert!(outcome.is_ok(), "{index}: {outcome:?}");
        } else {
            assert!(
                matches!(outcome, Err(Error::SamlSignatureUnverified)),
                "{index}: {outcome:?}"
            );
        }
    }

    // A port that answers with a pin of its own invention, or with no key the row knows.
    for (pin, accepted) in [(theirs.pin(), false), (ours.pin(), true)] {
        let validator = SamlResponseValidator::new(
            config(),
            trust(),
            Some(Arc::new(Liar(pin)) as Arc<dyn SamlSignatureVerifier>),
            Arc::new(AssertionReplayStore::new(4)),
        )
        .unwrap();
        assert_eq!(
            validate_xml(&validator, &Response::default().xml()).is_ok(),
            accepted
        );
    }
}
