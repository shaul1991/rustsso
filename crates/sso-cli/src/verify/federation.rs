//! `REQ-10`: partner federation, pairwise subjects, consent and SCIM deprovisioning.
//! `REQ-11`: regional policy by home region, SMS pumping limits and impossible travel.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sso_crypto::hash::sha256;
use sso_crypto::{SecretBytes, SigningAlgorithm, SigningKey, VerifyingKey};
use sso_domain::{
    Audience, AuthMethod, CountryCode, Principal, RealmId, Scope, VerificationClaimKind,
};
use sso_federation::{
    ConsentService, Error, FederatedKeyResolver, FederatedLogin, FederationBroker, IdpTrustContext,
    ImpossibleTravelDetector, ImpossibleTravelService, KeyPin, KeyedHasher, LoginLocation,
    PairwiseSubGenerator, PhoneNumber, RegionDecision, RegionDenial, RegionalComplianceService,
    RegionalPolicy, SIGNUP_ACTION, SamlSignatureInvalid, SamlSignatureVerifier, ScimService,
    SignedAssertion, SmsLimitScope, SmsLimits, SmsRateLimiter, SmsRequest, TravelDecision,
    scim_token_sha256_hex,
};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt as _;
use uuid::Uuid;

use super::doubles::{Double, Witness};
use super::fixture::{ADMIN, BASE_URL, ECOSYSTEM, Fixture, text};
use super::{Failed, Probe, Step};

const ISSUER: &str = "https://login.partner.example";
const IDP_CLIENT_ID: &str = "rustsso-at-partner";
const NONCE: &str = "n-0S6_WzA2Mj";
const SAML_REQUEST_ID: &str = "_req-1";
const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const XML_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

/// A keyed hasher under a key generated here; a deployment's comes from its key files.
fn hasher(fx: &Fixture) -> Result<KeyedHasher, Failed> {
    let key = fx.doubles.stand_in(
        Double::DeploymentKeys,
        [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat(),
    );
    KeyedHasher::new(&SecretBytes::new(key)).step("a hashing key is valid")
}

fn scopes(names: &[&str]) -> Result<BTreeSet<Scope>, Failed> {
    names
        .iter()
        .map(|name| Scope::new(*name))
        .collect::<Result<_, _>>()
        .step("a scope is valid")
}

/// A country stated by the check, where a deployment derives it from the connection.
fn country(fx: &Fixture, code: &str) -> Result<CountryCode, Failed> {
    let code = fx.doubles.stand_in(Double::Geolocation, code);
    CountryCode::new(code).step("a country code is valid")
}

/// `sub` calling for itself in the ecosystem realm.
fn principal(fx: &Fixture, sub: Uuid) -> Result<Principal, Failed> {
    const CHECK: &str = "a caller is described";
    fx.doubles.stand_in(Double::Principal, ());
    Ok(Principal {
        sub,
        act: None,
        realm: RealmId::new(ECOSYSTEM).step(CHECK)?,
        tenant_id: None,
        aud: Audience::new("api:account").step(CHECK)?,
        scopes: BTreeSet::new(),
        auth_method: AuthMethod::Passkey,
        imp_ro: false,
    })
}

async fn subject_in(fx: &Fixture, home_region: &str, declared: &str) -> Result<Uuid, Failed> {
    let sub = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
         VALUES ($1, $2, 'active', $3, $4)",
    )
    .bind(sub)
    .bind(ECOSYSTEM)
    .bind(home_region)
    .bind(declared)
    .execute(&fx.owner)
    .await
    .step("a subject is created")?;
    Ok(sub)
}

/// Registers a third-party client with a pairwise sector of its own: its id and sector.
async fn third_party(fx: &Fixture, allowed: &[&str]) -> Result<(String, String), Failed> {
    let client_id = unique("app");
    let sector = format!("{client_id}.example");
    let allowed: Vec<String> = allowed.iter().map(|scope| (*scope).to_owned()).collect();
    sqlx::query(
        "INSERT INTO clients \
             (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes, \
              pairwise_sector, auth_methods, config_sha256) \
         VALUES ($1, $2, 'third_party_untrusted', $3, '{https://app.example/cb}', $4, $5, \
                 '{passkey}', repeat('0', 64))",
    )
    .bind(&client_id)
    .bind(ECOSYSTEM)
    .bind(format!("api:{client_id}"))
    .bind(allowed)
    .bind(&sector)
    .execute(&fx.owner)
    .await
    .step("a third-party client is registered")?;
    Ok((client_id, sector))
}

async fn refresh_family(fx: &Fixture, sub: Uuid, client_id: &str) -> Result<Uuid, Failed> {
    let family_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO refresh_token_families \
             (family_id, realm_id, sub, client_id, current_token_hash, expires_at) \
         VALUES ($1, $2, $3, $4, $5, now() + interval '1 day')",
    )
    .bind(family_id)
    .bind(ECOSYSTEM)
    .bind(sub)
    .bind(client_id)
    .bind(&sha256(family_id.as_bytes())[..])
    .execute(&fx.owner)
    .await
    .step("a refresh token family is stored")?;
    Ok(family_id)
}

async fn family_revoked_for(fx: &Fixture, family: Uuid, reason: &str) -> Result<bool, Failed> {
    let (revoked, why): (bool, Option<String>) = sqlx::query_as(
        "SELECT revoked, revoke_reason FROM refresh_token_families WHERE family_id = $1",
    )
    .bind(family)
    .fetch_one(&fx.owner)
    .await
    .step("a refresh token family is read")?;
    Ok(revoked && why.as_deref() == Some(reason))
}

async fn partner_tenant(fx: &Fixture, home_region: &str) -> Result<Uuid, Failed> {
    let tenant = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status) \
         VALUES ($1, $2, 'b2b_partner', $3, 'active')",
    )
    .bind(tenant)
    .bind(ECOSYSTEM)
    .bind(home_region)
    .execute(&fx.owner)
    .await
    .step("a partner tenant is created")?;
    Ok(tenant)
}

async fn membership(fx: &Fixture, tenant: Uuid, sub: Uuid) -> Result<(), Failed> {
    sqlx::query(
        "INSERT INTO tenant_memberships \
             (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions, \
              granted_by_sub) \
         VALUES ($1, $2, $3, $4, 'partner-portal', 'member', '{orders:read}', $4)",
    )
    .bind(Uuid::now_v7())
    .bind(ECOSYSTEM)
    .bind(tenant)
    .bind(sub)
    .execute(&fx.owner)
    .await
    .step("a membership is created")?;
    Ok(())
}

/// Registers an identity provider for `tenant`: its `fed_id`.
async fn idp(
    fx: &Fixture,
    tenant: Uuid,
    protocol: &str,
    scim_enabled: bool,
    config: Value,
) -> Result<String, Failed> {
    let fed_id = unique("idp");
    sqlx::query(
        "INSERT INTO federated_idps \
             (fed_id, realm_id, tenant_id, protocol, issuer_url, config_json, scim_enabled, \
              config_sha256) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, repeat('0', 64))",
    )
    .bind(&fed_id)
    .bind(ECOSYSTEM)
    .bind(tenant)
    .bind(protocol)
    .bind(ISSUER)
    .bind(config)
    .bind(scim_enabled)
    .execute(&fx.owner)
    .await
    .step("an identity provider is registered")?;
    Ok(fed_id)
}

async fn identities(fx: &Fixture, provider_sub: &str) -> Result<i64, Failed> {
    sqlx::query_scalar("SELECT count(*) FROM identities WHERE provider_sub = $1")
        .bind(provider_sub)
        .fetch_one(&fx.owner)
        .await
        .step("the identities are read")
}

/// A key source that offers every key to whoever asks: the pins in the provider's row are
/// what keeps providers apart.
struct AnyKey(Vec<VerifyingKey>, Witness);

impl FederatedKeyResolver for AnyKey {
    fn oidc_keys(&self, _idp: &IdpTrustContext) -> Vec<VerifyingKey> {
        self.1.used();
        self.0.clone()
    }
}

/// A partner's OIDC identity provider.
struct OidcPartner(SigningKey);

impl OidcPartner {
    fn new(fx: &Fixture) -> Result<Self, Failed> {
        fx.doubles.stand_in(Double::OidcPartner, ());
        SigningKey::generate(SigningAlgorithm::EdDsa)
            .map(Self)
            .step("a partner key is generated")
    }

    /// The stored configuration of a provider pinned to this partner's key.
    fn config(&self, domains: &[&str]) -> Result<Value, Failed> {
        let pin = KeyPin::of_oidc_key(self.0.verifying_key()).step("a key pin is computed")?;
        Ok(json!({
            "client_id": IDP_CLIENT_ID,
            "allowed_domains": domains,
            "jit_country": "KR",
            "key_pins": [pin.to_hex()],
        }))
    }

    async fn login(
        &self,
        broker: &FederationBroker,
        tenant: Uuid,
        fed_id: &str,
        provider_sub: &str,
        email: &str,
    ) -> Result<Result<FederatedLogin, Error>, Failed> {
        let now = OffsetDateTime::now_utc();
        let token = self
            .0
            .sign(&json!({
                "iss": ISSUER,
                "aud": IDP_CLIENT_ID,
                "sub": provider_sub,
                "email": email,
                "email_verified": true,
                "nonce": NONCE,
                "iat": now.unix_timestamp(),
                "nbf": now.unix_timestamp() - 5,
                "exp": now.unix_timestamp() + 300,
            }))
            .step("the partner signs an ID token")?;
        Ok(broker
            .login_oidc(ECOSYSTEM, tenant, fed_id, &token, NONCE, now)
            .await)
    }
}

/// A partner's SAML identity provider: an ECDSA P-256 key.
struct SamlPartner(EcdsaKeyPair);

/// The signature port a deployment plugs in, for real: SHA-256 over the assertion less its
/// signature, ECDSA P-256 over `SignedInfo`. Byte-exact rather than canonicalising, which
/// is exact for the canonical documents built below.
struct PinnedKey(Vec<(Vec<u8>, KeyPin)>, Witness);

impl SamlSignatureVerifier for PinnedKey {
    fn verify(&self, signed: &SignedAssertion<'_>) -> Result<KeyPin, SamlSignatureInvalid> {
        self.1.used();
        if signed.signature_method != ECDSA_SHA256 || signed.digest_method != XML_SHA256 {
            return Err(SamlSignatureInvalid);
        }
        let document = signed.document.as_bytes();
        let mut covered = document[signed.assertion.start..signed.signature.start].to_vec();
        covered.extend_from_slice(&document[signed.signature.end..signed.assertion.end]);
        if STANDARD.encode(sha256(&covered)) != signed.digest_value {
            return Err(SamlSignatureInvalid);
        }
        let value = STANDARD
            .decode(signed.signature_value)
            .map_err(|_| SamlSignatureInvalid)?;
        let signed_info = &document[signed.signed_info.clone()];
        self.0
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

impl SamlPartner {
    fn new(fx: &Fixture) -> Result<Self, Failed> {
        fx.doubles.stand_in(Double::SamlPartner, ());
        EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
            .map(Self)
            .step("a partner key is generated")
    }

    /// The fingerprint registered in `key_pins`: the RFC 7638 thumbprint of the key.
    fn pin(&self) -> Result<KeyPin, Failed> {
        KeyPin::of_saml_ec_key(self.0.public_key().as_ref()).step("a key pin is computed")
    }

    fn verifier(&self, fx: &Fixture) -> Result<Arc<dyn SamlSignatureVerifier>, Failed> {
        Ok(Arc::new(PinnedKey(
            vec![(self.0.public_key().as_ref().to_vec(), self.pin()?)],
            fx.doubles.witness(Double::SamlVerifier),
        )))
    }

    fn config(&self, enabled: bool) -> Result<Value, Failed> {
        Ok(json!({
            "key_pins": [self.pin()?.to_hex()],
            "enable_saml": enabled,
            "allowed_domains": ["partner.example"],
            "jit_country": "DE",
            "sp_entity_id": sp_entity_id(),
            "acs_url": acs_url(),
        }))
    }

    /// An unsigned assertion for this service provider.
    fn assertion(assertion_id: &str, name_id: &str, email: &str) -> Result<String, Failed> {
        let now = OffsetDateTime::now_utc();
        let stamp = |seconds: i64| {
            (now + time::Duration::seconds(seconds))
                .format(&Rfc3339)
                .step("a timestamp is formatted")
        };
        let (not_before, not_on_or_after) = (stamp(-30)?, stamp(300)?);
        let (acs, entity) = (acs_url(), sp_entity_id());
        Ok(format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" Version="2.0"><saml:Issuer>{ISSUER}</saml:Issuer><saml:Subject><saml:NameID>{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{acs}" InResponseTo="{SAML_REQUEST_ID}" NotOnOrAfter="{not_on_or_after}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_on_or_after}"><saml:AudienceRestriction><saml:Audience>{entity}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"#
        ))
    }

    /// `assertion` with an enveloped signature after its `Issuer`.
    fn sign(&self, assertion: &str, assertion_id: &str) -> Result<String, Failed> {
        const CHECK: &str = "the partner signs an assertion";
        let digest = STANDARD.encode(sha256(assertion.as_bytes()));
        let signed_info = format!(
            r##"<ds:SignedInfo xmlns:ds="{DSIG_NS}"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{ECDSA_SHA256}"/><ds:Reference URI="#{assertion_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="{XML_SHA256}"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
        );
        let value = self
            .0
            .sign(&SystemRandom::new(), signed_info.as_bytes())
            .step(CHECK)?;
        let signature = format!(
            r#"<ds:Signature xmlns:ds="{DSIG_NS}">{signed_info}<ds:SignatureValue>{}</ds:SignatureValue></ds:Signature>"#,
            STANDARD.encode(value)
        );
        let at = assertion.find("</saml:Issuer>").step(CHECK)? + "</saml:Issuer>".len();
        Ok(format!(
            "{}{signature}{}",
            &assertion[..at],
            &assertion[at..]
        ))
    }

    /// A response around `body`, which goes where the assertion belongs.
    fn around(prolog: &str, body: &str) -> String {
        let acs = acs_url();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>{prolog}
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0" Destination="{acs}" InResponseTo="{SAML_REQUEST_ID}">
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  {body}
</samlp:Response>"#
        )
    }

    fn response(
        &self,
        prolog: &str,
        assertion_id: &str,
        name_id: &str,
        email: &str,
    ) -> Result<String, Failed> {
        let assertion = Self::assertion(assertion_id, name_id, email)?;
        Ok(Self::around(prolog, &self.sign(&assertion, assertion_id)?))
    }
}

fn sp_entity_id() -> String {
    format!("{BASE_URL}/realms/{ECOSYSTEM}")
}

fn acs_url() -> String {
    format!("{BASE_URL}/realms/{ECOSYSTEM}/federation/callback")
}

async fn oidc_federation(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    let partner = OidcPartner::new(fx)?;
    let broker = FederationBroker::new(fx.app.clone(), hasher(fx)?).with_oidc_key_resolver(
        Arc::new(AnyKey(
            vec![partner.0.verifying_key().clone()],
            fx.doubles.witness(Double::FederatedKeys),
        )),
    );
    let tenant = partner_tenant(fx, "JP").await?;
    let other_tenant = partner_tenant(fx, "KR").await?;
    let config = partner.config(&["partner.example"])?;
    let fed_id = idp(fx, tenant, "oidc", false, config.clone()).await?;
    let other_fed = idp(fx, other_tenant, "oidc", false, config).await?;
    probe.ensure(
        matches!(
            broker.load_idp(ECOSYSTEM, other_tenant, &fed_id).await,
            Err(Error::IdpNotFound)
        ),
        "an identity provider is visible to its own tenant only",
    )?;

    let employee = unique("emp");
    let email = format!("{employee}@partner.example");
    let first = partner
        .login(&broker, tenant, &fed_id, &employee, &email)
        .await?
        .step("a partner employee signs in over OIDC")?;
    let renamed = format!("renamed-{email}");
    let second = partner
        .login(&broker, tenant, &fed_id, &employee, &renamed)
        .await?
        .step("a partner employee signs in over OIDC")?;
    probe.ensure(
        first.newly_provisioned
            && first.tenant_id == tenant
            && (second.sub, second.newly_provisioned) == (first.sub, false)
            && identities(fx, &employee).await? == 1,
        "an OIDC login is bound to its tenant and keyed by the provider's subject, not the e-mail",
    )?;

    let stranger = OidcPartner::new(fx)?;
    let forged = stranger
        .login(
            &broker,
            tenant,
            &fed_id,
            &unique("emp"),
            "ceo@partner.example",
        )
        .await?;
    let outside = partner
        .login(
            &broker,
            tenant,
            &fed_id,
            &unique("emp"),
            "ceo@outsider.example",
        )
        .await?;
    probe.ensure(
        forged.is_err() && matches!(outside, Err(Error::EmailDomainNotAllowed)),
        "an ID token signed with an unpinned key, or for a foreign e-mail domain, is refused",
    )?;

    let attacker = unique("attacker");
    let mut refused = true;
    for asserted in [email.clone(), email.to_ascii_uppercase()] {
        let merged = partner
            .login(&broker, other_tenant, &other_fed, &attacker, &asserted)
            .await?;
        refused &= matches!(merged, Err(Error::MergeRefused));
    }
    probe.ensure(
        refused && identities(fx, &attacker).await? == 0,
        "the same e-mail asserted by another provider is not merged into the existing account",
    )
}

async fn saml_federation(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    let partner = SamlPartner::new(fx)?;
    let broker = FederationBroker::new(fx.app.clone(), hasher(fx)?)
        .with_saml_signature_verifier(partner.verifier(fx)?);
    let tenant = partner_tenant(fx, "EU").await?;
    let enabled = idp(fx, tenant, "saml2", false, partner.config(true)?).await?;
    let disabled = idp(fx, tenant, "saml2", false, partner.config(false)?).await?;
    let login = async |broker: &FederationBroker, fed_id: &str, response: String| {
        broker
            .login_saml(
                ECOSYSTEM,
                tenant,
                fed_id,
                &response,
                SAML_REQUEST_ID,
                OffsetDateTime::now_utc(),
            )
            .await
    };
    let name_id = unique("emp");
    let email = format!("{name_id}@partner.example");
    let response = |prolog: &str| partner.response(prolog, "_assertion", &name_id, &email);

    probe.ensure(
        login(&broker, &disabled, response("")?).await.is_err()
            && identities(fx, &name_id).await? == 0,
        "SAML is refused for a provider that did not opt in to it",
    )?;
    let mut xxe = true;
    for prolog in [
        r#"<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>"#,
        r#"<!DOCTYPE r SYSTEM "https://attacker.example/x.dtd">"#,
    ] {
        xxe &= matches!(
            login(&broker, &enabled, response(prolog)?).await,
            Err(Error::SamlXxeRejected)
        );
    }
    probe.ensure(
        xxe,
        "a SAML response with a DOCTYPE or an external entity is refused",
    )?;

    let admin = unique("admin");
    let admin_email = format!("{admin}@partner.example");
    let forged = SamlPartner::new(fx)?.response("", "_assertion", &admin, &admin_email)?;
    let tampered = response("")?.replace(&name_id, &admin);
    let unsigned = SamlPartner::around(
        "",
        &SamlPartner::assertion("_assertion", &admin, &admin_email)?,
    );
    let mut unverified = true;
    for refused in [forged, tampered, unsigned] {
        unverified &= matches!(
            login(&broker, &enabled, refused).await,
            Err(Error::SamlSignatureUnverified)
        );
    }
    let portless = FederationBroker::new(fx.app.clone(), hasher(fx)?);
    unverified &= matches!(
        login(&portless, &enabled, response("")?).await,
        Err(Error::SamlSignatureUnverified)
    );
    probe.ensure(
        unverified,
        "an assertion that is unsigned, altered, signed by another key, or unverifiable is refused",
    )?;
    let genuine = partner.sign(
        &SamlPartner::assertion("_assertion", &name_id, &email)?,
        "_assertion",
    )?;
    let evil = SamlPartner::assertion("_evil", &admin, &admin_email)?;
    let mut wrapped = true;
    for body in [format!("{evil}{genuine}"), format!("{genuine}{evil}")] {
        wrapped &= matches!(
            login(&broker, &enabled, SamlPartner::around("", &body)).await,
            Err(Error::SamlMalformed(_))
        );
    }
    probe.ensure(
        wrapped && identities(fx, &admin).await? == 0,
        "signature wrapping is refused: one assertion, and it is the signed one",
    )?;

    let first = login(&broker, &enabled, response("")?).await;
    let replay = login(&broker, &enabled, response("")?).await;
    let fresh = partner.response("", "_assertion-2", &name_id, &email)?;
    let second = login(&broker, &enabled, fresh).await;
    let first = first.step("a signed assertion of the pinned key signs the employee in")?;
    probe.ensure(
        first.newly_provisioned && second.is_ok_and(|again| again.sub == first.sub),
        "a signed assertion of the pinned key signs the employee in",
    )?;
    probe.ensure(
        matches!(replay, Err(Error::SamlReplay)),
        "the same assertion is accepted once",
    )
}

async fn consent_and_pairwise(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    let consent = ConsentService::new(fx.app.clone());
    let sub = fx.subject(ECOSYSTEM).await?;
    let (client_a, sector_a) = third_party(fx, &["openid", "profile"]).await?;
    let (client_b, sector_b) = third_party(fx, &["openid"]).await?;
    let first_party = fx.client(ECOSYSTEM, &["openid", "profile"], &[]).await?;

    // Pairwise subjects.
    let salt = [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat();
    let generator = PairwiseSubGenerator::new(
        RealmId::new(ECOSYSTEM).step("a realm id is valid")?,
        &SecretBytes::new(salt),
    )
    .step("the pairwise generator is configured")?;
    let pairwise = |sector: &str| {
        generator
            .pairwise_sub(sector, sub)
            .step("a pairwise sub is derived")
    };
    let (for_a, for_b) = (pairwise(&sector_a)?, pairwise(&sector_b)?);
    probe.ensure(
        for_a != for_b
            && for_a == pairwise(&sector_a)?
            && [&for_a, &for_b].iter().all(|value| {
                !value.contains(&sub.to_string()) && !value.contains(&sub.simple().to_string())
            }),
        "two third-party clients see different, stable subjects that do not reveal the internal one",
    )?;

    // Consent.
    let wanted = scopes(&["openid", "profile"])?;
    let missing = consent
        .require_consent(ECOSYSTEM, sub, &client_a, &wanted)
        .await;
    probe.ensure(
        matches!(missing, Err(Error::ConsentRequired { .. }))
            && consent
                .require_consent(ECOSYSTEM, sub, &first_party.id, &wanted)
                .await
                .is_ok(),
        "a third-party client gets no scope without consent; a first-party client needs none",
    )?;
    let openid = scopes(&["openid"])?;
    let kr = country(fx, "KR")?;
    for (client, granted) in [(&client_a, &wanted), (&client_b, &openid)] {
        consent
            .grant(&principal(fx, sub)?, 1, client, granted, &kr, "v1")
            .await
            .step("the subject grants consent")?;
    }
    let someone_else = fx.subject(ECOSYSTEM).await?;
    let mut impostor = principal(fx, someone_else)?;
    impostor.sub = sub;
    impostor.imp_ro = true;
    probe.ensure(
        consent
            .require_consent(ECOSYSTEM, sub, &client_a, &wanted)
            .await
            .is_ok()
            && consent
                .grant(&impostor, 1, &client_a, &wanted, &kr, "v1")
                .await
                .is_err(),
        "consent is granted by the subject itself, and then covers the scopes it names",
    )?;
    let families = [
        refresh_family(fx, sub, &client_a).await?,
        refresh_family(fx, sub, &client_a).await?,
    ];
    let kept = refresh_family(fx, sub, &client_b).await?;
    let revocation = consent
        .revoke(&principal(fx, sub)?, 1, &client_a)
        .await
        .step("the subject withdraws consent")?;
    let mut cut_off = revocation.refresh_families_revoked == 2;
    for family in families {
        cut_off &= family_revoked_for(fx, family, "consent_revoked").await?;
    }
    probe.ensure(
        cut_off
            && matches!(
                consent
                    .require_consent(ECOSYSTEM, sub, &client_a, &openid)
                    .await,
                Err(Error::ConsentRequired { .. })
            ),
        "withdrawing consent revokes that client's refresh token families at once",
    )?;
    probe.ensure(
        !family_revoked_for(fx, kept, "consent_revoked").await?
            && consent
                .require_consent(ECOSYSTEM, sub, &client_b, &openid)
                .await
                .is_ok(),
        "the consent and the tokens of another client are untouched",
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
async fn scim_deprovisioning(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    const CHECK: &str = "the SCIM endpoint answers";
    let partner = OidcPartner::new(fx)?;
    let router = sso_federation::router(sso_federation::AppState {
        scim: ScimService::new(fx.realm_admin.clone()),
    });
    let token = format!(
        "scim_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let mut config = partner.config(&["partner.example"])?;
    config["scim_token_sha256"] = json!(scim_token_sha256_hex(&SecretBytes::from_slice(
        token.as_bytes()
    )));
    config["scim_token_expires_at"] = json!(
        (OffsetDateTime::now_utc() + time::Duration::days(1))
            .format(&Rfc3339)
            .step("a timestamp is formatted")?
    );
    let tenant = partner_tenant(fx, "KR").await?;
    idp(fx, tenant, "oidc", true, config).await?;
    let other_tenant = partner_tenant(fx, "KR").await?;

    let app = fx.client(ECOSYSTEM, &["openid"], &[]).await?;
    let (user, bystander) = (fx.subject(ECOSYSTEM).await?, fx.subject(ECOSYSTEM).await?);
    for member in [user, bystander] {
        membership(fx, tenant, member).await?;
    }
    let tokens = fx.sign_in(ECOSYSTEM, &app, user, "openid").await?;
    let access = text(&tokens, "access_token")?;
    let bystander_tokens = fx.sign_in(ECOSYSTEM, &app, bystander, "openid").await?;

    let deactivate = async |tenant: Uuid, bearer: Option<&str>| -> Result<StatusCode, Failed> {
        let mut request = Request::builder()
            .method(Method::PATCH)
            .uri(format!(
                "/realms/{ECOSYSTEM}/tenants/{tenant}/scim/v2/Users/{user}"
            ))
            .header("content-type", "application/json");
        if let Some(bearer) = bearer {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        let patch = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "active", "value": false }],
        });
        let request = request.body(Body::from(patch.to_string())).step(CHECK)?;
        let response = router.clone().oneshot(request).await.step(CHECK)?;
        let status = response.status();
        to_bytes(response.into_body(), 1 << 20).await.step(CHECK)?;
        Ok(status)
    };

    let without = deactivate(tenant, None).await?;
    let wrong = deactivate(tenant, Some("scim_not-the-token")).await?;
    let elsewhere = deactivate(other_tenant, Some(&token)).await?;
    probe.ensure(
        without == StatusCode::UNAUTHORIZED
            && wrong == StatusCode::FORBIDDEN
            && elsewhere == StatusCode::FORBIDDEN
            && fx.is_live(ECOSYSTEM, &app.audience, access).await,
        "SCIM needs the tenant's own bearer token: none, a wrong one or another tenant's changes nothing",
    )?;

    let status = deactivate(tenant, Some(&token)).await?;
    let (state, version): (String, i64) =
        sqlx::query_as("SELECT status, session_version FROM subjects WHERE sub = $1")
            .bind(user)
            .fetch_one(&fx.owner)
            .await
            .step("the subject is read")?;
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tenant_memberships WHERE sub = $1 AND revoked_at IS NULL",
    )
    .bind(user)
    .fetch_one(&fx.owner)
    .await
    .step("the memberships are read")?;
    probe.ensure(
        status == StatusCode::OK && live == 0 && (state.as_str(), version) == ("suspended", 2),
        "SCIM deactivation ends the user's memberships and sessions in one step",
    )?;
    let refreshed = fx
        .token(
            ECOSYSTEM,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", app.id.as_str()),
                ("refresh_token", text(&tokens, "refresh_token")?),
            ],
        )
        .await?;
    probe.ensure(
        !fx.is_live(ECOSYSTEM, &app.audience, access).await && refreshed.0 != StatusCode::OK,
        "the deprovisioned user's access and refresh tokens stop working at once",
    )?;
    probe.ensure(
        fx.is_live(
            ECOSYSTEM,
            &app.audience,
            text(&bystander_tokens, "access_token")?,
        )
        .await,
        "nobody else in the tenant is touched",
    )
}

pub(super) async fn req_10(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    oidc_federation(fx, probe).await?;
    saml_federation(fx, probe).await?;
    consent_and_pairwise(fx, probe).await?;
    scim_deprovisioning(fx, probe).await
}

fn region_policy(regions: &[&str], countries: &[&str], cross_region_access: &str) -> Value {
    json!({
        "supported_regions": regions,
        "allowed_countries": countries,
        "cross_region_access": cross_region_access,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
async fn regional_policy(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    const CHECK: &str = "the regional policy is evaluated";
    let service = RegionalComplianceService::new(fx.app.clone());
    let kr_only = RegionalPolicy::from_stored(
        &region_policy(&["KR", "US"], &["KR"], "deny"),
        &json!({ "KR": { "min_age": 14 }, "US": { "min_age": 13, "terms_version": "us-3" } }),
    )
    .step("a stored regional policy is read")?;

    let traveller = subject_in(fx, "KR", "KR").await?;
    let mut anywhere = true;
    for ip in ["DE", "US", "JP", "KR"] {
        let decision = service
            .evaluate(
                ECOSYSTEM,
                traveller,
                None,
                &kr_only,
                None,
                Some(&country(fx, ip)?),
            )
            .await
            .step(CHECK)?;
        anywhere &= decision == RegionDecision::Allow;
    }
    probe.ensure(
        anywhere,
        "a subject is judged by its home region and declared country, wherever its IP address is",
    )?;
    let foreigner = subject_in(fx, "US", "US").await?;
    let decision = service
        .evaluate(
            ECOSYSTEM,
            foreigner,
            None,
            &kr_only,
            None,
            Some(&country(fx, "KR")?),
        )
        .await
        .step(CHECK)?;
    probe.ensure(
        decision == RegionDecision::Deny(RegionDenial::CountryNotAllowed),
        "a subject of a country the app did not opt in to is denied, even from an allowed address",
    )?;
    let unserved = subject_in(fx, "JP", "JP").await?;
    let decision = service
        .evaluate(ECOSYSTEM, unserved, None, &kr_only, None, None)
        .await
        .step(CHECK)?;
    probe.ensure(
        matches!(decision, RegionDecision::Deny(_)),
        "a home region the app does not serve is denied: regions are opt-in",
    )?;
    probe.ensure(
        RegionalPolicy::from_stored(&json!({}), &json!({})).is_err()
            && RegionalPolicy::from_stored(
                &region_policy(&["KR"], &["KR"], "allow_everything"),
                &json!({ "KR": { "min_age": 14 } }),
            )
            .is_err(),
        "an incomplete or unknown stored policy is an error, never an allow",
    )?;

    // The minimum age of a region, at sign-up.
    let age_required = RegionDecision::Deny(RegionDenial::VerificationRequired {
        claim: VerificationClaimKind::AgeVerified,
    });
    let unproven = service
        .evaluate(
            ECOSYSTEM,
            traveller,
            None,
            &kr_only,
            Some(SIGNUP_ACTION),
            None,
        )
        .await
        .step(CHECK)?;
    let today = (OffsetDateTime::now_utc() - Duration::hours(12)).date();
    // 29 February has no anniversary in a common year; the day before is older still.
    let fourteenth_birthday = today
        .replace_year(today.year() - 14)
        .or_else(|_| (today - Duration::days(1)).replace_year(today.year() - 14))
        .step("a date of birth fourteen years back exists")?;
    let a_day_short = fourteenth_birthday + Duration::days(1);
    let mut by_birth_date = Vec::new();
    for born in [None, Some(fourteenth_birthday), Some(a_day_short)] {
        by_birth_date.push(
            service
                .evaluate_signup(ECOSYSTEM, traveller, None, &kr_only, born, None)
                .await
                .step(CHECK)?,
        );
    }
    probe.ensure(
        unproven == age_required
            && by_birth_date
                == [
                    age_required,
                    RegionDecision::Allow,
                    RegionDecision::Deny(RegionDenial::BelowMinimumAge { min_age: 14 }),
                ],
        "a sign-up needs evidence of the region's minimum age: none is a denial, the birthday itself passes, a day short does not",
    )?;

    // Terms a region requires.
    let gdpr = RegionalPolicy::from_stored(
        &region_policy(&["KR", "EU"], &["KR", "DE"], "require_transfer_consent"),
        &json!({ "KR": { "min_age": 14 }, "EU": { "min_age": 16, "gdpr_terms_version": "2026-01" } }),
    )
    .step("a stored regional policy is read")?;
    let european = subject_in(fx, "EU", "DE").await?;
    let evaluate = async || {
        service
            .evaluate(ECOSYSTEM, european, None, &gdpr, None, None)
            .await
            .step(CHECK)
    };
    let not_accepted = RegionDecision::Deny(RegionDenial::TermsNotAccepted {
        required_version: "2026-01".into(),
    });
    let before = evaluate().await?;
    let mut after_old = None;
    for version in ["2025-06", "2026-01"] {
        sqlx::query(
            "INSERT INTO consent_records \
                 (consent_id, realm_id, sub, country_code, consent_kind, version) \
             VALUES ($1, $2, $3, 'DE', 'terms', $4)",
        )
        .bind(Uuid::now_v7())
        .bind(ECOSYSTEM)
        .bind(european)
        .bind(version)
        .execute(&fx.owner)
        .await
        .step("accepted terms are recorded")?;
        if after_old.is_none() {
            after_old = Some(evaluate().await?);
        }
    }
    probe.ensure(
        before == not_accepted
            && after_old == Some(not_accepted)
            && evaluate().await? == RegionDecision::Allow,
        "an EU subject must have accepted the current GDPR terms; an older version does not count",
    )
}

async fn sms_limits(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    sqlx::query("UPDATE realms SET sms_daily_cap = 5 WHERE realm_id = $1")
        .bind(ECOSYSTEM)
        .execute(&fx.owner)
        .await
        .step("a daily SMS cap is declared")?;
    let limits = SmsLimits {
        phone_per_minute: 2,
        phone_per_hour: 1000,
        ip_per_hour: 1000,
        ..SmsLimits::default()
    };
    let limiter = SmsRateLimiter::new(fx.app.clone(), hasher(fx)?, limits);
    let kr = country(fx, "KR")?;
    let send = async |realm: &str, enabled: bool, phone: &str, last: u8| {
        let phone = PhoneNumber::new(phone).step("a phone number is valid")?;
        let request = SmsRequest {
            realm,
            sms_otp_enabled: enabled,
            phone: &phone,
            client_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)),
            destination_country: &kr,
        };
        Ok::<_, Failed>(
            limiter
                .authorize_send(request)
                .await
                .map(|permit| permit.sent_today_to_country),
        )
    };
    let refused_by = |result: &Result<i32, Error>, by: SmsLimitScope| matches!(result, Err(Error::SmsRateLimited { scope }) if *scope == by);

    let victim = "+821012345678";
    let first = send(ECOSYSTEM, true, victim, 1).await?;
    let second = send(ECOSYSTEM, true, victim, 2).await?;
    let third = send(ECOSYSTEM, true, victim, 3).await?;
    probe.ensure(
        matches!((first, second), (Ok(1), Ok(2)))
            && refused_by(&third, SmsLimitScope::PhonePerMinute),
        "a phone number is limited per minute, whichever address asks",
    )?;
    let mut counted = Vec::new();
    for (phone, last) in [
        ("+821087654321", 1),
        ("+821055550001", 1),
        ("+821055550002", 1),
    ] {
        counted.push(send(ECOSYSTEM, true, phone, last).await?.ok());
    }
    let over = send(ECOSYSTEM, true, "+821055550003", 9).await?;
    probe.ensure(
        counted == [Some(3), Some(4), Some(5)] && refused_by(&over, SmsLimitScope::RealmDaily),
        "the realm's daily cap stops SMS pumping; refused sends are not counted",
    )?;
    let stored: Vec<(String, i32)> =
        sqlx::query_as("SELECT country_code, sent_count FROM sms_rate_buckets WHERE realm_id = $1")
            .bind(ECOSYSTEM)
            .fetch_all(&fx.owner)
            .await
            .step("the SMS counters are read")?;
    let audit: Vec<Value> = sqlx::query_scalar(
        "SELECT metadata FROM audit_events WHERE event_type = 'sms.rate_limit_exceeded'",
    )
    .fetch_all(&fx.owner)
    .await
    .step("the audit trail is read")?;
    let trace = format!("{stored:?} {audit:?}");
    probe.ensure(
        stored == [("KR".to_owned(), 5)]
            && !audit.is_empty()
            && !["821012345678", "1012345678", "203.0.113"]
                .iter()
                .any(|part| trace.contains(part)),
        "sends are counted per country, refusals are audited, and no number or address is stored",
    )?;
    let disabled = send(ECOSYSTEM, false, "+821055550004", 4).await?;
    let no_cap = send(ADMIN, true, "+821055550005", 5).await?;
    let unknown = send("nowhere", true, "+821055550006", 6).await?;
    probe.ensure(
        matches!(disabled, Err(Error::SmsDisabled))
            && refused_by(&no_cap, SmsLimitScope::RealmDaily)
            && matches!(unknown, Err(Error::RealmNotFound)),
        "SMS is refused where it is not enabled, has no declared cap, or the realm is unknown",
    )
}

async fn impossible_travel(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    const CHECK: &str = "a sign-in location is assessed";
    let service = ImpossibleTravelService::new(fx.app.clone(), ImpossibleTravelDetector::default());
    let sub = fx.subject(ECOSYSTEM).await?;
    let now = OffsetDateTime::now_utc();
    // Coordinates stated by the check, where a deployment derives them from the connection.
    fx.doubles.stand_in(Double::Geolocation, ());
    let seoul = LoginLocation::new(37.5665, 126.9780, now, None).step(CHECK)?;
    let frankfurt = |hours: i64| {
        LoginLocation::new(50.1109, 8.6821, now + time::Duration::hours(hours), None).step(CHECK)
    };
    let de = country(fx, "DE")?;
    let plausible = service
        .assess_and_record(ECOSYSTEM, sub, &seoul, &frankfurt(12)?, Some(&de))
        .await
        .step(CHECK)?;
    probe.ensure(
        plausible == TravelDecision::Allow,
        "a sign-in from another continent half a day later is ordinary travel",
    )?;
    let decision = service
        .assess_and_record(ECOSYSTEM, sub, &seoul, &frankfurt(1)?, Some(&de))
        .await
        .step(CHECK)?;
    let (status, version): (String, i64) =
        sqlx::query_as("SELECT status, session_version FROM subjects WHERE sub = $1")
            .bind(sub)
            .fetch_one(&fx.owner)
            .await
            .step("the subject is read")?;
    probe.ensure(
        matches!(decision, TravelDecision::RequireStepUpMfa { .. })
            && (status.as_str(), version) == ("active", 1),
        "impossible travel asks for step-up MFA; it does not block the account",
    )?;
    let audit: Vec<Value> = sqlx::query_scalar(
        "SELECT metadata FROM audit_events \
         WHERE event_type = 'login.impossible_travel' AND subject_sub = $1",
    )
    .bind(sub)
    .fetch_all(&fx.owner)
    .await
    .step("the audit trail is read")?;
    let metadata = audit.first().map(Value::to_string).unwrap_or_default();
    probe.ensure(
        audit.len() == 1
            && audit[0]["decision"] == "require_step_up_mfa"
            && !["37.5", "126.9", "50.1", "8.68"]
                .iter()
                .any(|part| metadata.contains(part)),
        "the step-up is audited without the coordinates",
    )
}

pub(super) async fn req_11(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    regional_policy(fx, probe).await?;
    sms_limits(fx, probe).await?;
    impossible_travel(fx, probe).await
}
