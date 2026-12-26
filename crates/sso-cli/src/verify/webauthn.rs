//! `REQ-05`: passkeys with user verification, the recovery cooldown, no self-recovery for
//! administrators, and erasure that shreds the PII key while the legal hold vault stays.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sso_crypto::hash::sha256;
use sso_crypto::{CryptoError, MasterKek, PiiBinding, PiiCiphertext, PiiKeyRecord, SecretBytes};
use sso_domain::{Audience, AuthMethod, Principal, RealmId};
use sso_webauthn::{
    AppState, Caller, CooldownGuard, ErasureService, Error, RECOVERY_CODE_COUNT, ReEnrollmentKey,
    RecoveryService, WebAuthnConfig, WebAuthnService,
};
use time::OffsetDateTime;
use tower::ServiceExt as _;
use uuid::Uuid;

use super::doubles::Double;
use super::fixture::{ADMIN, ECOSYSTEM, Fixture, text};
use super::{Failed, Probe, Step};
use crate::db;
use crate::serve::observe::{PoolRole, assert_legal_hold_vault_isolated, assert_pool_role};

const RP_ID: &str = "auth.verify.invalid";
const ORIGIN: &str = "https://auth.verify.invalid";
const USER_PRESENT: u8 = 0x01;
const UV: u8 = USER_PRESENT | 0x04;
const ATTESTED_CREDENTIAL_DATA: u8 = 0x40;
const INSUFFICIENT_PRIVILEGE: &str = "42501";

/// A software authenticator: a P-256 key that answers WebAuthn ceremonies with the flags it
/// is told to report.
struct SoftPasskey {
    key: EcdsaKeyPair,
    credential_id: [u8; 32],
    /// `user.id` of the registration it answered, which it reports when signing in.
    user_handle: OnceLock<Value>,
}

impl SoftPasskey {
    fn new(fx: &Fixture) -> Result<Self, Failed> {
        fx.doubles.stand_in(Double::SoftPasskey, ());
        let mut credential_id = [0_u8; 32];
        credential_id[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        credential_id[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        Ok(Self {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
                .step("an authenticator key is generated")?,
            credential_id,
            user_handle: OnceLock::new(),
        })
    }

    fn id(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.credential_id)
    }

    fn client_data(kind: &str, options: &Value) -> Vec<u8> {
        json!({
            "type": kind,
            "challenge": options["challenge"],
            "origin": ORIGIN,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    fn authenticator_data(flags: u8, counter: u32) -> Vec<u8> {
        let mut data = sha256(RP_ID.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&counter.to_be_bytes());
        data
    }

    /// The credential for creation `options`, with "none" attestation.
    fn attestation(&self, options: &Value, flags: u8) -> Value {
        let _ = self.user_handle.set(options["user"]["id"].clone());
        let public_key = self.key.public_key().as_ref(); // 0x04 || x || y
        let mut cose_key = vec![0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose_key.extend_from_slice(&public_key[1..33]);
        cose_key.extend_from_slice(&[0x22, 0x58, 0x20]);
        cose_key.extend_from_slice(&public_key[33..65]);

        let mut auth_data = Self::authenticator_data(flags | ATTESTED_CREDENTIAL_DATA, 0);
        auth_data.extend_from_slice(&[0_u8; 16]); // AAGUID
        auth_data.extend_from_slice(&32_u16.to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&cose_key);

        // CBOR {"fmt": "none", "attStmt": {}, "authData": bytes}; the data is 164 bytes.
        let mut attestation_object = vec![0xA3, 0x63];
        attestation_object.extend_from_slice(b"fmt");
        attestation_object.push(0x64);
        attestation_object.extend_from_slice(b"none");
        attestation_object.push(0x67);
        attestation_object.extend_from_slice(b"attStmt");
        attestation_object.push(0xA0);
        attestation_object.push(0x68);
        attestation_object.extend_from_slice(b"authData");
        attestation_object.extend_from_slice(&[0x58, 164]);
        attestation_object.extend_from_slice(&auth_data);

        json!({
            "id": self.id(),
            "rawId": self.id(),
            "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(attestation_object),
                "clientDataJSON":
                    URL_SAFE_NO_PAD.encode(Self::client_data("webauthn.create", options)),
                "transports": ["internal", "hybrid"],
            },
            "extensions": {},
        })
    }

    /// The credential for request `options`.
    fn assertion(&self, options: &Value, flags: u8) -> Result<Value, Failed> {
        let client_data = Self::client_data("webauthn.get", options);
        let auth_data = Self::authenticator_data(flags, 0);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&sha256(&client_data));
        let signature = self
            .key
            .sign(&SystemRandom::new(), &signed)
            .step("an assertion is signed")?;
        Ok(json!({
            "id": self.id(),
            "rawId": self.id(),
            "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
                "userHandle": self.user_handle.get(),
            },
            "extensions": {},
        }))
    }
}

/// The passkey and recovery routes, served as the request-handling role.
struct Passkeys<'a> {
    fx: &'a Fixture,
    router: Router,
    cooldown: CooldownGuard,
}

impl<'a> Passkeys<'a> {
    fn new(fx: &'a Fixture) -> Result<Self, Failed> {
        const CHECK: &str = "the passkey service is configured";
        let config = WebAuthnConfig {
            rp_id: RP_ID.into(),
            rp_origin: ORIGIN.into(),
            rp_name: "rustsso verify".into(),
        };
        // The re-enrollment key of a deployment comes from its key files.
        let secret = fx.doubles.stand_in(
            Double::DeploymentKeys,
            SecretBytes::new([Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat()),
        );
        let key = ReEnrollmentKey::new(&secret).step(CHECK)?;
        let recovery =
            RecoveryService::new(fx.app.clone(), fx.realm_admin.clone(), 24, key.clone())
                .step(CHECK)?;
        let state = AppState {
            webauthn: WebAuthnService::new(fx.app.clone(), &config, key).step(CHECK)?,
            recovery,
            erasure: ErasureService::new(fx.app.clone()),
        };
        Ok(Self {
            fx,
            router: sso_webauthn::router(state),
            cooldown: CooldownGuard::new(fx.app.clone()),
        })
    }

    /// Sends `body` to `path` of `realm`, signed in as `sub` on its current session version
    /// if one is given.
    async fn call(
        &self,
        method: Method,
        realm: &str,
        path: &str,
        signed_in: Option<Uuid>,
        body: Value,
    ) -> Result<(StatusCode, Value), Failed> {
        const CHECK: &str = "the passkey service answers";
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/realms/{realm}/{path}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .step(CHECK)?;
        if let Some(sub) = signed_in {
            let caller = Caller {
                principal: Principal {
                    sub,
                    act: None,
                    realm: RealmId::new(realm).step(CHECK)?,
                    tenant_id: None,
                    aud: Audience::new("api:sso").step(CHECK)?,
                    scopes: BTreeSet::new(),
                    auth_method: AuthMethod::Passkey,
                    imp_ro: false,
                },
                session_version: self.fx.session_version(sub).await?,
            };
            let doubles = &self.fx.doubles;
            doubles.as_host(Double::PasskeyCaller, &mut request, caller);
        }
        let response = self.router.clone().oneshot(request).await.step(CHECK)?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.step(CHECK)?;
        Ok((
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        ))
    }

    async fn post(
        &self,
        realm: &str,
        path: &str,
        signed_in: Option<Uuid>,
        body: Value,
    ) -> Result<(StatusCode, Value), Failed> {
        self.call(Method::POST, realm, path, signed_in, body).await
    }

    /// A whole registration of `passkey` for `sub`, the authenticator reporting `flags`.
    async fn register(
        &self,
        realm: &str,
        sub: Uuid,
        passkey: &SoftPasskey,
        flags: u8,
    ) -> Result<(StatusCode, Value, Value), Failed> {
        let body = json!({ "user_name": "claire", "display_name": "Claire" });
        let (status, started) = self
            .post(realm, "webauthn/register/start", Some(sub), body)
            .await?;
        if status != StatusCode::OK {
            return Ok((status, started, Value::Null));
        }
        let options = started["options"]["publicKey"].clone();
        let body = json!({
            "challenge_id": started["challenge_id"],
            "credential": passkey.attestation(&options, flags),
            "device_label": "verify key",
        });
        let (status, finished) = self
            .post(realm, "webauthn/register/finish", Some(sub), body)
            .await?;
        Ok((status, finished, options))
    }

    async fn registered(&self, realm: &str, sub: Uuid) -> Result<SoftPasskey, Failed> {
        let passkey = SoftPasskey::new(self.fx)?;
        let (status, ..) = self.register(realm, sub, &passkey, UV).await?;
        if status != StatusCode::CREATED {
            return Err(Failed("a passkey is registered"));
        }
        Ok(passkey)
    }

    /// A whole sign-in with `passkey`, the authenticator reporting `flags`.
    async fn login(
        &self,
        realm: &str,
        passkey: &SoftPasskey,
        flags: u8,
    ) -> Result<(StatusCode, Value, Value), Failed> {
        let (_, started) = self
            .post(realm, "webauthn/login/start", None, json!({}))
            .await?;
        let options = started["options"]["publicKey"].clone();
        let body = json!({
            "challenge_id": started["challenge_id"],
            "credential": passkey.assertion(&options, flags)?,
        });
        let (status, outcome) = self
            .post(realm, "webauthn/login/finish", None, body)
            .await?;
        Ok((status, outcome, options))
    }
}

fn is(answer: &(StatusCode, Value), status: StatusCode, error: &str) -> bool {
    answer.0 == status && answer.1["error"] == error
}

/// Stores a PII record of `sub` under a key of its own, wrapped by `kek`.
async fn seed_pii(fx: &Fixture, kek: &MasterKek, sub: Uuid) -> Result<(), Failed> {
    const CHECK: &str = "a PII record is stored";
    let binding = PiiBinding::new(ECOSYSTEM, sub).step(CHECK)?;
    let key = PiiKeyRecord::generate(kek, &binding).step(CHECK)?;
    let sealed = key
        .encrypt(
            kek,
            &binding,
            br#"{"name":"Claire","phone":"+82-10-0000-0000"}"#,
        )
        .step(CHECK)?;
    sqlx::query("INSERT INTO pii_encryption_keys (sub, realm_id, wrapped_dek) VALUES ($1, $2, $3)")
        .bind(sub)
        .bind(ECOSYSTEM)
        .bind(key.wrapped_dek())
        .execute(&fx.owner)
        .await
        .step(CHECK)?;
    sqlx::query(
        "INSERT INTO pii_vault (sub, realm_id, encrypted_payload, nonce) VALUES ($1, $2, $3, $4)",
    )
    .bind(sub)
    .bind(ECOSYSTEM)
    .bind(&sealed.encrypted_payload)
    .bind(sealed.nonce.as_slice())
    .execute(&fx.owner)
    .await
    .step(CHECK)?;
    Ok(())
}

/// Reads the key and ciphertext rows of `sub` back and decrypts them.
async fn decrypt_pii(
    fx: &Fixture,
    kek: &MasterKek,
    sub: Uuid,
) -> Result<Result<(), CryptoError>, Failed> {
    const CHECK: &str = "the PII rows are read";
    let (wrapped_dek, shredded_at, encrypted_payload, nonce): (
        Vec<u8>,
        Option<OffsetDateTime>,
        Vec<u8>,
        Vec<u8>,
    ) = sqlx::query_as(
        "SELECT k.wrapped_dek, k.shredded_at, v.encrypted_payload, v.nonce \
         FROM pii_encryption_keys k JOIN pii_vault v ON v.sub = k.sub WHERE k.sub = $1",
    )
    .bind(sub)
    .fetch_one(&fx.owner)
    .await
    .step(CHECK)?;
    let ciphertext = PiiCiphertext {
        nonce: nonce.try_into().step(CHECK)?,
        encrypted_payload,
    };
    let binding = PiiBinding::new(ECOSYSTEM, sub).step(CHECK)?;
    Ok(PiiKeyRecord::from_stored(wrapped_dek, shredded_at)
        .decrypt(kek, &binding, &ciphertext)
        .map(|_| ()))
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
pub(super) async fn req_05(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    let passkeys = Passkeys::new(fx)?;

    // User verification, in both realms.
    let mut registered_with_uv = true;
    let mut refused_without_uv = true;
    for realm in [ADMIN, ECOSYSTEM] {
        let sub = fx.subject(realm).await?;
        let presence_only = SoftPasskey::new(fx)?;
        let (status, body, _) = passkeys
            .register(realm, sub, &presence_only, USER_PRESENT)
            .await?;
        refused_without_uv &= is(
            &(status, body),
            StatusCode::UNAUTHORIZED,
            "user_verification_required",
        );

        let passkey = SoftPasskey::new(fx)?;
        let (status, _, options) = passkeys.register(realm, sub, &passkey, UV).await?;
        registered_with_uv &= status == StatusCode::CREATED
            && options["authenticatorSelection"]["userVerification"] == "required"
            && options["authenticatorSelection"]["residentKey"] == "required";
        let (status, outcome, options) = passkeys.login(realm, &passkey, UV).await?;
        registered_with_uv &= status == StatusCode::OK
            && options["userVerification"] == "required"
            && outcome["sub"] == json!(sub)
            && outcome["amr"] == json!(["hwk", "uv"]);
        let (status, body, _) = passkeys.login(realm, &passkey, USER_PRESENT).await?;
        refused_without_uv &= is(
            &(status, body),
            StatusCode::UNAUTHORIZED,
            "user_verification_required",
        );
    }
    probe.ensure(
        registered_with_uv,
        "a discoverable passkey registers and signs in with user verification required",
    )?;
    probe.ensure(
        refused_without_uv,
        "registration and sign-in without user verification are refused",
    )?;
    let stranger = SoftPasskey::new(fx)?;
    let _ = stranger
        .user_handle
        .set(json!(URL_SAFE_NO_PAD.encode(Uuid::now_v7().as_bytes())));
    let (status, ..) = passkeys.login(ECOSYSTEM, &stranger, UV).await?;
    probe.ensure(
        status == StatusCode::UNAUTHORIZED,
        "an authenticator that was never registered does not sign in",
    )?;

    // Recovery, then the cooldown.
    let sub = fx.subject(ECOSYSTEM).await?;
    let lost = passkeys.registered(ECOSYSTEM, sub).await?;
    let (status, issued) = passkeys
        .post(ECOSYSTEM, "recovery/codes", Some(sub), Value::Null)
        .await?;
    let codes = issued["recovery_codes"]
        .as_array()
        .step("recovery codes are issued")?;
    probe.ensure(
        status == StatusCode::CREATED && codes.len() == RECOVERY_CODE_COUNT,
        "a signed-in ecosystem subject is issued one-time recovery codes",
    )?;
    probe.ensure(
        passkeys
            .cooldown
            .assert_not_in_cooldown(ECOSYSTEM, sub, "payout:execute")
            .await
            .is_ok(),
        "nothing is locked before a recovery",
    )?;
    let recover = |code: &Value| {
        let body = json!({ "sub": sub, "recovery_code": code });
        passkeys.post(ECOSYSTEM, "recovery/complete", None, body)
    };
    let (status, receipt) = recover(&codes[0]).await?;
    let locked_until = receipt["locked_until"]
        .as_i64()
        .step("the recovery reports its cooldown")?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    probe.ensure(
        status == StatusCode::OK && (now + 23 * 3600..=now + 72 * 3600).contains(&locked_until),
        "a recovery code recovers the account and starts a cooldown of 24 to 72 hours",
    )?;
    let (reused, _) = recover(&codes[0]).await?;
    probe.ensure(reused != StatusCode::OK, "a recovery code is accepted once")?;
    let (status, ..) = passkeys.login(ECOSYSTEM, &lost, UV).await?;
    probe.ensure(
        status == StatusCode::UNAUTHORIZED && fx.session_version(sub).await? == 2,
        "the recovery removes the old passkeys and ends every session",
    )?;
    let mut locked = true;
    for action in ["payout:execute", "key:rotate"] {
        let guarded = passkeys
            .cooldown
            .assert_not_in_cooldown(ECOSYSTEM, sub, action)
            .await;
        locked &= matches!(guarded, Err(Error::InCooldown { .. }));
    }
    probe.ensure(
        locked,
        "during the cooldown payout and key changes are refused",
    )?;
    let replacement = passkeys.registered(ECOSYSTEM, sub).await?;
    let (status, body, _) = passkeys
        .register(ECOSYSTEM, sub, &SoftPasskey::new(fx)?, UV)
        .await?;
    let second = is(&(status, body), StatusCode::FORBIDDEN, "recovery_cooldown");
    let delete = passkeys
        .call(
            Method::DELETE,
            ECOSYSTEM,
            &format!("webauthn/credentials/{}", replacement.id()),
            Some(sub),
            Value::Null,
        )
        .await?;
    let codes_again = passkeys
        .post(ECOSYSTEM, "recovery/codes", Some(sub), Value::Null)
        .await?;
    let erase = passkeys
        .post(ECOSYSTEM, "subjects/me/erase", Some(sub), Value::Null)
        .await?;
    probe.ensure(
        second
            && [&delete, &codes_again, &erase]
                .iter()
                .all(|answer| is(answer, StatusCode::FORBIDDEN, "recovery_cooldown")),
        "during the cooldown one passkey can be enrolled; a second, a deletion, new codes and erasure get 403",
    )?;
    let (status, ..) = passkeys.login(ECOSYSTEM, &replacement, UV).await?;
    probe.ensure(status == StatusCode::OK, "the re-enrolled passkey signs in")?;

    // Administrators do not recover themselves.
    let admin = fx.subject(ADMIN).await?;
    let start = passkeys
        .post(ADMIN, "recovery/start", None, json!({ "sub": admin }))
        .await?;
    let issue = passkeys
        .post(ADMIN, "recovery/codes", Some(admin), Value::Null)
        .await?;
    sqlx::query(
        "INSERT INTO recovery_codes (code_id, realm_id, sub, code_hash) VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::now_v7())
    .bind(ADMIN)
    .bind(admin)
    .bind(sha256(b"aaaaabbbbbcccccddddd").as_slice())
    .execute(&fx.owner)
    .await
    .step("a recovery code row is planted")?;
    let complete = passkeys
        .post(
            ADMIN,
            "recovery/complete",
            None,
            json!({ "sub": admin, "recovery_code": "aaaaa-bbbbb-ccccc-ddddd" }),
        )
        .await?;
    probe.ensure(
        [&start, &issue, &complete].iter().all(|answer| {
            is(
                answer,
                StatusCode::FORBIDDEN,
                "admin_self_recovery_forbidden",
            )
        }),
        "self-recovery in the admin realm is refused at every step, even with a code on file",
    )?;
    let unused: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM recovery_codes WHERE sub = $1 AND used_at IS NULL) \
              - (SELECT count(*) FROM recovery_cooldowns WHERE sub = $1)",
    )
    .bind(admin)
    .fetch_one(&fx.owner)
    .await
    .step("the recovery rows are read")?;
    probe.ensure(
        unused == 1,
        "the refused admin recovery consumed nothing and started no cooldown",
    )?;

    erasure(fx, &passkeys, probe).await
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
async fn erasure(fx: &Fixture, passkeys: &Passkeys<'_>, probe: &mut Probe) -> Result<(), Failed> {
    const HOLD: &str = "a legal hold record is stored";
    let kek = fx.doubles.stand_in(
        Double::MasterKek,
        MasterKek::generate().step("a key-encryption key is generated")?,
    );
    let app = fx.client(ECOSYSTEM, &["openid"], &[]).await?;
    let (sub, bystander) = (fx.subject(ECOSYSTEM).await?, fx.subject(ECOSYSTEM).await?);
    for owner in [sub, bystander] {
        seed_pii(fx, &kek, owner).await?;
    }
    let passkey = passkeys.registered(ECOSYSTEM, sub).await?;
    let tokens = fx.sign_in(ECOSYSTEM, &app, sub, "openid").await?;
    let access = text(&tokens, "access_token")?;
    let hold_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO legal_hold_vault \
             (hold_id, sub, jurisdiction, legal_basis, encrypted_record, retain_until) \
         VALUES ($1, $2, 'KR', 'ecommerce_5y', $3, now() + INTERVAL '5 years')",
    )
    .bind(hold_id)
    .bind(sub)
    .bind(vec![0x5A_u8; 48])
    .execute(&fx.legal_hold)
    .await
    .step(HOLD)?;
    probe.ensure(
        decrypt_pii(fx, &kek, sub).await?.is_ok()
            && fx.is_live(ECOSYSTEM, &app.audience, access).await,
        "before erasure the subject's PII decrypts and its session is live",
    )?;

    let (status, _) = passkeys
        .post(ECOSYSTEM, "subjects/me/erase", None, Value::Null)
        .await?;
    probe.ensure(
        status == StatusCode::UNAUTHORIZED,
        "erasure needs the subject's own session",
    )?;
    let (status, receipt) = passkeys
        .post(ECOSYSTEM, "subjects/me/erase", Some(sub), Value::Null)
        .await?;
    probe.ensure(
        status == StatusCode::OK
            && receipt["pii_key_shredded"] == true
            && receipt["refresh_families_revoked"] == 1
            && receipt["passkeys_removed"] == 1,
        "erasure shreds the PII key, revokes the refresh families and removes the passkeys",
    )?;
    let key_state: (i32, bool) = sqlx::query_as(
        "SELECT octet_length(wrapped_dek), shredded_at IS NOT NULL \
         FROM pii_encryption_keys WHERE sub = $1",
    )
    .bind(sub)
    .fetch_one(&fx.owner)
    .await
    .step("the PII key row is read")?;
    probe.ensure(
        key_state == (0, true)
            && decrypt_pii(fx, &kek, sub).await? == Err(CryptoError::KeyShredded),
        "no key material remains: the stored ciphertext can never be read again",
    )?;
    let (login, ..) = passkeys.login(ECOSYSTEM, &passkey, UV).await?;
    probe.ensure(
        login == StatusCode::UNAUTHORIZED && !fx.is_live(ECOSYSTEM, &app.audience, access).await,
        "the erased subject cannot sign in and its tokens are dead",
    )?;
    probe.ensure(
        decrypt_pii(fx, &kek, bystander).await?.is_ok(),
        "another subject's PII is untouched",
    )?;

    // The legal hold vault is a different store, out of the services' reach.
    let held: Vec<u8> = sqlx::query_scalar(
        "SELECT encrypted_record FROM legal_hold_vault WHERE hold_id = $1 AND sub = $2",
    )
    .bind(hold_id)
    .bind(sub)
    .fetch_one(&fx.legal_hold)
    .await
    .step("the legal hold record is read")?;
    probe.ensure(
        held == vec![0x5A_u8; 48],
        "the legal hold record of the erased subject is kept as it was",
    )?;
    let mut denied = true;
    for statement in [
        "SELECT count(*) FROM legal_hold_vault WHERE sub = $1",
        "UPDATE legal_hold_vault SET retain_until = now() WHERE sub = $1",
        "DELETE FROM legal_hold_vault WHERE sub = $1",
    ] {
        for pool in [&fx.app, &fx.realm_admin] {
            let outcome = sqlx::query(statement).bind(sub).execute(pool).await;
            denied &= outcome.is_err_and(|err| {
                err.as_database_error()
                    .and_then(sqlx::error::DatabaseError::code)
                    .is_some_and(|code| code == INSUFFICIENT_PRIVILEGE)
            });
        }
    }
    probe.ensure(
        denied,
        "neither the request-handling role nor the realm admin role can read, change or delete the vault",
    )?;
    // As a deployment connects: one login role per group role, and nothing else.
    let app = db::connect(fx.serve_app_options.clone(), 1)
        .await
        .step("the login roles of a deployment connect")?;
    let realm_admin = db::connect(fx.serve_admin_options.clone(), 1)
        .await
        .step("the login roles of a deployment connect")?;
    let confined = assert_pool_role(&app, PoolRole::App).await.is_ok()
        && assert_pool_role(&realm_admin, PoolRole::RealmAdmin)
            .await
            .is_ok();
    app.close().await;
    realm_admin.close().await;
    probe.ensure(
        confined
            && assert_legal_hold_vault_isolated(&fx.legal_hold)
                .await
                .is_err()
            // Acting as `rustsso_app` after logging in as a role that can become
            // `rustsso_legal_hold` is not confinement either.
            && assert_legal_hold_vault_isolated(&fx.app).await.is_err(),
        "the readiness check tells a confined role from one that can reach the vault",
    )
}
