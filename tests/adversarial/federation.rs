use serde_json::json;
use sso_crypto::SecretBytes;
use sso_domain::{CountryCode, RegionCode, VerificationClaimKind};
use sso_federation::{
    ConsentService, DeprovisionTrigger, Error, KeyedHasher, PairwiseSubGenerator, PhoneNumber,
    RegionDecision, RegionDenial, RegionalComplianceEvaluator, RegionalComplianceService,
    RegionalPolicy, ScimService, SmsLimitScope, SmsLimits, SmsRateLimiter, SmsRequest,
    SubjectRegionFacts, scim_token_sha256_hex,
};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339, macros::date};
use uuid::Uuid;

use super::storage::principal;
use crate::host::{Db, ECO, realm, secret};

async fn partner(db: &Db) -> (Uuid, SecretBytes, Uuid) {
    let id = Uuid::now_v7();
    let member = db.subject(ECO, "KR").await;
    let token = secret();
    let expiry = (OffsetDateTime::now_utc() + Duration::hours(1))
        .format(&Rfc3339)
        .unwrap();
    sqlx::query(
        "INSERT INTO tenants(tenant_id,realm_id,kind,home_region,status)
        VALUES($1,'ecosystem','b2b_partner','KR','active')",
    )
    .bind(id)
    .execute(&db.owner)
    .await
    .unwrap();
    let config = json!({
        "scim_token_sha256": scim_token_sha256_hex(&token),
        "scim_token_expires_at": expiry
    });
    sqlx::query(
        "INSERT INTO federated_idps
            (fed_id, realm_id, tenant_id, protocol, issuer_url, config_json, scim_enabled, config_sha256)
         VALUES ($1, 'ecosystem', $2, 'oidc', 'https://idp.example.org', $3, true, repeat('0',64))",
    )
    .bind(format!("idp-{id}"))
    .bind(id)
    .bind(config)
    .execute(&db.owner)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tenant_memberships
            (membership_id, realm_id, tenant_id, sub, app_id, role_key,
             permissions, granted_by_sub)
        VALUES ($1,'ecosystem',$2,$3,'portal','member','{orders:read}',$3)",
    )
    .bind(Uuid::now_v7())
    .bind(id)
    .bind(member)
    .execute(&db.owner)
    .await
    .unwrap();
    (id, token, member)
}

#[tokio::test]
async fn sec_21_partner_boundary_pairwise_and_consent() {
    let db = Db::new().await;
    let scim = ScimService::new(db.admin.clone());
    let (a, token_a, _) = partner(&db).await;
    let (b, token_b, user_b) = partner(&db).await;
    for id in [a, b] {
        let denied = scim
            .deprovision(ECO, id, &token_a, user_b, DeprovisionTrigger::Delete)
            .await
            .unwrap_err();
        assert!(matches!(denied, Error::ScimForbidden));
        assert_eq!(denied.status_and_code().0, 403);
    }
    assert_eq!(
        scim.deprovision(ECO, b, &token_b, user_b, DeprovisionTrigger::Delete)
            .await
            .unwrap()
            .memberships_revoked,
        1
    );

    let person = principal(db.subject(ECO, "KR").await);
    let consent = ConsentService::new(db.app.clone());
    let generator = PairwiseSubGenerator::new(realm(ECO), &secret()).unwrap();
    let mut ids = Vec::new();
    for _ in 0..2 {
        let app = db.client("third_party_untrusted", &[]).await;
        let sector: String =
            sqlx::query_scalar("SELECT pairwise_sector FROM clients WHERE client_id=$1")
                .bind(&app)
                .fetch_one(&db.owner)
                .await
                .unwrap();
        let pair = generator.pairwise_sub(&sector, person.sub).unwrap();
        assert!(!pair.contains(&person.sub.to_string()));
        ids.push(pair);
        consent
            .grant(
                &person,
                1,
                &app,
                &person.scopes,
                &CountryCode::new("KR").unwrap(),
                "v1",
            )
            .await
            .unwrap();
        consent
            .require_consent(ECO, person.sub, &app, &person.scopes)
            .await
            .unwrap();
        consent.revoke(&person, 1, &app).await.unwrap();
        assert!(matches!(
            consent
                .require_consent(ECO, person.sub, &app, &person.scopes)
                .await,
            Err(Error::ConsentRequired { .. })
        ));
    }
    assert_ne!(ids[0], ids[1]);
}

async fn sms_cap(db: &Db) {
    let name = format!("sms-{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO realms(realm_id,kind,mfa_policy,session_idle_sec,sms_daily_cap)
        VALUES($1,'ecosystem','optional_step_up',900,1)",
    )
    .bind(&name)
    .execute(&db.owner)
    .await
    .unwrap();
    let limiter = SmsRateLimiter::new(
        db.app.clone(),
        KeyedHasher::new(&secret()).unwrap(),
        SmsLimits::default(),
    );
    let send = async |number: &str| {
        limiter
            .authorize_send(SmsRequest {
                realm: &name,
                sms_otp_enabled: true,
                phone: &PhoneNumber::new(number).unwrap(),
                client_ip: [192, 0, 2, 1].into(),
                destination_country: &CountryCode::new("KR").unwrap(),
            })
            .await
    };
    assert_eq!(send("+12025550101").await.unwrap().sent_today_to_country, 1);
    let err = send("+12025550102").await.unwrap_err();
    assert!(matches!(
        err,
        Error::SmsRateLimited {
            scope: SmsLimitScope::RealmDaily
        }
    ));
    assert_eq!(err.status_and_code().0, 429);
}

#[tokio::test]
async fn sec_23_sms_ci_and_minimum_signup_age() {
    let db = Db::new().await;
    sms_cap(&db).await;
    let policy = RegionalPolicy::from_stored(
        &json!({
            "supported_regions": ["KR", "US", "EU"],
            "allowed_countries": ["KR", "US", "DE"],
            "cross_region_access": "deny"
        }),
        &json!({
            "KR": {"min_age": 14, "require_claims_on_actions": {"payout": ["kr_ci"]}},
            "US": {"min_age": 13, "terms_version": "v1"},
            "EU": {"min_age": 16, "gdpr_terms_version": "v1"}
        }),
    )
    .unwrap();
    let user = db.subject(ECO, "KR").await;
    let compliance = RegionalComplianceService::new(db.app.clone());
    let decision = compliance
        .evaluate(ECO, user, None, &policy, Some("payout"), None)
        .await
        .unwrap();
    assert_eq!(
        decision,
        RegionDecision::Deny(RegionDenial::VerificationRequired {
            claim: VerificationClaimKind::KrCi
        })
    );
    let global = db.subject(ECO, "US").await;
    let domestic = RegionalPolicy::from_stored(
        &json!({
            "supported_regions": ["KR"],
            "allowed_countries": ["KR"],
            "cross_region_access": "deny"
        }),
        &json!({"KR": {"min_age": 14, "require_claims_on_actions": {"payout": ["kr_ci"]}}}),
    )
    .unwrap();
    assert_eq!(
        compliance
            .evaluate(ECO, global, None, &domestic, Some("payout"), None)
            .await
            .unwrap(),
        RegionDecision::Deny(RegionDenial::RegionNotSupported)
    );
    let birthday = date!(2026 - 06 - 15);
    for (region, country, min_age, born) in [
        ("KR", "KR", 14, date!(2012 - 06 - 15)),
        ("US", "US", 13, date!(2013 - 06 - 15)),
        ("EU", "DE", 16, date!(2010 - 06 - 15)),
    ] {
        let mut facts = SubjectRegionFacts {
            home_region: RegionCode::new(region).unwrap(),
            declared_country: CountryCode::new(country).unwrap(),
            has_transfer_consent: false,
            verified_claims: std::collections::BTreeSet::new(),
            accepted_terms: ["v1".into()].into(),
        };
        let signup = |subject: &SubjectRegionFacts, birth_date, today| {
            RegionalComplianceEvaluator::evaluate_signup(&policy, subject, birth_date, today, None)
        };
        let missing = RegionDecision::Deny(RegionDenial::VerificationRequired {
            claim: VerificationClaimKind::AgeVerified,
        });
        assert_eq!(
            RegionalComplianceEvaluator::evaluate(&policy, &facts, Some("signup"), None),
            missing,
            "{region}"
        );
        assert_eq!(signup(&facts, None, birthday), missing, "{region}");
        let day_before = birthday.previous_day().unwrap();
        let too_young = RegionDecision::Deny(RegionDenial::BelowMinimumAge { min_age });
        assert_eq!(
            signup(&facts, Some(born), day_before),
            too_young,
            "{region}"
        );
        assert_eq!(
            signup(&facts, Some(born), birthday),
            RegionDecision::Allow,
            "{region}"
        );

        // A conflicting claim cannot override an explicitly underage birth date.
        facts
            .verified_claims
            .insert(VerificationClaimKind::AgeVerified);
        assert_eq!(
            signup(&facts, None, birthday),
            RegionDecision::Allow,
            "{region}"
        );
        assert_eq!(
            signup(&facts, Some(born), day_before),
            too_young,
            "{region}"
        );
    }
}
