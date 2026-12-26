//! Regional and country policy of an app (`REQ-11`, `SEC-22`, `SEC-23`).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use sso_domain::{
    AccessDecision, CountryCode, CrossRegionAccess, RegionCode, RegionPolicy, VerificationClaimKind,
};
use sso_storage::{AuditOutcome, begin_realm_tx};
use time::{Date, Duration, OffsetDateTime};
use uuid::Uuid;

use crate::Error;
use crate::store::{Audit, audit};

/// The action a subject performs when it creates its account. On it, a profile's `min_age`
/// is enforced (`SEC-23`).
pub const SIGNUP_ACTION: &str = "signup";

/// Regions whose profile must be spelled out once the app supports them.
const REQUIRED_PROFILES: [&str; 3] = ["EU", "KR", "US"];

/// `clients.region_policy_json`: the wire form of `sso_policy::model::RegionPolicy`. Every
/// member is required and nothing else is accepted.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRegionPolicy {
    supported_regions: Vec<String>,
    allowed_countries: Vec<String>,
    cross_region_access: StoredCrossRegionAccess,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoredCrossRegionAccess {
    Deny,
    RequireTransferConsent,
}

/// One entry of `clients.verification_rules`: the wire form of
/// `sso_policy::model::VerificationRequirement`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRequirement {
    #[serde(default)]
    min_age: Option<u32>,
    #[serde(default)]
    gdpr_terms_version: Option<String>,
    #[serde(default)]
    terms_version: Option<String>,
    #[serde(default)]
    require_claims_on_actions: BTreeMap<String, BTreeSet<String>>,
}

/// What an app asks of the subjects of one region.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RegionalProfile {
    /// The age a subject of the region must have reached to sign up.
    min_age: Option<u32>,
    /// Every terms version a subject of the region must have accepted: the GDPR terms
    /// (`gdpr_terms_version`) and the region's terms of service (`terms_version`).
    required_terms: Vec<String>,
    claims_on_actions: BTreeMap<String, BTreeSet<VerificationClaimKind>>,
}

/// The regional rules of one app, as declared in its `apps/<app_id>.yaml` and reconciled
/// into `clients.region_policy_json` and `clients.verification_rules`.
///
/// There is no default policy and no permissive reading of a broken one: a value of this
/// type exists only if both documents are complete and valid ([`Self::from_stored`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionalPolicy {
    region: RegionPolicy,
    profiles: BTreeMap<RegionCode, RegionalProfile>,
}

impl RegionalPolicy {
    /// Builds the policy from the two stored documents of a client:
    ///
    /// ```json
    /// {
    ///   "supported_regions": ["KR", "EU", "US"],
    ///   "allowed_countries": ["KR", "DE", "US"],
    ///   "cross_region_access": "deny"
    /// }
    /// ```
    ///
    /// ```json
    /// {
    ///   "KR": { "min_age": 14, "require_claims_on_actions": { "payout": ["kr_ci"] } },
    ///   "EU": { "min_age": 16, "gdpr_terms_version": "2026-01" },
    ///   "US": { "min_age": 13, "terms_version": "us-2026-03" }
    /// }
    /// ```
    ///
    /// Both are read strictly, in the shape of the official model (`sso_policy::model`),
    /// into the domain's [`RegionPolicy`]. `min_age` is validated here and enforced at
    /// sign-up ([`RegionalComplianceEvaluator::evaluate_signup`]); this crate stores no date
    /// of birth.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`], and never a more permissive policy, if
    /// - a member is missing, unknown or of the wrong type;
    /// - `supported_regions` or `allowed_countries` is empty, or holds anything but valid
    ///   region / ISO 3166-1 alpha-2 country codes;
    /// - `verification_rules` names a region that is invalid or not supported;
    /// - `EU`, `KR` or `US` is supported and has no entry, or an entry that requires nothing;
    /// - `EU` is supported without a positive `min_age` and a `gdpr_terms_version`;
    /// - `US` is supported without a positive `min_age` and a `terms_version`: a `US`
    ///   profile that states an age and no terms is refused, it does not mean "no terms";
    /// - a `min_age` is zero, a terms version is empty, or an action lists no claim or a
    ///   claim type that does not exist.
    pub fn from_stored(
        region_policy_json: &Value,
        verification_rules: &Value,
    ) -> Result<Self, Error> {
        let stored = StoredRegionPolicy::deserialize(region_policy_json)
            .map_err(|_| Error::InvalidConfig("region_policy_json"))?;
        if stored.supported_regions.is_empty() {
            return Err(Error::InvalidConfig("supported_regions is empty"));
        }
        if stored.allowed_countries.is_empty() {
            return Err(Error::InvalidConfig("allowed_countries is empty"));
        }
        let region = RegionPolicy {
            supported_regions: stored
                .supported_regions
                .into_iter()
                .map(|region| {
                    RegionCode::new(region).map_err(|_| Error::InvalidConfig("supported_regions"))
                })
                .collect::<Result<_, _>>()?,
            allowed_countries: stored
                .allowed_countries
                .into_iter()
                .map(|country| {
                    CountryCode::new(country).map_err(|_| Error::InvalidConfig("allowed_countries"))
                })
                .collect::<Result<_, _>>()?,
            cross_region_access: match stored.cross_region_access {
                StoredCrossRegionAccess::Deny => CrossRegionAccess::Deny,
                StoredCrossRegionAccess::RequireTransferConsent => {
                    CrossRegionAccess::RequireTransferConsent
                }
            },
        };

        let rules = BTreeMap::<String, StoredRequirement>::deserialize(verification_rules)
            .map_err(|_| Error::InvalidConfig("verification_rules"))?;
        let mut profiles = BTreeMap::new();
        for (name, rule) in rules {
            let code = RegionCode::new(name.as_str())
                .map_err(|_| Error::InvalidConfig("verification_rules: region"))?;
            if !region.supported_regions.contains(&code) {
                return Err(Error::InvalidConfig(
                    "verification_rules: region is not supported",
                ));
            }
            profiles.insert(code, profile(&name, rule)?);
        }
        for required in REQUIRED_PROFILES {
            let supported = region
                .supported_regions
                .iter()
                .any(|region| region.as_str() == required);
            let declared = profiles.keys().any(|region| region.as_str() == required);
            if supported && !declared {
                return Err(Error::InvalidConfig(
                    "verification_rules: a supported region has no profile",
                ));
            }
        }
        Ok(Self { region, profiles })
    }
}

/// Validates one region's requirement.
fn profile(region: &str, rule: StoredRequirement) -> Result<RegionalProfile, Error> {
    let StoredRequirement {
        min_age,
        gdpr_terms_version,
        terms_version,
        require_claims_on_actions,
    } = rule;
    if min_age == Some(0) {
        return Err(Error::InvalidConfig("verification_rules: min_age"));
    }
    if gdpr_terms_version.as_deref() == Some("") {
        return Err(Error::InvalidConfig(
            "verification_rules: gdpr_terms_version",
        ));
    }
    if terms_version
        .as_deref()
        .is_some_and(|v| v.trim().is_empty())
    {
        return Err(Error::InvalidConfig("verification_rules: terms_version"));
    }
    if region == "US" && (min_age.is_none() || terms_version.is_none()) {
        return Err(Error::InvalidConfig(
            "verification_rules: US needs min_age and terms_version",
        ));
    }
    if min_age.is_none()
        && gdpr_terms_version.is_none()
        && terms_version.is_none()
        && require_claims_on_actions.is_empty()
    {
        return Err(Error::InvalidConfig(
            "verification_rules: a profile requires nothing",
        ));
    }
    if region == "EU" && (min_age.is_none() || gdpr_terms_version.is_none()) {
        return Err(Error::InvalidConfig(
            "verification_rules: EU needs min_age and gdpr_terms_version",
        ));
    }
    let mut claims_on_actions = BTreeMap::new();
    for (action, claims) in require_claims_on_actions {
        if action.is_empty() || claims.is_empty() {
            return Err(Error::InvalidConfig(
                "verification_rules: require_claims_on_actions",
            ));
        }
        let claims = claims
            .iter()
            .map(|claim| match claim.as_str() {
                "kr_ci" => Ok(VerificationClaimKind::KrCi),
                "kr_di" => Ok(VerificationClaimKind::KrDi),
                "global_idv" => Ok(VerificationClaimKind::GlobalIdv),
                "age_verified" => Ok(VerificationClaimKind::AgeVerified),
                _ => Err(Error::InvalidConfig(
                    "verification_rules: unknown claim type",
                )),
            })
            .collect::<Result<_, _>>()?;
        claims_on_actions.insert(action, claims);
    }
    Ok(RegionalProfile {
        min_age,
        required_terms: gdpr_terms_version
            .into_iter()
            .chain(terms_version)
            .collect(),
        claims_on_actions,
    })
}

/// `verification_claims.claim_type` of a claim kind.
const fn claim_type(kind: VerificationClaimKind) -> &'static str {
    match kind {
        VerificationClaimKind::KrCi => "kr_ci",
        VerificationClaimKind::KrDi => "kr_di",
        VerificationClaimKind::GlobalIdv => "global_idv",
        VerificationClaimKind::AgeVerified => "age_verified",
    }
}

/// What is known about a subject when a policy is evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectRegionFacts {
    /// `subjects.home_region`: where the account lives.
    pub home_region: RegionCode,
    /// `subjects.declared_country`: the country stated at sign-up.
    pub declared_country: CountryCode,
    /// Whether the subject agreed to a cross-border transfer of its data to the app.
    pub has_transfer_consent: bool,
    /// The unexpired verification claims the subject holds.
    pub verified_claims: BTreeSet<VerificationClaimKind>,
    /// Versions of the terms the subject has accepted and not withdrawn.
    pub accepted_terms: BTreeSet<String>,
}

/// Why a policy refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegionDenial {
    /// The app does not serve the subject's home region.
    RegionNotSupported,
    /// The app serves the subject's home region only after the subject agreed to a
    /// cross-border transfer.
    TransferConsentRequired,
    /// Neither the declared country nor the home region is in `allowed_countries`.
    CountryNotAllowed,
    /// The subject has not accepted the terms version its home region requires.
    TermsNotAccepted {
        /// The version to present for acceptance.
        required_version: String,
    },
    /// The action needs a verification claim the subject does not hold (for `KR`: a
    /// verified CI; for a sign-up in a region with a `min_age`: `AgeVerified`, unless a
    /// date of birth is presented).
    VerificationRequired {
        /// The missing claim.
        claim: VerificationClaimKind,
    },
    /// The date of birth presented at sign-up is short of the home region's `min_age`, or
    /// is not a date anyone was born on yet.
    BelowMinimumAge {
        /// The age the region requires.
        min_age: u32,
    },
}

impl RegionDenial {
    /// The stable name used in audit metadata.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::RegionNotSupported => "region_not_supported",
            Self::TransferConsentRequired => "transfer_consent_required",
            Self::CountryNotAllowed => "country_not_allowed",
            Self::TermsNotAccepted { .. } => "terms_not_accepted",
            Self::VerificationRequired { .. } => "verification_required",
            Self::BelowMinimumAge { .. } => "below_minimum_age",
        }
    }
}

/// The outcome of a policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegionDecision {
    /// The subject may proceed.
    Allow,
    /// The subject may not proceed until the reason is resolved.
    Deny(RegionDenial),
}

/// Evaluates a [`RegionalPolicy`] for a subject.
#[derive(Debug, Clone, Copy, Default)]
pub struct RegionalComplianceEvaluator;

impl RegionalComplianceEvaluator {
    /// Decides from the subject's own attributes only, for `action` if the subject is about
    /// to perform one (`None`: signing in).
    ///
    /// In order: the home region must be served (the domain's
    /// [`RegionPolicy::evaluate_access`]), the declared country or the home region must be
    /// in `allowed_countries`, the terms version of the home region's profile must be
    /// accepted, a sign-up ([`SIGNUP_ACTION`]) in a region with a `min_age` needs the
    /// `AgeVerified` claim, and every claim that profile requires for `action` must be held.
    ///
    /// This entry point takes no date of birth, so a sign-up without the claim is refused
    /// however many terms were accepted; [`Self::evaluate_signup`] takes one.
    ///
    /// `ip_country` is accepted so that call sites cannot pass it in place of the declared
    /// country, and is deliberately ignored: a subject travelling abroad is the same
    /// subject. A sudden change of location is a step-up concern
    /// (`ImpossibleTravelDetector`), never a denial here.
    #[must_use]
    pub fn evaluate(
        policy: &RegionalPolicy,
        subject: &SubjectRegionFacts,
        action: Option<&str>,
        ip_country: Option<&CountryCode>,
    ) -> RegionDecision {
        Self::decide(policy, subject, action, ip_country, None)
    }

    /// [`Self::evaluate`] for [`SIGNUP_ACTION`], with the date of birth the subject stated,
    /// if any, held against `today`.
    ///
    /// Where the home region's profile has a `min_age`:
    /// - with a date of birth, the subject must have had its `min_age`-th birthday on or
    ///   before `today` (someone born on 29 February has it on 1 March in a common year);
    ///   otherwise, or if the date is after `today`, the answer is
    ///   [`RegionDenial::BelowMinimumAge`], whatever claims the subject holds;
    /// - without one, the subject must hold the `AgeVerified` claim; otherwise the answer is
    ///   [`RegionDenial::VerificationRequired`].
    ///
    /// `today` is the caller's: pass the calendar date that is certain to have been reached
    /// where the subject is. The date of birth is used for this decision only.
    #[must_use]
    pub fn evaluate_signup(
        policy: &RegionalPolicy,
        subject: &SubjectRegionFacts,
        birth_date: Option<Date>,
        today: Date,
        ip_country: Option<&CountryCode>,
    ) -> RegionDecision {
        let age = birth_date.map(|born| StatedAge { born, today });
        Self::decide(policy, subject, Some(SIGNUP_ACTION), ip_country, age)
    }

    fn decide(
        policy: &RegionalPolicy,
        subject: &SubjectRegionFacts,
        action: Option<&str>,
        ip_country: Option<&CountryCode>,
        stated_age: Option<StatedAge>,
    ) -> RegionDecision {
        let access = policy.region.evaluate_access(
            &subject.home_region,
            ip_country,
            subject.has_transfer_consent,
        );
        match access {
            AccessDecision::Allow => {}
            AccessDecision::RequireTransferConsent => {
                return RegionDecision::Deny(RegionDenial::TransferConsentRequired);
            }
            AccessDecision::Deny => return RegionDecision::Deny(RegionDenial::RegionNotSupported),
        }
        let home_region_allowed = policy
            .region
            .allowed_countries
            .iter()
            .any(|country| country.as_str() == subject.home_region.as_str());
        if !policy
            .region
            .allows_declared_country(&subject.declared_country)
            && !home_region_allowed
        {
            return RegionDecision::Deny(RegionDenial::CountryNotAllowed);
        }
        let Some(profile) = policy.profiles.get(&subject.home_region) else {
            return RegionDecision::Allow;
        };
        let unaccepted = profile
            .required_terms
            .iter()
            .find(|required| !subject.accepted_terms.contains(*required));
        if let Some(required) = unaccepted {
            return RegionDecision::Deny(RegionDenial::TermsNotAccepted {
                required_version: required.clone(),
            });
        }
        if let (Some(SIGNUP_ACTION), Some(min_age)) = (action, profile.min_age) {
            let age_verified = VerificationClaimKind::AgeVerified;
            match stated_age {
                Some(stated) if !stated.has_reached(min_age) => {
                    return RegionDecision::Deny(RegionDenial::BelowMinimumAge { min_age });
                }
                Some(_) => {}
                None if subject.verified_claims.contains(&age_verified) => {}
                None => {
                    return RegionDecision::Deny(RegionDenial::VerificationRequired {
                        claim: age_verified,
                    });
                }
            }
        }
        let missing = action
            .and_then(|action| profile.claims_on_actions.get(action))
            .and_then(|required| required.difference(&subject.verified_claims).next());
        if let Some(claim) = missing {
            return RegionDecision::Deny(RegionDenial::VerificationRequired { claim: *claim });
        }
        RegionDecision::Allow
    }
}

/// A date of birth and the day it is held against.
#[derive(Clone, Copy)]
struct StatedAge {
    born: Date,
    today: Date,
}

impl StatedAge {
    /// Whether the `min_age`-th birthday is `today` or earlier. Never for a date of birth
    /// after `today`.
    fn has_reached(self, min_age: u32) -> bool {
        let Self { born, today } = self;
        if born > today {
            return false;
        }
        let birthday_passed =
            (u8::from(today.month()), today.day()) >= (u8::from(born.month()), born.day());
        let years = i64::from(today.year()) - i64::from(born.year()) - i64::from(!birthday_passed);
        years >= i64::from(min_age)
    }
}

/// `home_region`, `declared_country`, transfer consent, held claim types, accepted terms.
type SubjectFactsRow = (String, String, bool, Vec<String>, Vec<String>);

/// [`RegionalComplianceEvaluator`] over the stored facts of a subject, with an audit trail.
#[derive(Debug, Clone)]
pub struct RegionalComplianceService {
    pool: PgPool,
}

impl RegionalComplianceService {
    /// `pool` must be connected as the application role.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Evaluates `policy` for `sub` and `action`, and appends `region.policy_denied` to the
    /// audit log if it refuses. `ip_country` is recorded with a refusal and has no part in
    /// the decision.
    ///
    /// Accepted terms are the active `terms` consents that are platform-wide or given to
    /// `client_id`; the transfer consent is the active `cross_border_transfer` consent given
    /// to `client_id`.
    ///
    /// # Errors
    /// [`Error::SubjectNotFound`] unless the subject is active.
    pub async fn evaluate(
        &self,
        realm: &str,
        sub: Uuid,
        client_id: Option<&str>,
        policy: &RegionalPolicy,
        action: Option<&str>,
        ip_country: Option<&CountryCode>,
    ) -> Result<RegionDecision, Error> {
        self.decide(realm, sub, client_id, policy, action, ip_country, None)
            .await
    }

    /// [`Self::evaluate`] for a sign-up ([`SIGNUP_ACTION`]), with the date of birth the
    /// subject stated, if any: see [`RegionalComplianceEvaluator::evaluate_signup`].
    ///
    /// The date is held against the calendar day that has begun everywhere on Earth
    /// (UTC−12), so that nobody is let in before their birthday where they are. It is
    /// neither stored nor written to the audit log.
    ///
    /// # Errors
    /// [`Error::SubjectNotFound`] unless the subject is active.
    pub async fn evaluate_signup(
        &self,
        realm: &str,
        sub: Uuid,
        client_id: Option<&str>,
        policy: &RegionalPolicy,
        birth_date: Option<Date>,
        ip_country: Option<&CountryCode>,
    ) -> Result<RegionDecision, Error> {
        let today = (OffsetDateTime::now_utc() - Duration::hours(12)).date();
        let age = birth_date.map(|born| StatedAge { born, today });
        self.decide(
            realm,
            sub,
            client_id,
            policy,
            Some(SIGNUP_ACTION),
            ip_country,
            age,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the two public entry points, merged"
    )]
    async fn decide(
        &self,
        realm: &str,
        sub: Uuid,
        client_id: Option<&str>,
        policy: &RegionalPolicy,
        action: Option<&str>,
        ip_country: Option<&CountryCode>,
        stated_age: Option<StatedAge>,
    ) -> Result<RegionDecision, Error> {
        let mut tx = begin_realm_tx(&self.pool, realm).await?;
        let row: Option<SubjectFactsRow> = sqlx::query_as(
            "SELECT s.home_region, s.declared_country, \
                    EXISTS (SELECT 1 FROM consent_records t \
                            WHERE t.realm_id = s.realm_id AND t.sub = s.sub \
                              AND t.consent_kind = 'cross_border_transfer' \
                              AND t.client_id = $2 AND t.revoked_at IS NULL), \
                    ARRAY(SELECT DISTINCT v.claim_type FROM verification_claims v \
                          WHERE v.realm_id = s.realm_id AND v.sub = s.sub \
                            AND (v.expires_at IS NULL OR v.expires_at > clock_timestamp())), \
                    ARRAY(SELECT c.version FROM consent_records c \
                          WHERE c.realm_id = s.realm_id AND c.sub = s.sub \
                            AND c.consent_kind = 'terms' AND c.revoked_at IS NULL \
                            AND (c.client_id IS NULL OR c.client_id = $2)) \
             FROM subjects s \
             WHERE s.realm_id = app_realm_id() AND s.sub = $1 AND s.status = 'active'",
        )
        .bind(sub)
        .bind(client_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((home_region, declared_country, has_transfer_consent, claims, accepted_terms)) =
            row
        else {
            return Err(Error::SubjectNotFound);
        };
        let all_kinds = [
            VerificationClaimKind::KrCi,
            VerificationClaimKind::KrDi,
            VerificationClaimKind::GlobalIdv,
            VerificationClaimKind::AgeVerified,
        ];
        let facts = SubjectRegionFacts {
            home_region: RegionCode::new(home_region)
                .map_err(|_| Error::InvalidConfig("subjects.home_region"))?,
            declared_country: CountryCode::new(declared_country)
                .map_err(|_| Error::InvalidConfig("subjects.declared_country"))?,
            has_transfer_consent,
            verified_claims: all_kinds
                .into_iter()
                .filter(|kind| claims.iter().any(|held| held == claim_type(*kind)))
                .collect(),
            accepted_terms: accepted_terms.into_iter().collect(),
        };

        let decision =
            RegionalComplianceEvaluator::decide(policy, &facts, action, ip_country, stated_age);
        if let RegionDecision::Deny(denial) = &decision {
            let mut metadata = json!({
                "reason": denial.as_str(),
                "client_id": client_id,
                "action": action,
            });
            match denial {
                RegionDenial::VerificationRequired { claim } => {
                    metadata["claim_type"] = json!(claim_type(*claim));
                }
                RegionDenial::BelowMinimumAge { min_age } => {
                    metadata["min_age"] = json!(min_age);
                }
                _ => {}
            }
            audit(
                &mut tx,
                Audit {
                    tenant_id: None,
                    sub: Some(sub),
                    auth_method: "session",
                    event_type: "region.policy_denied",
                    outcome: AuditOutcome::Deny,
                    ip_country: ip_country.map(CountryCode::as_str),
                    metadata,
                },
            )
            .await?;
            tx.commit().await?;
        }
        Ok(decision)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};
    use sso_domain::{CountryCode, RegionCode, VerificationClaimKind};
    use time::Date;
    use time::macros::date;

    use super::{
        RegionDecision, RegionDenial, RegionalComplianceEvaluator, RegionalPolicy,
        SubjectRegionFacts,
    };
    use crate::Error;

    fn subject(home_region: &str, declared_country: &str) -> SubjectRegionFacts {
        SubjectRegionFacts {
            home_region: RegionCode::new(home_region).unwrap(),
            declared_country: CountryCode::new(declared_country).unwrap(),
            has_transfer_consent: false,
            verified_claims: BTreeSet::new(),
            accepted_terms: BTreeSet::new(),
        }
    }

    fn country(code: &str) -> CountryCode {
        CountryCode::new(code).unwrap()
    }

    fn region(regions: &[&str], countries: &[&str], cross_region: &str) -> Value {
        json!({
            "supported_regions": regions,
            "allowed_countries": countries,
            "cross_region_access": cross_region,
        })
    }

    fn kr_rules() -> Value {
        json!({ "KR": { "min_age": 14, "require_claims_on_actions": { "payout": ["kr_ci"] } } })
    }

    fn kr_only() -> RegionalPolicy {
        RegionalPolicy::from_stored(&region(&["KR"], &["KR"], "deny"), &kr_rules()).unwrap()
    }

    fn global() -> RegionalPolicy {
        RegionalPolicy::from_stored(
            &region(
                &["KR", "US", "EU"],
                &["KR", "US", "DE"],
                "require_transfer_consent",
            ),
            &json!({
                "KR": { "min_age": 14, "require_claims_on_actions": { "payout": ["kr_ci"] } },
                "US": { "min_age": 13, "terms_version": "us-3" },
                "EU": { "min_age": 16, "gdpr_terms_version": "2026-01" },
            }),
        )
        .unwrap()
    }

    fn evaluate(policy: &RegionalPolicy, subject: &SubjectRegionFacts) -> RegionDecision {
        RegionalComplianceEvaluator::evaluate(policy, subject, None, None)
    }

    // SEC-22 / SEC-23: a traveller is never blocked because of where the request comes from.
    #[test]
    fn a_kr_subject_abroad_is_allowed_whatever_the_ip_country() {
        let policy = kr_only();
        let traveller = subject("KR", "KR");
        for ip in ["DE", "US", "JP", "BR", "KR"] {
            assert_eq!(
                RegionalComplianceEvaluator::evaluate(
                    &policy,
                    &traveller,
                    None,
                    Some(&country(ip))
                ),
                RegionDecision::Allow,
                "{ip}"
            );
        }
        assert_eq!(evaluate(&policy, &traveller), RegionDecision::Allow);
    }

    #[test]
    fn a_foreign_subject_is_denied_even_from_an_allowed_ip_country() {
        assert_eq!(
            RegionalComplianceEvaluator::evaluate(
                &kr_only(),
                &subject("US", "US"),
                None,
                Some(&country("KR"))
            ),
            RegionDecision::Deny(RegionDenial::RegionNotSupported)
        );
        assert_eq!(
            evaluate(&global(), &subject("EU", "BR")),
            RegionDecision::Deny(RegionDenial::CountryNotAllowed)
        );
    }

    #[test]
    fn either_the_declared_country_or_the_home_region_qualifies() {
        let policy = global();
        for (home, declared) in [("KR", "BR"), ("US", "KR")] {
            let mut subject = subject(home, declared);
            subject.accepted_terms.insert("us-3".into());
            assert_eq!(evaluate(&policy, &subject), RegionDecision::Allow);
        }
    }

    #[test]
    fn an_unsupported_home_region_needs_transfer_consent_or_is_denied() {
        let mut visitor = subject("JP", "KR");
        assert_eq!(
            evaluate(&kr_only(), &visitor),
            RegionDecision::Deny(RegionDenial::RegionNotSupported)
        );
        assert_eq!(
            evaluate(&global(), &visitor),
            RegionDecision::Deny(RegionDenial::TransferConsentRequired)
        );
        visitor.has_transfer_consent = true;
        assert_eq!(evaluate(&global(), &visitor), RegionDecision::Allow);
        // Consent does not open an app that denies cross-region access.
        assert_eq!(
            evaluate(&kr_only(), &visitor),
            RegionDecision::Deny(RegionDenial::RegionNotSupported)
        );
    }

    #[test]
    fn the_terms_version_of_the_home_region_must_be_accepted_exactly() {
        let policy = global();
        let mut eu = subject("EU", "DE");
        let denied = RegionDecision::Deny(RegionDenial::TermsNotAccepted {
            required_version: "2026-01".into(),
        });
        assert_eq!(evaluate(&policy, &eu), denied);
        // An older version does not count.
        eu.accepted_terms = ["2025-06".to_owned()].into();
        assert_eq!(evaluate(&policy, &eu), denied);
        eu.accepted_terms.insert("2026-01".into());
        assert_eq!(evaluate(&policy, &eu), RegionDecision::Allow);
        // The profile of another region asks for no terms.
        assert_eq!(
            evaluate(&policy, &subject("KR", "KR")),
            RegionDecision::Allow
        );
    }

    // SEC-23: an action that needs Korean CI is closed to a subject without one.
    #[test]
    fn the_kr_profile_requires_a_verified_ci_for_the_actions_it_names() {
        let policy = global();
        let mut korean = subject("KR", "KR");
        let on = |action, subject: &SubjectRegionFacts| {
            RegionalComplianceEvaluator::evaluate(&policy, subject, Some(action), None)
        };
        assert_eq!(
            on("payout", &korean),
            RegionDecision::Deny(RegionDenial::VerificationRequired {
                claim: VerificationClaimKind::KrCi
            })
        );
        assert_eq!(on("browse", &korean), RegionDecision::Allow);
        assert_eq!(evaluate(&policy, &korean), RegionDecision::Allow);
        // Another kind of claim is not a CI.
        korean.verified_claims.insert(VerificationClaimKind::KrDi);
        assert!(matches!(on("payout", &korean), RegionDecision::Deny(_)));
        korean.verified_claims.insert(VerificationClaimKind::KrCi);
        assert_eq!(on("payout", &korean), RegionDecision::Allow);
    }

    fn signup(
        policy: &RegionalPolicy,
        subject: &SubjectRegionFacts,
        born: Option<Date>,
        today: Date,
    ) -> RegionDecision {
        RegionalComplianceEvaluator::evaluate_signup(policy, subject, born, today, None)
    }

    fn age_required() -> RegionDecision {
        RegionDecision::Deny(RegionDenial::VerificationRequired {
            claim: VerificationClaimKind::AgeVerified,
        })
    }

    // SEC-23: accepting every term is not evidence of age. Without any, a sign-up is closed
    // in each region that states a minimum age.
    #[test]
    fn a_signup_without_evidence_of_age_is_refused_in_every_region_with_a_minimum_age() {
        let policy = global();
        let today = date!(2026 - 12 - 26);
        for (region, country, min_age) in [("KR", "KR", 14), ("US", "US", 13), ("EU", "DE", 16)] {
            let mut subject = subject(region, country);
            // The terms come first, as for every other action.
            if region != "KR" {
                assert!(matches!(
                    RegionalComplianceEvaluator::evaluate(&policy, &subject, Some("signup"), None),
                    RegionDecision::Deny(RegionDenial::TermsNotAccepted { .. })
                ));
            }
            subject.accepted_terms = ["us-3".to_owned(), "2026-01".to_owned()].into();
            let on = |action, subject: &SubjectRegionFacts| {
                RegionalComplianceEvaluator::evaluate(&policy, subject, action, None)
            };
            assert_eq!(on(Some("signup"), &subject), age_required(), "{region}");
            assert_eq!(signup(&policy, &subject, None, today), age_required());
            // Signing in and other actions are not sign-ups.
            assert_eq!(on(None, &subject), RegionDecision::Allow);
            assert_eq!(on(Some("browse"), &subject), RegionDecision::Allow);
            // Another claim is not evidence of age.
            subject.verified_claims.insert(VerificationClaimKind::KrCi);
            assert_eq!(on(Some("signup"), &subject), age_required());

            // A date of birth short of the minimum is refused, whatever claim is held.
            let too_young = RegionDecision::Deny(RegionDenial::BelowMinimumAge { min_age });
            let born = date!(2020 - 01 - 01);
            assert_eq!(signup(&policy, &subject, Some(born), today), too_young);
            subject
                .verified_claims
                .insert(VerificationClaimKind::AgeVerified);
            assert_eq!(signup(&policy, &subject, Some(born), today), too_young);
            // The claim alone, or a date of birth old enough, opens the sign-up.
            assert_eq!(on(Some("signup"), &subject), RegionDecision::Allow);
            assert_eq!(
                signup(&policy, &subject, None, today),
                RegionDecision::Allow
            );
            subject.verified_claims.clear();
            assert_eq!(
                signup(&policy, &subject, Some(date!(1990 - 05 - 17)), today),
                RegionDecision::Allow
            );
        }
    }

    // The birthday itself is the first day of the required age; the day before is not.
    #[test]
    fn the_minimum_age_is_reached_on_the_birthday_and_not_a_day_earlier() {
        let policy = global();
        let today = date!(2026 - 12 - 26);
        for (region, country, min_age, on_birthday, a_day_short) in [
            ("KR", "KR", 14, date!(2012 - 12 - 26), date!(2012 - 12 - 27)),
            ("US", "US", 13, date!(2013 - 12 - 26), date!(2013 - 12 - 27)),
            ("EU", "DE", 16, date!(2010 - 12 - 26), date!(2010 - 12 - 27)),
        ] {
            let mut subject = subject(region, country);
            subject.accepted_terms = ["us-3".to_owned(), "2026-01".to_owned()].into();
            let too_young = RegionDecision::Deny(RegionDenial::BelowMinimumAge { min_age });
            assert_eq!(
                signup(&policy, &subject, Some(on_birthday), today),
                RegionDecision::Allow,
                "{region}"
            );
            assert_eq!(
                signup(
                    &policy,
                    &subject,
                    Some(on_birthday.previous_day().unwrap()),
                    today
                ),
                RegionDecision::Allow
            );
            assert_eq!(
                signup(&policy, &subject, Some(a_day_short), today),
                too_young,
                "{region}"
            );
            // The same two dates, seen from the day before: neither is old enough yet.
            let yesterday = today.previous_day().unwrap();
            assert_eq!(
                signup(&policy, &subject, Some(on_birthday), yesterday),
                too_young
            );
            // Born today, or not yet.
            assert_eq!(signup(&policy, &subject, Some(today), today), too_young);
            assert_eq!(
                signup(&policy, &subject, Some(today.next_day().unwrap()), today),
                too_young
            );
        }

        // Month and year ends, and a leap day: 14 on 1 March of a common year.
        let mut korean = subject("KR", "KR");
        korean.accepted_terms.clear();
        let too_young = RegionDecision::Deny(RegionDenial::BelowMinimumAge { min_age: 14 });
        for (born, today, expected) in [
            (date!(2012 - 02 - 29), date!(2026 - 02 - 28), &too_young),
            (
                date!(2012 - 02 - 29),
                date!(2026 - 03 - 01),
                &RegionDecision::Allow,
            ),
            (date!(2012 - 01 - 01), date!(2025 - 12 - 31), &too_young),
            (
                date!(2012 - 01 - 01),
                date!(2026 - 01 - 01),
                &RegionDecision::Allow,
            ),
            (date!(2011 - 12 - 31), date!(2025 - 12 - 30), &too_young),
            (
                date!(2011 - 12 - 31),
                date!(2025 - 12 - 31),
                &RegionDecision::Allow,
            ),
        ] {
            assert_eq!(
                &signup(&policy, &korean, Some(born), today),
                expected,
                "{born} on {today}"
            );
        }
    }

    // A region whose profile states no minimum age asks for no evidence of it, and the
    // claims a profile names for `signup` are asked for next to the age.
    #[test]
    fn the_age_gate_follows_the_profile_of_the_home_region() {
        let today = date!(2026 - 12 - 26);
        let no_age = RegionalPolicy::from_stored(
            &region(&["JP", "KR"], &["JP", "KR"], "deny"),
            &json!({
                "JP": { "terms_version": "jp-1" },
                "KR": { "min_age": 14, "require_claims_on_actions": { "signup": ["kr_ci"] } },
            }),
        )
        .unwrap();
        let mut japanese = subject("JP", "JP");
        japanese.accepted_terms.insert("jp-1".into());
        assert_eq!(
            RegionalComplianceEvaluator::evaluate(&no_age, &japanese, Some("signup"), None),
            RegionDecision::Allow
        );
        assert_eq!(
            signup(&no_age, &japanese, Some(date!(2020 - 01 - 01)), today),
            RegionDecision::Allow
        );

        let mut korean = subject("KR", "KR");
        let adult = Some(date!(1990 - 05 - 17));
        assert_eq!(signup(&no_age, &korean, None, today), age_required());
        assert_eq!(
            signup(&no_age, &korean, adult, today),
            RegionDecision::Deny(RegionDenial::VerificationRequired {
                claim: VerificationClaimKind::KrCi
            })
        );
        korean.verified_claims.insert(VerificationClaimKind::KrCi);
        assert_eq!(
            signup(&no_age, &korean, adult, today),
            RegionDecision::Allow
        );
        // A sign-up from a region the app does not serve never reaches the age gate.
        assert_eq!(
            signup(&no_age, &subject("US", "US"), adult, today),
            RegionDecision::Deny(RegionDenial::RegionNotSupported)
        );
    }

    // A policy that cannot be read in full is no policy: it never becomes "allow".
    #[test]
    fn malformed_region_policies_are_errors_not_permissive_defaults() {
        let rules = kr_rules();
        for stored in [
            json!({}),
            Value::Null,
            json!([]),
            json!({ "allowed_countries": ["KR"] }),
            json!({ "supported_regions": ["KR"], "allowed_countries": ["KR"] }),
            json!({ "supported_regions": ["KR"], "cross_region_access": "deny" }),
            region(&[], &["KR"], "deny"),
            region(&["KR"], &[], "deny"),
            region(&["KR"], &["kr"], "deny"),
            region(&["KR"], &["KOR"], "deny"),
            region(&["KR"], &["KR", ""], "deny"),
            region(&["KR"], &["K1"], "deny"),
            region(&["kr"], &["KR"], "deny"),
            region(&["KR", "Korea"], &["KR"], "deny"),
            region(&["KR"], &["KR"], "allow"),
            region(&["KR"], &["KR"], ""),
            json!({
                "supported_regions": "KR", "allowed_countries": ["KR"],
                "cross_region_access": "deny",
            }),
            json!({
                "supported_regions": ["KR"], "allowed_countries": [82],
                "cross_region_access": "deny",
            }),
            json!({
                "supported_regions": ["KR"], "allowed_countries": null,
                "cross_region_access": "deny",
            }),
            json!({
                "supported_regions": ["KR"], "allowed_countries": ["KR"],
                "cross_region_access": "deny", "allow_all": true,
            }),
        ] {
            assert!(
                matches!(
                    RegionalPolicy::from_stored(&stored, &rules),
                    Err(Error::InvalidConfig(_))
                ),
                "{stored}"
            );
        }
    }

    #[test]
    fn missing_or_empty_profiles_of_supported_regions_are_errors() {
        let all = region(&["KR", "US", "EU"], &["KR", "US", "DE"], "deny");
        let complete = json!({
            "KR": { "min_age": 14 },
            "US": { "min_age": 13, "terms_version": "us-3" },
            "EU": { "min_age": 16, "gdpr_terms_version": "2026-01" },
        });
        assert!(RegionalPolicy::from_stored(&all, &complete).is_ok());

        let with = |change: &dyn Fn(&mut Value)| {
            let mut rules = complete.clone();
            change(&mut rules);
            rules
        };
        for rules in [
            json!({}),
            Value::Null,
            json!([]),
            with(&|rules| drop(rules.as_object_mut().unwrap().remove("EU"))),
            with(&|rules| drop(rules.as_object_mut().unwrap().remove("US"))),
            with(&|rules| drop(rules.as_object_mut().unwrap().remove("KR"))),
            with(&|rules| rules["EU"] = json!({ "min_age": 16 })),
            with(&|rules| rules["EU"] = json!({ "min_age": 16, "gdpr_terms_version": "" })),
            with(&|rules| rules["EU"] = json!({ "min_age": 16, "gdpr_terms_version": null })),
            with(&|rules| rules["EU"] = json!({ "gdpr_terms_version": "2026-01" })),
            with(&|rules| rules["EU"] = json!({ "min_age": 0, "gdpr_terms_version": "2026-01" })),
            with(&|rules| rules["US"] = json!({})),
            with(&|rules| rules["US"] = json!({ "min_age": 0, "terms_version": "us-3" })),
            with(&|rules| rules["US"] = json!({ "min_age": "13" })),
            with(&|rules| rules["US"] = json!({ "terms_version": "us-3" })),
            with(&|rules| rules["KR"] = json!({ "require_ci": true })),
            with(&|rules| rules["KR"] = json!({ "require_claims_on_actions": { "payout": [] } })),
            with(&|rules| rules["KR"] = json!({ "require_claims_on_actions": { "": ["kr_ci"] } })),
            with(&|rules| {
                rules["KR"] = json!({ "require_claims_on_actions": { "payout": ["ci"] } });
            }),
            // A profile for a region the app does not serve, or one that is no region.
            with(&|rules| rules["JP"] = json!({ "min_age": 18 })),
            with(&|rules| rules["eu"] = json!({ "min_age": 16 })),
        ] {
            assert!(
                matches!(
                    RegionalPolicy::from_stored(&all, &rules),
                    Err(Error::InvalidConfig(_))
                ),
                "{rules}"
            );
        }
        // A region outside the required profiles may go without one.
        assert!(RegionalPolicy::from_stored(&region(&["JP"], &["JP"], "deny"), &json!({})).is_ok());
    }

    fn us_policy(us: &Value) -> Result<RegionalPolicy, Error> {
        RegionalPolicy::from_stored(&region(&["US"], &["US"], "deny"), &json!({ "US": us }))
    }

    // The US profile is its age floor *and* its terms. An age alone is not a profile that
    // happens to ask for no terms: it is an incomplete one, and it opens nothing.
    #[test]
    fn a_us_profile_without_a_terms_version_is_refused() {
        for incomplete in [
            json!({ "min_age": 13 }),
            json!({ "min_age": 13, "terms_version": "" }),
            json!({ "min_age": 13, "terms_version": "   " }),
            json!({ "min_age": 13, "terms_version": null }),
            json!({ "min_age": 13, "terms_version": 3 }),
            json!({ "min_age": 13, "gdpr_terms_version": "2026-01" }),
            json!({ "min_age": 13, "require_claims_on_actions": { "payout": ["global_idv"] } }),
            json!({ "terms_version": "us-3" }),
            json!({ "min_age": 0, "terms_version": "us-3" }),
            json!({ "min_age": null, "terms_version": "us-3" }),
            json!({}),
        ] {
            assert!(
                matches!(us_policy(&incomplete), Err(Error::InvalidConfig(_))),
                "{incomplete}"
            );
        }
        // No profile at all for a supported US is refused as well.
        assert!(matches!(
            RegionalPolicy::from_stored(&region(&["US"], &["US"], "deny"), &json!({})),
            Err(Error::InvalidConfig(_))
        ));
        assert!(us_policy(&json!({ "min_age": 13, "terms_version": "us-3" })).is_ok());
    }

    #[test]
    fn a_us_subject_passes_only_after_accepting_the_required_us_terms() {
        let policy = us_policy(&json!({ "min_age": 13, "terms_version": "us-3" })).unwrap();
        let mut american = subject("US", "US");
        let denied = RegionDecision::Deny(RegionDenial::TermsNotAccepted {
            required_version: "us-3".into(),
        });
        // Nothing accepted, an older version, another region's terms: all closed, for
        // signing in and for any action alike.
        for accepted in [
            vec![],
            vec!["us-2"],
            vec!["2026-01", "us-30", "US-3", " us-3"],
        ] {
            american.accepted_terms = accepted.into_iter().map(str::to_owned).collect();
            assert_eq!(evaluate(&policy, &american), denied, "{american:?}");
            assert_eq!(
                RegionalComplianceEvaluator::evaluate(&policy, &american, Some("payout"), None),
                denied
            );
        }
        american.accepted_terms.insert("us-3".into());
        assert_eq!(evaluate(&policy, &american), RegionDecision::Allow);

        // The US terms are asked of US subjects, next to whatever else their profile asks.
        let policy = global();
        let mut american = subject("US", "US");
        american.accepted_terms.insert("2026-01".into());
        assert_eq!(evaluate(&policy, &american), denied);
        let mut european = subject("EU", "DE");
        european.accepted_terms.insert("us-3".into());
        assert_eq!(
            evaluate(&policy, &european),
            RegionDecision::Deny(RegionDenial::TermsNotAccepted {
                required_version: "2026-01".into(),
            })
        );
    }

    // `terms_version` is a field of every profile, not of the US one only.
    #[test]
    fn a_profile_with_both_kinds_of_terms_requires_both() {
        let policy = RegionalPolicy::from_stored(
            &region(&["EU"], &["DE"], "deny"),
            &json!({ "EU": {
                "min_age": 16, "gdpr_terms_version": "2026-01", "terms_version": "eu-tos-2",
            } }),
        )
        .unwrap();
        let mut european = subject("EU", "DE");
        european.accepted_terms.insert("2026-01".into());
        assert_eq!(
            evaluate(&policy, &european),
            RegionDecision::Deny(RegionDenial::TermsNotAccepted {
                required_version: "eu-tos-2".into(),
            })
        );
        european.accepted_terms.insert("eu-tos-2".into());
        assert_eq!(evaluate(&policy, &european), RegionDecision::Allow);
    }
}
