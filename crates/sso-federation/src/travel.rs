//! Impossible-travel detection (`SEC-23`): a reason to ask for a second factor, never a
//! reason to block.

use std::collections::BTreeSet;

use serde_json::json;
use sqlx::PgPool;
use sso_domain::CountryCode;
use sso_storage::{AuditOutcome, begin_realm_tx};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Error;
use crate::store::{Audit, audit};

const EARTH_RADIUS_KM: f64 = 6371.0088;

/// Default speed above which travel between two sign-ins is not physically plausible: about
/// the cruising speed of an airliner.
pub const DEFAULT_MAX_SPEED_KMH: f64 = 900.0;
/// Default distance below which two sign-ins are never compared: IP geolocation is not more
/// precise than this.
pub const DEFAULT_MIN_DISTANCE_KM: f64 = 300.0;

/// Where and when a sign-in happened, as resolved from the client address.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LoginLocation {
    latitude: f64,
    longitude: f64,
    at: OffsetDateTime,
    asn: Option<u32>,
}

impl LoginLocation {
    /// A sign-in at `latitude` / `longitude` (degrees) at time `at`, from the autonomous
    /// system `asn` if it is known.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] unless `latitude` is within ±90 and `longitude` within ±180.
    pub fn new(
        latitude: f64,
        longitude: f64,
        at: OffsetDateTime,
        asn: Option<u32>,
    ) -> Result<Self, Error> {
        // `contains` is false for NaN, so non-finite input is rejected too.
        if !(-90.0..=90.0).contains(&latitude) || !(-180.0..=180.0).contains(&longitude) {
            return Err(Error::InvalidInput("coordinates"));
        }
        Ok(Self {
            latitude,
            longitude,
            at,
            asn,
        })
    }
}

/// The decision about a new sign-in.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TravelDecision {
    /// Nothing unusual.
    Allow,
    /// The subject cannot have travelled this far this fast: require a second factor before
    /// the session is established. The sign-in is not blocked.
    RequireStepUpMfa {
        /// Great-circle distance between the two sign-ins.
        distance_km: f64,
        /// Hours between the two sign-ins; zero or negative if the clocks say they overlap.
        elapsed_hours: f64,
    },
}

/// Compares consecutive sign-ins of a subject.
#[derive(Debug, Clone, PartialEq)]
pub struct ImpossibleTravelDetector {
    max_speed_kmh: f64,
    min_distance_km: f64,
    exempt_asns: BTreeSet<u32>,
}

impl Default for ImpossibleTravelDetector {
    fn default() -> Self {
        Self {
            max_speed_kmh: DEFAULT_MAX_SPEED_KMH,
            min_distance_km: DEFAULT_MIN_DISTANCE_KM,
            exempt_asns: BTreeSet::new(),
        }
    }
}

impl ImpossibleTravelDetector {
    /// A detector that asks for step-up above `max_speed_kmh`, compares only sign-ins more
    /// than `min_distance_km` apart, and does not compare two sign-ins that **both** came
    /// from one of `exempt_asns` (corporate VPN egress, mobile carriers that geolocate
    /// poorly). A pair with only one exempt end is assessed like any other.
    ///
    /// # Errors
    /// [`Error::InvalidConfig`] unless both thresholds are finite and positive.
    pub fn new(
        max_speed_kmh: f64,
        min_distance_km: f64,
        exempt_asns: BTreeSet<u32>,
    ) -> Result<Self, Error> {
        let positive = |value: f64| value.is_finite() && value > 0.0;
        if !positive(max_speed_kmh) || !positive(min_distance_km) {
            return Err(Error::InvalidConfig("travel thresholds must be positive"));
        }
        Ok(Self {
            max_speed_kmh,
            min_distance_km,
            exempt_asns,
        })
    }

    /// Compares the `previous` sign-in of a subject with the `current` one.
    #[must_use]
    pub fn assess(&self, previous: &LoginLocation, current: &LoginLocation) -> TravelDecision {
        let exempt = |location: &LoginLocation| {
            location
                .asn
                .is_some_and(|asn| self.exempt_asns.contains(&asn))
        };
        // Both ends, never one: a sign-in from an exempt network says nothing about where the
        // other one came from, and an attacker's sign-in is always "the other one".
        if exempt(previous) && exempt(current) {
            return TravelDecision::Allow;
        }
        let distance_km = haversine_km(previous, current);
        if distance_km <= self.min_distance_km {
            return TravelDecision::Allow;
        }
        let elapsed_hours = (current.at - previous.at).as_seconds_f64() / 3600.0;
        // Written as distance against reach, so that no elapsed time (or a negative one, if
        // the sign-ins arrive out of order) needs no division.
        if distance_km > self.max_speed_kmh * elapsed_hours.max(0.0) {
            TravelDecision::RequireStepUpMfa {
                distance_km,
                elapsed_hours,
            }
        } else {
            TravelDecision::Allow
        }
    }
}

/// Great-circle distance in kilometres.
fn haversine_km(a: &LoginLocation, b: &LoginLocation) -> f64 {
    let (lat_a, lat_b) = (a.latitude.to_radians(), b.latitude.to_radians());
    let d_lat = lat_b - lat_a;
    let d_lon = (b.longitude - a.longitude).to_radians();
    let h = (d_lat / 2.0).sin().powi(2) + lat_a.cos() * lat_b.cos() * (d_lon / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_KM * h.sqrt().min(1.0).asin()
}

/// [`ImpossibleTravelDetector`] with an audit trail.
#[derive(Debug, Clone)]
pub struct ImpossibleTravelService {
    pool: PgPool,
    detector: ImpossibleTravelDetector,
}

impl ImpossibleTravelService {
    /// `pool` must be connected as the application role.
    #[must_use]
    pub fn new(pool: PgPool, detector: ImpossibleTravelDetector) -> Self {
        Self { pool, detector }
    }

    /// Assesses the sign-in and, if it requires step-up, appends `login.impossible_travel`
    /// to the audit log of `realm`. The event carries the rounded distance and time, not the
    /// coordinates.
    ///
    /// # Errors
    /// A storage error if the event could not be written; the caller must then require
    /// step-up anyway.
    pub async fn assess_and_record(
        &self,
        realm: &str,
        sub: Uuid,
        previous: &LoginLocation,
        current: &LoginLocation,
        ip_country: Option<&CountryCode>,
    ) -> Result<TravelDecision, Error> {
        let decision = self.detector.assess(previous, current);
        if let TravelDecision::RequireStepUpMfa {
            distance_km,
            elapsed_hours,
        } = decision
        {
            let mut tx = begin_realm_tx(&self.pool, realm).await?;
            audit(
                &mut tx,
                Audit {
                    tenant_id: None,
                    sub: Some(sub),
                    auth_method: "session",
                    event_type: "login.impossible_travel",
                    // The sign-in as presented did not go through.
                    outcome: AuditOutcome::Deny,
                    ip_country: ip_country.map(CountryCode::as_str),
                    metadata: json!({
                        "decision": "require_step_up_mfa",
                        "distance_km": distance_km.round(),
                        "elapsed_minutes": (elapsed_hours * 60.0).round(),
                    }),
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

    use time::{Duration, OffsetDateTime};

    use super::{ImpossibleTravelDetector, LoginLocation, TravelDecision, haversine_km};
    use crate::Error;

    const SEOUL: (f64, f64) = (37.5665, 126.9780);
    const BUSAN: (f64, f64) = (35.1796, 129.0756);
    const FRANKFURT: (f64, f64) = (50.1109, 8.6821);
    const VPN_ASN: u32 = 64_512;

    fn at(place: (f64, f64), minutes: i64, asn: Option<u32>) -> LoginLocation {
        let time = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
            + Duration::minutes(minutes);
        LoginLocation::new(place.0, place.1, time, asn).unwrap()
    }

    #[test]
    fn haversine_matches_known_distances() {
        let seoul_frankfurt = haversine_km(&at(SEOUL, 0, None), &at(FRANKFURT, 0, None));
        assert!(
            (8_500.0..8_620.0).contains(&seoul_frankfurt),
            "{seoul_frankfurt}"
        );
        let seoul_busan = haversine_km(&at(SEOUL, 0, None), &at(BUSAN, 0, None));
        assert!((320.0..330.0).contains(&seoul_busan), "{seoul_busan}");
        assert!(haversine_km(&at(SEOUL, 0, None), &at(SEOUL, 0, None)).abs() < 1e-9);
        // Antipodal points: half the circumference, with no NaN from rounding.
        let antipodal = haversine_km(
            &LoginLocation::new(0.0, 0.0, OffsetDateTime::UNIX_EPOCH, None).unwrap(),
            &LoginLocation::new(0.0, 180.0, OffsetDateTime::UNIX_EPOCH, None).unwrap(),
        );
        assert!((20_000.0..20_040.0).contains(&antipodal), "{antipodal}");
    }

    // SEC-23: an impossible journey asks for step-up; it is never a block.
    #[test]
    fn seoul_to_frankfurt_in_an_hour_requires_step_up() {
        let detector = ImpossibleTravelDetector::default();
        match detector.assess(&at(SEOUL, 0, None), &at(FRANKFURT, 60, None)) {
            TravelDecision::RequireStepUpMfa {
                distance_km,
                elapsed_hours,
            } => {
                assert!(distance_km > 8_000.0);
                assert!((elapsed_hours - 1.0).abs() < 1e-9);
            }
            TravelDecision::Allow => panic!("an 8,500 km/h journey was allowed"),
        }
    }

    #[test]
    fn a_real_flight_and_a_short_hop_are_allowed() {
        let detector = ImpossibleTravelDetector::default();
        // 8,560 km in 11 hours is about 780 km/h.
        assert_eq!(
            detector.assess(&at(SEOUL, 0, None), &at(FRANKFURT, 11 * 60, None)),
            TravelDecision::Allow
        );
        // 325 km in 25 minutes would be 780 km/h as well; in 10 it is past the threshold.
        assert!(matches!(
            detector.assess(&at(SEOUL, 0, None), &at(BUSAN, 10, None)),
            TravelDecision::RequireStepUpMfa { .. }
        ));
        // Below the minimum distance nothing is flagged, however little time passed.
        let nearby = (37.4563, 126.7052);
        assert_eq!(
            detector.assess(&at(SEOUL, 0, None), &at(nearby, 0, None)),
            TravelDecision::Allow
        );
    }

    #[test]
    fn simultaneous_or_out_of_order_sign_ins_far_apart_require_step_up() {
        let detector = ImpossibleTravelDetector::default();
        for minutes in [0, -30] {
            assert!(matches!(
                detector.assess(&at(SEOUL, 0, None), &at(FRANKFURT, minutes, None)),
                TravelDecision::RequireStepUpMfa { .. }
            ));
        }
    }

    // An exemption needs both ends: one sign-in from the corporate VPN does not vouch for the
    // other one, which is the attacker's in the case that matters.
    #[test]
    fn an_exemption_needs_both_sign_ins_on_exempt_networks() {
        const CARRIER_ASN: u32 = 64_600;
        let detector =
            ImpossibleTravelDetector::new(900.0, 300.0, BTreeSet::from([VPN_ASN, CARRIER_ASN]))
                .unwrap();
        for (previous, current) in [
            (Some(VPN_ASN), Some(VPN_ASN)),
            (Some(VPN_ASN), Some(CARRIER_ASN)),
        ] {
            assert_eq!(
                detector.assess(&at(SEOUL, 0, previous), &at(FRANKFURT, 5, current)),
                TravelDecision::Allow
            );
        }
        for (previous, current) in [
            (Some(VPN_ASN), None),
            (None, Some(VPN_ASN)),
            (Some(VPN_ASN), Some(64_513)),
            (Some(64_513), Some(VPN_ASN)),
            (Some(64_513), None),
        ] {
            assert!(
                matches!(
                    detector.assess(&at(SEOUL, 0, previous), &at(FRANKFURT, 5, current)),
                    TravelDecision::RequireStepUpMfa { .. }
                ),
                "{previous:?} -> {current:?}"
            );
        }
    }

    #[test]
    fn invalid_coordinates_and_thresholds_are_rejected() {
        let now = OffsetDateTime::UNIX_EPOCH;
        for (lat, lon) in [
            (90.1, 0.0),
            (-90.1, 0.0),
            (0.0, 180.1),
            (0.0, -180.1),
            (f64::NAN, 0.0),
            (0.0, f64::INFINITY),
        ] {
            assert!(matches!(
                LoginLocation::new(lat, lon, now, None),
                Err(Error::InvalidInput(_))
            ));
        }
        for (speed, distance) in [(0.0, 300.0), (900.0, -1.0), (f64::NAN, 300.0)] {
            assert!(matches!(
                ImpossibleTravelDetector::new(speed, distance, BTreeSet::new()),
                Err(Error::InvalidConfig(_))
            ));
        }
    }
}
