//! Registered clients, read from the `clients` table inside a realm transaction. Row-level
//! security hides clients of other realms, so a client id of another realm is simply unknown.

use std::collections::BTreeSet;

use serde_json::Value;
use sqlx::PgConnection;
use sso_domain::{
    Audience, Client, ClientId, ClientTier, CountryCode, CrossRegionAccess, RealmId, RegionCode,
    RegionPolicy, Scope,
};

use crate::error::OAuthError;

/// `clients.access_ttl_sec` is capped by the schema; capped again here (`OPA-05`).
const MAX_ACCESS_TTL_SECS: i64 = 900;

#[derive(Debug, Clone)]
pub(crate) struct RegisteredClient {
    pub client_id: ClientId,
    pub tier: ClientTier,
    pub audience: Audience,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: BTreeSet<Scope>,
    pub region_policy: RegionPolicy,
    pub access_ttl_secs: i64,
    /// RFC 8693 target audiences this client may exchange a token for.
    pub allowed_exchange_auds: BTreeSet<Audience>,
    /// `clients.auth_methods`: how its users may sign in.
    pub auth_methods: Vec<String>,
}

/// The `amr` value of a session that rests on what an external identity provider said.
pub(crate) const FEDERATED: &str = "fed";
/// The `amr` value of a session that rests on a password (RFC 8176).
const PASSWORD: &str = "pwd";
/// The sign-in methods of this server itself; every other one is an external provider.
const LOCAL_METHODS: [&str; 3] = ["passkey", "password", "sms_otp"];

impl RegisteredClient {
    /// Whether a session authenticated as `amr` may sign in to this client: a federated one
    /// only if the client lists an external provider among its methods, one with a password
    /// only if it lists `password`.
    pub(crate) fn accepts(&self, amr: &[String]) -> bool {
        let external = |method: &String| !LOCAL_METHODS.contains(&method.as_str());
        let used = |name: &str| amr.iter().any(|method| method == name);
        let listed = |name: &str| self.auth_methods.iter().any(|method| method == name);
        (!used(FEDERATED) || self.auth_methods.iter().any(external))
            && (!used(PASSWORD) || listed("password"))
    }

    /// Whether the client may be given a token for `audience`: its own API, or one it may
    /// exchange a token for anyway.
    pub(crate) fn may_target(&self, audience: &Audience) -> bool {
        self.audience == *audience || self.allowed_exchange_auds.contains(audience)
    }

    /// The client as the domain rules see it. `realm` is the realm of the transaction the
    /// row was read in: row-level security shows no other realm's clients.
    pub(crate) fn to_domain(&self, realm: &RealmId) -> Client {
        Client {
            client_id: self.client_id.clone(),
            realm_id: realm.clone(),
            tier: self.tier,
            audience: self.audience.clone(),
            redirect_uris: self.redirect_uris.clone(),
            allowed_scopes: self.allowed_scopes.clone(),
            region_policy: self.region_policy.clone(),
            allowed_exchange_auds: self.allowed_exchange_auds.clone(),
            pairwise_sector: None,
            authoritative_actions: BTreeSet::new(),
            legacy_sunset_at: None,
        }
    }
}

type ClientRow = (
    String,
    String,
    String,
    Vec<String>,
    Vec<String>,
    Value,
    i32,
    Vec<String>,
    Vec<String>,
);

macro_rules! select_client {
    ($condition:literal) => {
        concat!(
            "SELECT client_id, tier, audience, redirect_uris, allowed_scopes, \
             region_policy_json, access_ttl_sec, allowed_exchange_auds, auth_methods FROM clients WHERE ",
            $condition
        )
    };
}

/// Loads `client_id` in the realm of the transaction.
///
/// A stored row that does not parse is a server error, never a usable client.
pub(crate) async fn load_client(
    conn: &mut PgConnection,
    client_id: &str,
) -> Result<Option<RegisteredClient>, OAuthError> {
    let row: Option<ClientRow> = sqlx::query_as(select_client!("client_id = $1"))
        .bind(client_id)
        .fetch_optional(conn)
        .await?;
    row.map(parse_client).transpose()
}

/// [`load_client`], held as it is (`FOR SHARE`) until the transaction ends: a change of the
/// client either went first and is seen here, or waits for this transaction.
pub(crate) async fn share_client(
    conn: &mut PgConnection,
    client_id: &str,
) -> Result<Option<RegisteredClient>, OAuthError> {
    let row: Option<ClientRow> = sqlx::query_as(select_client!("client_id = $1 FOR SHARE"))
        .bind(client_id)
        .fetch_optional(conn)
        .await?;
    row.map(parse_client).transpose()
}

/// Loads the client whose API is `audience`, in the realm of the transaction. An audience
/// of another realm is unknown here.
pub(crate) async fn load_client_by_audience(
    conn: &mut PgConnection,
    audience: &str,
) -> Result<Option<RegisteredClient>, OAuthError> {
    let row: Option<ClientRow> = sqlx::query_as(select_client!("audience = $1"))
        .bind(audience)
        .fetch_optional(conn)
        .await?;
    row.map(parse_client).transpose()
}

fn parse_client(row: ClientRow) -> Result<RegisteredClient, OAuthError> {
    let (
        client_id,
        tier,
        audience,
        redirect_uris,
        scopes,
        region,
        ttl,
        exchange_auds,
        auth_methods,
    ) = row;
    let malformed = |_| OAuthError::server_error();
    Ok(RegisteredClient {
        client_id: ClientId::new(client_id).map_err(malformed)?,
        tier: match tier.as_str() {
            "first_party" => ClientTier::FirstParty,
            "third_party_untrusted" => ClientTier::ThirdPartyUntrusted,
            _ => return Err(OAuthError::server_error()),
        },
        audience: Audience::new(audience).map_err(malformed)?,
        redirect_uris,
        allowed_scopes: scopes
            .into_iter()
            .map(Scope::new)
            .collect::<Result<_, _>>()
            .map_err(malformed)?,
        region_policy: region_policy(&region),
        access_ttl_secs: i64::from(ttl).clamp(1, MAX_ACCESS_TTL_SECS),
        // An entry that is not an audience (a wildcard, say) allows nothing.
        allowed_exchange_auds: exchange_auds
            .into_iter()
            .filter_map(|audience| Audience::new(audience).ok())
            .collect(),
        auth_methods,
    })
}

/// Reads `clients.region_policy_json`. Anything missing or unreadable narrows the policy:
/// no region is supported and cross-region access is denied.
fn region_policy(json: &Value) -> RegionPolicy {
    let strings = |key: &str| {
        json.get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
    };
    RegionPolicy {
        supported_regions: strings("supported_regions")
            .filter_map(|region| RegionCode::new(region).ok())
            .collect(),
        allowed_countries: strings("allowed_countries")
            .filter_map(|country| CountryCode::new(country).ok())
            .collect(),
        cross_region_access: match json.get("cross_region_access").and_then(Value::as_str) {
            Some("require_transfer_consent") => CrossRegionAccess::RequireTransferConsent,
            _ => CrossRegionAccess::Deny,
        },
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sso_domain::{AccessDecision, RegionCode};

    use super::region_policy;

    #[test]
    fn empty_or_malformed_region_policy_denies_everyone() {
        let kr = RegionCode::new("KR").unwrap();
        for stored in [
            json!({}),
            json!({"supported_regions": "KR"}),
            json!({"x": 1}),
        ] {
            let policy = region_policy(&stored);
            assert_eq!(
                policy.evaluate_access(&kr, None, true),
                AccessDecision::Deny
            );
        }
    }

    #[test]
    fn region_policy_reads_the_declared_shape() {
        let policy = region_policy(&json!({
            "supported_regions": ["KR"],
            "allowed_countries": ["KR"],
            "cross_region_access": "require_transfer_consent",
        }));
        let (kr, us) = (
            RegionCode::new("KR").unwrap(),
            RegionCode::new("US").unwrap(),
        );
        assert_eq!(
            policy.evaluate_access(&kr, None, false),
            AccessDecision::Allow
        );
        assert_eq!(
            policy.evaluate_access(&us, None, false),
            AccessDecision::RequireTransferConsent
        );
    }
}
