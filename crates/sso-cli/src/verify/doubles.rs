//! The in-process stand-ins of a run, and the record of which of them a requirement used.
//!
//! A stand-in is anything the verifying code supplies where a deployment has a component of
//! its own:
//!
//! * an implementation of a port the product leaves to its host (a trait, a callback);
//! * the identity of a caller, put into a request or handed to a service where the host's
//!   authentication layer would have established it;
//! * key material generated here where a deployment loads it from its secret store, and a
//!   location stated here where a deployment derives it from the connection;
//! * a counterparty that exists only in this process (a partner's identity provider, the
//!   API behind the gateway, an outbound provider).
//!
//! The report declares the stand-ins of every requirement by name (`doubles`), and the
//! declaration is held against what happened: a requirement passes only if the set it used
//! is exactly the set it declares. For that, using one has to leave a trace, and this module
//! is the only place that can leave it:
//!
//! * a type that implements a port holds a [`Witness`], which nothing but
//!   [`DoublesUsed::witness`] can make, so it cannot be constructed unrecorded;
//! * a value enters a request only through [`DoublesUsed::as_host`] and a router only
//!   through [`DoublesUsed::behind_host`];
//! * everything else (key material, identities handed over directly, closures) passes
//!   through [`DoublesUsed::stand_in`].
//!
//! The tests at the end of this file read the sources of the checks and fail if a port is
//! implemented by a type without a [`Witness`], or if a request or a router is given a
//! value in any other way.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::http::Request;

/// Every stand-in the checks have. The report names them by [`Double::name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Double {
    /// The signed-in user of the provider, as a host's session layer would establish it
    /// after a passkey sign-in.
    Session,
    /// The operator calling the impersonation endpoints.
    ImpersonationCaller,
    /// The caller of the decision point.
    PdpCaller,
    /// The caller of the passkey, recovery and erasure endpoints.
    PasskeyCaller,
    /// A principal handed straight to a service, where a gateway would have derived it
    /// from a credential.
    Principal,
    /// The realm and tenant of a request, as the routing layer in front of the gateway
    /// would establish them.
    RequestBoundary,
    /// Where the gateway and the outbound broker report audit events.
    AuditSink,
    /// The API behind the gateway.
    Upstream,
    /// The gateway's legacy key store port, implemented here on the live table.
    LegacyKeyStore,
    /// The gateway's mapping from a route to the action it performs.
    ActionResolver,
    /// The public keys of machine identities.
    NhiKeys,
    /// The transport of Logout Tokens to relying parties.
    LogoutOutbox,
    /// Realm signing and MAC keys, the re-enrollment key and the subject digest key,
    /// generated here where `serve` reads them from key files; with them, the hand-over of
    /// the public keys to a resource server.
    DeploymentKeys,
    /// An authenticator.
    SoftPasskey,
    /// The key-encryption key of the PII keys.
    MasterKek,
    /// The secret manager of the outbound broker.
    OutboundSecretStore,
    /// The HTTP client of the outbound broker, and the provider it reaches.
    OutboundTransport,
    /// A partner's OIDC identity provider.
    OidcPartner,
    /// A partner's SAML identity provider.
    SamlPartner,
    /// The key source of the federation broker.
    FederatedKeys,
    /// The XML signature verifier of the federation broker.
    SamlVerifier,
    /// The applier of an approved configuration change.
    ChangeApplier,
    /// The break-glass custodians: their keys and the registry that lists them.
    CustodianKeys,
    /// The country and coordinates of a sign-in.
    Geolocation,
}

impl Double {
    /// The name in the report.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Session => "host_session_extension",
            Self::ImpersonationCaller => "host_impersonation_caller_extension",
            Self::PdpCaller => "host_pdp_caller_extension",
            Self::PasskeyCaller => "host_passkey_caller_extension",
            Self::Principal => "host_authenticated_principal",
            Self::RequestBoundary => "host_request_boundary_extension",
            Self::AuditSink => "in_memory_audit_sink",
            Self::Upstream => "in_process_upstream",
            Self::LegacyKeyStore => "legacy_key_store_adapter",
            Self::ActionResolver => "in_process_action_resolver",
            Self::NhiKeys => "in_memory_nhi_key_resolver",
            Self::LogoutOutbox => "in_memory_logout_outbox",
            Self::DeploymentKeys => "in_process_deployment_keys",
            Self::SoftPasskey => "software_passkey_authenticator",
            Self::MasterKek => "in_process_master_kek",
            Self::OutboundSecretStore => "in_memory_outbound_secret_store",
            Self::OutboundTransport => "mock_outbound_transport",
            Self::OidcPartner => "in_process_oidc_partner_idp",
            Self::SamlPartner => "in_process_saml_partner_idp",
            Self::FederatedKeys => "static_federated_key_resolver",
            Self::SamlVerifier => "pinned_saml_signature_verifier",
            Self::ChangeApplier => "counting_change_applier",
            Self::CustodianKeys => "in_process_custodian_keys",
            Self::Geolocation => "caller_supplied_geolocation",
        }
    }
}

/// Which stand-ins the checks of the current requirement have used.
#[derive(Debug, Default)]
pub(crate) struct DoublesUsed(Mutex<BTreeSet<Double>>);

impl DoublesUsed {
    fn record(&self, double: Double) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(double);
    }

    /// Records `double` and returns the proof of it that a type implementing a port holds.
    pub(crate) fn witness(self: &Arc<Self>, double: Double) -> Witness {
        self.record(double);
        Witness {
            double,
            used: Arc::clone(self),
        }
    }

    /// Records `double` and returns `value`, which is the stand-in or a part of it.
    pub(crate) fn stand_in<T>(&self, double: Double, value: T) -> T {
        self.record(double);
        value
    }

    /// Puts `value` into `request` where the host's layer would have put it.
    pub(crate) fn as_host<T, B>(&self, double: Double, request: &mut Request<B>, value: T)
    where
        T: Clone + Send + Sync + 'static,
    {
        self.record(double);
        request.extensions_mut().insert(value);
    }

    /// Puts `value` into every request `router` is sent, as the host's layer in front of it
    /// would.
    pub(crate) fn behind_host<T>(&self, double: Double, router: Router, value: T) -> Router
    where
        T: Clone + Send + Sync + 'static,
    {
        self.record(double);
        router.layer(axum::Extension(value))
    }

    /// What was used since the last call, which starts the record of the next requirement.
    pub(crate) fn take(&self) -> BTreeSet<Double> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Proof that a stand-in was recorded when it was made. A stand-in that outlives the
/// requirement it was made in says [`Witness::used`] whenever it is asked for something.
#[derive(Debug)]
pub(crate) struct Witness {
    double: Double,
    used: Arc<DoublesUsed>,
}

impl Witness {
    /// Records the stand-in again, for the requirement that is running now.
    pub(crate) fn used(&self) {
        self.used.record(self.double);
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;

    use super::*;

    /// The checks, as written, without their own tests.
    fn sources() -> Vec<(&'static str, &'static str)> {
        [
            ("control.rs", include_str!("control.rs")),
            ("federation.rs", include_str!("federation.rs")),
            ("fixture.rs", include_str!("fixture.rs")),
            ("gateway.rs", include_str!("gateway.rs")),
            ("identity.rs", include_str!("identity.rs")),
            ("mod.rs", include_str!("mod.rs")),
            ("oidc.rs", include_str!("oidc.rs")),
            ("pdp.rs", include_str!("pdp.rs")),
            ("policy.rs", include_str!("policy.rs")),
            ("serve_http.rs", include_str!("serve_http.rs")),
            ("webauthn.rs", include_str!("webauthn.rs")),
        ]
        .map(|(file, source)| {
            let end = source.find("\n#[cfg(test)]").unwrap_or(source.len());
            (file, &source[..end])
        })
        .to_vec()
    }

    /// The types of `source` that implement a trait other than the two that are not ports.
    fn port_implementations(source: &str) -> Vec<&str> {
        source
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("impl "))
            .filter_map(|rest| rest.split_once(" for "))
            .filter(|(implemented, _)| !["Drop", "std::fmt::Debug"].contains(implemented))
            .map(|(_, implementer)| {
                implementer
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .next()
                    .unwrap()
            })
            .collect()
    }

    /// The definition of `name` in `source`: from `struct name` to the end of its fields.
    fn definition<'a>(source: &'a str, name: &str) -> Option<&'a str> {
        let start = [format!("struct {name}("), format!("struct {name} {{")]
            .iter()
            .find_map(|opening| source.find(opening.as_str()))?;
        let rest = &source[start..];
        let end = [rest.find(");"), rest.find("\n}")]
            .into_iter()
            .flatten()
            .min()?;
        Some(&rest[..end])
    }

    #[test]
    fn every_stand_in_has_a_name_of_its_own() {
        let all = [
            Double::Session,
            Double::ImpersonationCaller,
            Double::PdpCaller,
            Double::PasskeyCaller,
            Double::Principal,
            Double::RequestBoundary,
            Double::AuditSink,
            Double::Upstream,
            Double::LegacyKeyStore,
            Double::ActionResolver,
            Double::NhiKeys,
            Double::LogoutOutbox,
            Double::DeploymentKeys,
            Double::SoftPasskey,
            Double::MasterKek,
            Double::OutboundSecretStore,
            Double::OutboundTransport,
            Double::OidcPartner,
            Double::SamlPartner,
            Double::FederatedKeys,
            Double::SamlVerifier,
            Double::ChangeApplier,
            Double::CustodianKeys,
            Double::Geolocation,
        ];
        let names: BTreeSet<&str> = all.iter().map(|double| double.name()).collect();
        assert_eq!(names.len(), all.len());
    }

    #[test]
    fn every_way_of_supplying_a_stand_in_leaves_a_trace() {
        let used = Arc::new(DoublesUsed::default());
        assert!(used.take().is_empty());

        let witness = used.witness(Double::AuditSink);
        assert_eq!(used.take(), BTreeSet::from([Double::AuditSink]));
        // Made in one requirement, asked in the next: recorded there as well.
        assert!(used.take().is_empty());
        witness.used();
        assert_eq!(used.take(), BTreeSet::from([Double::AuditSink]));

        assert_eq!(used.stand_in(Double::MasterKek, 7), 7);
        let mut request = Request::new(Body::empty());
        used.as_host(Double::Session, &mut request, 11_u8);
        assert_eq!(request.extensions().get::<u8>(), Some(&11));
        let _router = used.behind_host(Double::RequestBoundary, Router::new(), 13_u8);
        assert_eq!(
            used.take(),
            BTreeSet::from([Double::Session, Double::RequestBoundary, Double::MasterKek])
        );
    }

    #[test]
    fn a_type_that_implements_a_port_cannot_be_made_without_a_witness() {
        let mut seen = 0;
        for (file, source) in sources() {
            for implementer in port_implementations(source) {
                let definition = definition(source, implementer)
                    .unwrap_or_else(|| panic!("{file}: {implementer} is not defined there"));
                assert!(
                    definition.contains("Witness"),
                    "{file}: {implementer} implements a port without holding a Witness"
                );
                seen += 1;
            }
        }
        // The scan sees the implementations there are: it is not passing on nothing.
        assert!(seen >= 9, "{seen}");

        // And it does catch one that has none.
        let undeclared = "struct Quiet(Vec<u8>);\n\nimpl AuditSink for Quiet {\n}\n";
        assert_eq!(port_implementations(undeclared), ["Quiet"]);
        assert!(!definition(undeclared, "Quiet").unwrap().contains("Witness"));
        let declared = "struct Loud {\n    events: Vec<u8>,\n    recorded: Witness,\n}\n\n\
                        impl AuditSink for Loud {\n}\n";
        assert!(definition(declared, "Loud").unwrap().contains("Witness"));
    }

    #[test]
    fn nothing_enters_a_request_or_a_router_except_through_this_module() {
        // The ways a value gets into a request or in front of a router.
        let injections = ["extensions_mut()", ".extension(", ".layer("];
        for (file, source) in sources() {
            for (number, line) in source.lines().enumerate() {
                for injection in injections {
                    assert!(
                        !line.contains(injection),
                        "{file}:{}: `{injection}` bypasses the record of stand-ins",
                        number + 1
                    );
                }
            }
        }
        // The scan reads the files it means to: each of them drives requests.
        for (file, source) in sources() {
            assert!(source.len() > 1000, "{file}");
        }
    }

    /// A principal written out in the checks is handed to a service as it is. Each of these
    /// places goes through [`DoublesUsed::stand_in`] or [`DoublesUsed::as_host`]; a new one
    /// has to as well, and is then counted here.
    #[test]
    fn every_principal_written_out_in_the_checks_is_accounted_for() {
        let expected = [
            ("control.rs", 1),
            ("federation.rs", 1),
            ("gateway.rs", 1),
            ("pdp.rs", 1),
            ("webauthn.rs", 1),
        ];
        for (file, source) in sources() {
            let written = source
                .lines()
                .filter(|line| line.contains("Principal {") && !line.contains("fn "))
                .count();
            let accounted = expected
                .iter()
                .find(|(name, _)| *name == file)
                .map_or(0, |(_, count)| *count);
            assert_eq!(written, accounted, "{file}");
        }
    }
}
