//! Where the enterprise broker may send a request: the SSRF guard of every discovery, token
//! and JWKS URL.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sso_domain::is_public_ip;

use crate::Error;

const MAX_URL_LEN: usize = 2048;
/// Names that never leave the machine or the site, whatever a resolver says.
const INTERNAL_SUFFIXES: [&str; 3] = ["localhost", "local", "internal"];

/// Which destinations an outbound URL may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutboundPolicy {
    /// `https://` to a public host only. The production policy and the default.
    #[default]
    PublicHttpsOnly,
    /// As [`Self::PublicHttpsOnly`], and also `http://` or `https://` to a loopback IP
    /// literal (`127.0.0.0/8`, `[::1]`). For tests against a mock identity provider on this
    /// machine; never configure it in a deployment.
    LoopbackTestMode,
}

/// NAT64: the last 32 bits of `64:ff9b::/96` are the IPv4 address that is reached.
const NAT64: Ipv6Addr = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0);

/// Whether `ip` is an address no identity provider lives at: one that is not public
/// ([`is_public_ip`]). An IPv4-mapped or NAT64 address is judged by the IPv4 address in it:
/// a host with IPv6 only reaches every IPv4 provider through NAT64.
///
/// [`check_outbound_url`] applies it to IP literals. A transport must apply it to every
/// address a host name resolves to and connect only to an address it checked, or a DNS
/// answer can point a public name at an internal address.
#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    let reached = match ip {
        IpAddr::V6(v6) if v6.segments()[..6] == NAT64.segments()[..6] => {
            let [.., a, b, c, d] = v6.octets();
            IpAddr::V4(Ipv4Addr::new(a, b, c, d))
        }
        ip => ip.to_canonical(),
    };
    !is_public_ip(reached)
}

/// A DNS name that can only be a public one: at least two labels of letters, digits and
/// hyphens, the last starting with a letter. That refuses the numeric spellings some
/// resolvers read as an IPv4 address (`2130706433`, `127.1`, `0x7f.0.0.1`).
fn is_public_dns_name(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let well_formed = |label: &&str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let last = labels.last().copied().unwrap_or_default();
    host.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(well_formed)
        && last.starts_with(|first: char| first.is_ascii_alphabetic())
        && !INTERNAL_SUFFIXES
            .iter()
            .any(|suffix| last.eq_ignore_ascii_case(suffix))
}

/// Checks that `url` may be requested under `policy`.
///
/// Refused: any scheme but `https` (and `http` to a loopback literal in
/// [`OutboundPolicy::LoopbackTestMode`]), user info, fragments, whitespace, control and
/// non-ASCII characters, backslashes, a malformed port, IP literals for which
/// [`is_forbidden_ip`] holds, and host names that are not public DNS names.
///
/// # Errors
/// [`Error::OutboundUrlRefused`] naming the rule that refused.
pub fn check_outbound_url(url: &str, policy: OutboundPolicy) -> Result<(), Error> {
    let refused = |rule| Err(Error::OutboundUrlRefused(rule));
    let unsafe_byte = |b: u8| b <= b' ' || b >= 0x7f || matches!(b, b'\\' | b'#');
    if url.len() > MAX_URL_LEN || url.bytes().any(unsafe_byte) {
        return refused("malformed URL");
    }
    let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (None, Some(rest)) => (false, rest),
        (None, None) => return refused("scheme"),
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.contains('@') {
        return refused("user info");
    }
    let (host, port, bracketed) = match authority.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((host, "")) => (host, None, true),
            Some((host, port)) if port.starts_with(':') => (host, Some(&port[1..]), true),
            _ => return refused("host"),
        },
        None => match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port), false),
            None => (authority, None, false),
        },
    };
    if port.is_some_and(|port| port.parse::<u16>().map_or(true, |port| port == 0)) {
        return refused("port");
    }
    let ip = if bracketed {
        match host.parse::<Ipv6Addr>() {
            Ok(ip) => Some(IpAddr::V6(ip)),
            Err(_) => return refused("host"),
        }
    } else {
        host.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
    };
    match ip {
        Some(ip) if policy == OutboundPolicy::LoopbackTestMode && ip.is_loopback() => Ok(()),
        Some(ip) if is_forbidden_ip(ip) => refused("address is not public"),
        Some(_) if https => Ok(()),
        None if https && is_public_dns_name(host) => Ok(()),
        None if https => refused("host is not a public DNS name"),
        _ => refused("HTTPS is required"),
    }
}
