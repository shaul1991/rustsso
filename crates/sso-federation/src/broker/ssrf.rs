//! Where the enterprise broker may send a request: the SSRF guard of every discovery, token
//! and JWKS URL.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

/// Whether `ip` is an address no identity provider lives at: loopback, private, link-local
/// (the cloud metadata address `169.254.169.254` included), carrier-grade NAT, multicast,
/// reserved and documentation ranges, and every IPv6 form that embeds such an IPv4 address.
///
/// [`check_outbound_url`] applies it to IP literals. A transport must apply it to every
/// address a host name resolves to and connect only to an address it checked, or a DNS
/// answer can point a public name at an internal address.
#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => forbidden_v4(ip),
        IpAddr::V6(ip) => forbidden_v6(ip),
    }
}

fn forbidden_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..20).contains(&b))
}

fn forbidden_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`, which covers `::` and
    // `::1`) and NAT64 (`64:ff9b::/96`) all reach the embedded IPv4 address.
    let embeds_v4 = (s[..5] == [0; 5] && (s[5] == 0 || s[5] == 0xffff))
        || (s[..6] == [0x64, 0xff9b, 0, 0, 0, 0]);
    if embeds_v4 {
        let (high, low) = (s[6].to_be_bytes(), s[7].to_be_bytes());
        return forbidden_v4(Ipv4Addr::new(high[0], high[1], low[0], low[1]));
    }
    ip.is_multicast()
        || s[0] & 0xfe00 == 0xfc00 // unique local, fc00::/7
        || s[0] & 0xff80 == 0xfe80 // link-local and site-local, fe80::/9
        || s[0] == 0x2002 // 6to4, embeds an IPv4 address
        || (s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8)) // Teredo & co., documentation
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
