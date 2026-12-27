//! Which IP addresses are on the public internet.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The IPv4 blocks that are not: base address and prefix length.
const NOT_PUBLIC_V4: [(Ipv4Addr, u32); 16] = [
    (Ipv4Addr::UNSPECIFIED, 8),            // "this" network
    (Ipv4Addr::new(10, 0, 0, 0), 8),       // private
    (Ipv4Addr::new(100, 64, 0, 0), 10),    // carrier-grade NAT
    (Ipv4Addr::new(127, 0, 0, 0), 8),      // loopback
    (Ipv4Addr::new(168, 63, 129, 16), 32), // the platform services of Azure
    (Ipv4Addr::new(169, 254, 0, 0), 16),   // link-local, cloud metadata included
    (Ipv4Addr::new(172, 16, 0, 0), 12),    // private
    (Ipv4Addr::new(192, 0, 0, 0), 24),     // protocol assignments
    (Ipv4Addr::new(192, 0, 2, 0), 24),     // documentation
    (Ipv4Addr::new(192, 88, 99, 0), 24),   // 6to4 relays
    (Ipv4Addr::new(192, 168, 0, 0), 16),   // private
    (Ipv4Addr::new(198, 18, 0, 0), 15),    // benchmarking
    (Ipv4Addr::new(198, 51, 100, 0), 24),  // documentation
    (Ipv4Addr::new(203, 0, 113, 0), 24),   // documentation
    (Ipv4Addr::new(224, 0, 0, 0), 4),      // multicast
    (Ipv4Addr::new(240, 0, 0, 0), 4),      // reserved, broadcast included
];

/// Native global unicast: the only IPv6 block that is public, but for [`NOT_PUBLIC_V6`].
const GLOBAL_UNICAST_V6: (Ipv6Addr, u32) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);

/// The blocks of [`GLOBAL_UNICAST_V6`] that are not public.
const NOT_PUBLIC_V6: [(Ipv6Addr, u32); 4] = [
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23), // protocol assignments, Teredo included
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32), // documentation
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16), // 6to4, embeds an IPv4 address
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20), // documentation
];

fn in_v4(ip: Ipv4Addr, (base, prefix): (Ipv4Addr, u32)) -> bool {
    (ip.to_bits() ^ base.to_bits()) >> (32 - prefix) == 0
}

fn in_v6(ip: Ipv6Addr, (base, prefix): (Ipv6Addr, u32)) -> bool {
    (ip.to_bits() ^ base.to_bits()) >> (128 - prefix) == 0
}

/// Whether `ip` is a globally routable unicast address: one the server may connect to on
/// behalf of somebody else.
///
/// IPv4 is public but for its special-purpose blocks. IPv6 is not public but for native
/// global unicast, `2000::/3`, without the special-purpose blocks in it. So every form that
/// carries an IPv4 address is refused, whatever address it carries: IPv4-mapped
/// `::ffff:0:0/96`, NAT64 `64:ff9b::/96` and 6to4. A caller that wants one of them judged by
/// the address in it takes that out first.
#[must_use]
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !NOT_PUBLIC_V4.iter().any(|block| in_v4(ip, *block)),
        IpAddr::V6(ip) => {
            in_v6(ip, GLOBAL_UNICAST_V6) && !NOT_PUBLIC_V6.iter().any(|block| in_v6(ip, *block))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_public_ip;

    fn public(ip: &str) -> bool {
        is_public_ip(ip.parse().unwrap())
    }

    /// The first and the last address of each block, and the ones just outside it: `!` marks
    /// a neighbour that is in another block of the table, `-` one that does not exist.
    #[test]
    fn every_block_ends_where_it_says() {
        for case in [
            "- 0.0.0.0 0.255.255.255 1.0.0.0",
            "9.255.255.255 10.0.0.0 10.255.255.255 11.0.0.0",
            "100.63.255.255 100.64.0.0 100.127.255.255 100.128.0.0",
            "126.255.255.255 127.0.0.0 127.255.255.255 128.0.0.0",
            "168.63.129.15 168.63.129.16 168.63.129.16 168.63.129.17",
            "169.253.255.255 169.254.0.0 169.254.255.255 169.255.0.0",
            "172.15.255.255 172.16.0.0 172.31.255.255 172.32.0.0",
            "191.255.255.255 192.0.0.0 192.0.0.255 192.0.1.0",
            "192.0.1.255 192.0.2.0 192.0.2.255 192.0.3.0",
            "192.88.98.255 192.88.99.0 192.88.99.255 192.88.100.0",
            "192.167.255.255 192.168.0.0 192.168.255.255 192.169.0.0",
            "198.17.255.255 198.18.0.0 198.19.255.255 198.20.0.0",
            "198.51.99.255 198.51.100.0 198.51.100.255 198.51.101.0",
            "203.0.112.255 203.0.113.0 203.0.113.255 203.0.114.0",
            "223.255.255.255 224.0.0.0 239.255.255.255 !240.0.0.0",
            "!239.255.255.255 240.0.0.0 255.255.255.255 -",
            "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff 2001:: \
             2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff 2001:200::",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff 2001:db8:: \
             2001:db8:ffff:ffff:ffff:ffff:ffff:ffff 2001:db9::",
            "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff 2002:: \
             2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff 2003::",
            "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff 3fff:: \
             3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff 3fff:1000::",
        ] {
            let ips: Vec<&str> = case.split_whitespace().collect();
            let [before, first, last, after] = ips[..] else {
                panic!("{case}")
            };
            assert!(!public(first) && !public(last), "{case}");
            for outside in [before, after] {
                match outside.strip_prefix('!') {
                    Some(other) => assert!(!public(other), "{case}"),
                    None => assert!(outside == "-" || public(outside), "{case}"),
                }
            }
        }
    }

    #[test]
    fn ipv6_is_public_in_global_unicast_only() {
        let last = "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
        for ip in ["2000::", last, "2606:4700:4700::1111", "2a00:1450:4001::1"] {
            assert!(public(ip), "{ip}");
        }
        for ip in "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 4000:: :: ::1 ::8.8.8.8 \
             ::ffff:8.8.8.8 ::ffff:10.0.0.1 64:ff9b::808:808 64:ff9b:1::1 100::1 2001::1 \
             2002:808:808::1 fc00::1 fd00:ec2::254 fe80::1 febf::1 fec0::1 feff::1 ff02::1"
            .split_whitespace()
        {
            assert!(!public(ip), "{ip}");
        }
    }
}
