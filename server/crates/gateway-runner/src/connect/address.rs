//! IP address rules that keep a tunnel off private and metadata networks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Cloud metadata services outside the link-local range.
const METADATA_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(168, 63, 129, 16),
    Ipv4Addr::new(192, 0, 0, 192),
];

/// Maps an IPv4 address written as IPv6 back to IPv4, so one rule set covers both spellings.
pub(super) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// True for addresses that no tunnel may reach, not even one to a configured local endpoint.
pub(super) fn is_forbidden(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.octets()[0] == 0
                || v4.is_multicast()
                || v4.is_broadcast()
                || METADATA_V4.contains(&v4)
        }
        IpAddr::V6(v6) => {
            let head = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                || head[0] & 0xffc0 == 0xfe80
                // fd00:ec2::/32 holds the AWS metadata and pod identity services.
                || (head[0] == 0xfd00 && head[1] == 0x0ec2)
        }
    }
}

/// True for addresses on the public internet.
pub(super) fn is_public(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => !is_forbidden(ip) && !is_special_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_special_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_documentation()
        || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT
        || (a, b, c) == (192, 0, 0)
        || (a, b, c) == (192, 88, 99) // 6to4 relay
        || (a == 198 && (18..20).contains(&b)) // benchmarking
        || a >= 240
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    // Only 2000::/3 is global unicast. The exclusions embed IPv4 or are reserved.
    a & 0xe000 == 0x2000
        && !(a == 0x2001 && b < 0x0200) // protocol assignments, with Teredo
        && !(a == 0x2001 && b == 0x0db8) // documentation
        && a != 0x2002 // 6to4
        && !(a == 0x3fff && b < 0x1000) // documentation
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("valid test address")
    }

    #[test]
    fn metadata_and_link_local_addresses_are_always_forbidden() {
        for raw in [
            "169.254.169.254",
            "169.254.170.2",
            "::ffff:169.254.169.254",
            "fe80::1",
            "fd00:ec2::254",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.0.192",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(is_forbidden(ip(raw)), "{raw}");
            assert!(!is_public(ip(raw)), "{raw}");
        }
    }

    #[test]
    fn private_and_reserved_addresses_are_not_public() {
        for raw in [
            "10.0.0.1",
            "127.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "198.18.0.1",
            "192.0.2.1",
            "240.0.0.1",
            "::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "fc00::1",
            "2001::1",
            "2001:db8::1",
            "2002:a00:1::1",
            "3fff::1",
        ] {
            assert!(!is_public(ip(raw)), "{raw}");
        }
    }

    #[test]
    fn ordinary_addresses_are_public() {
        for raw in [
            "1.1.1.1",
            "160.79.104.10",
            "2606:4700::6810:1",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(ip(raw)), "{raw}");
        }
    }
}
