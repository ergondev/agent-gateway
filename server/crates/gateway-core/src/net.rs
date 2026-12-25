//! Address rules for upstream URLs. The configuration check, the proxy and its DNS resolver share them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;
use url::Url;

use crate::guard::is_retired_provider;

const METADATA_HOSTNAMES: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.com",
    "metadata",
    "instance-data.ec2.internal",
];

/// Metadata addresses outside the link-local range.
const METADATA_IPV4: &[Ipv4Addr] = &[
    Ipv4Addr::new(168, 63, 129, 16),
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(192, 0, 0, 192),
];

const METADATA_IPV6: &[Ipv6Addr] = &[
    // AWS instance metadata and EKS Pod Identity.
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023),
    // Google Cloud.
    Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
];

/// Where an address leads. The order is from open to closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AddressScope {
    Public,
    /// Loopback, private, unique local, carrier-grade NAT and other networks behind the public internet.
    /// Only local upstreams can use it.
    Internal,
    /// Cloud metadata, link-local, unspecified, multicast and reserved. No upstream can use it.
    Forbidden,
}

pub fn address_scope(ip: IpAddr) -> AddressScope {
    match ip {
        IpAddr::V4(v4) => ipv4_scope(v4),
        IpAddr::V6(v6) => ipv6_scope(v6),
    }
}

fn ipv4_scope(ip: Ipv4Addr) -> AddressScope {
    let [a, b, c, _] = ip.octets();
    // Linux connects 0.0.0.0/8 to the local host. 224/3 is multicast and reserved space.
    if a == 0 || a >= 224 || ip.is_link_local() || METADATA_IPV4.contains(&ip) {
        AddressScope::Forbidden
    } else if ip.is_loopback()
        || ip.is_private()
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..20).contains(&b))
    {
        AddressScope::Internal
    } else {
        AddressScope::Public
    }
}

fn ipv6_scope(ip: Ipv6Addr) -> AddressScope {
    let first = ip.segments()[0];
    if ip.is_unspecified()
        || ip.is_multicast()
        || first & 0xffc0 == 0xfe80
        || METADATA_IPV6.contains(&ip)
    {
        return AddressScope::Forbidden;
    }
    // fc00::/7 is unique local, and fec0::/10 is its old site-local form.
    if ip.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfec0 {
        return AddressScope::Internal;
    }
    embedded_ipv4(ip)
        .map(ipv4_scope)
        .max()
        .unwrap_or(AddressScope::Public)
}

/// The IPv4 addresses that a translation or tunnel can reach through an IPv6 address.
fn embedded_ipv4(ip: Ipv6Addr) -> impl Iterator<Item = Ipv4Addr> {
    let s = ip.segments();
    let pair = |high: u16, low: u16| Ipv4Addr::from((u32::from(high) << 16) | u32::from(low));
    let found = match s {
        // Compatible, mapped and translated forms.
        [0, 0, 0, 0, 0, 0, high, low]
        | [0, 0, 0, 0, 0, 0xffff, high, low]
        | [0, 0, 0, 0, 0xffff, 0, high, low]
        // NAT64, with the well-known and the local-use prefix.
        | [0x0064, 0xff9b, 0, 0, 0, 0, high, low]
        | [0x0064, 0xff9b, 1, _, _, _, high, low] => [Some(pair(high, low)), None],
        // 6to4.
        [0x2002, high, low, ..] => [Some(pair(high, low)), None],
        // Teredo has a server address and an inverted client address.
        [0x2001, 0, high, low, _, _, client_high, client_low] => [
            Some(pair(high, low)),
            Some(pair(!client_high, !client_low)),
        ],
        _ => [None, None],
    };
    found.into_iter().flatten()
}

/// Whether the name is `localhost` or below `.localhost`. A resolver must send it to loopback only.
pub fn is_localhost_name(host: &str) -> bool {
    let host = normalize_host(host);
    host == "localhost" || host.ends_with(".localhost")
}

pub fn is_metadata_hostname(host: &str) -> bool {
    METADATA_HOSTNAMES.contains(&normalize_host(host).as_str())
}

/// Lowercase, without IPv6 brackets and without the final dot.
fn normalize_host(host: &str) -> String {
    let host = host.trim();
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UpstreamUrlError {
    #[error("{0}")]
    Invalid(&'static str),

    #[error("{0}")]
    InsecureScheme(&'static str),

    #[error("host \"{host}\" is not allowed: {reason}")]
    Blocked { host: String, reason: &'static str },

    #[error("Kimi and Moonshot hosts are retired and rejected by policy.")]
    Retired { host: String },
}

/// Checks the scheme and the host of an upstream URL.
///
/// `allow_local` is for upstreams that run on the local host or a private network. It opens loopback and
/// private addresses, and plain `http://` to them. A host name still needs the DNS check of the proxy.
pub fn check_upstream_url(raw: &str, allow_local: bool) -> Result<Url, UpstreamUrlError> {
    let raw = raw.trim();
    // The URL parser turns `0xa9fea9fe` into `169.254.169.254`, so look at the text first.
    if let Some(host) = raw_host(raw) {
        if is_unusual_ipv4(host) {
            return Err(UpstreamUrlError::Blocked {
                host: host.to_string(),
                reason: "write an IPv4 address as four decimal numbers",
            });
        }
    }

    let url = Url::parse(raw).map_err(|_| UpstreamUrlError::Invalid("the URL is malformed"))?;
    if !matches!(url.scheme(), "https" | "http") {
        return Err(UpstreamUrlError::InsecureScheme(
            "an upstream URL must use https://, or http:// for a local upstream",
        ));
    }
    let host = match url.host_str() {
        Some(host) => normalize_host(host),
        None => return Err(UpstreamUrlError::Invalid("the URL has no host")),
    };
    if is_retired_provider(&host) {
        return Err(UpstreamUrlError::Retired { host });
    }
    if is_metadata_hostname(&host) {
        return Err(UpstreamUrlError::Blocked {
            host,
            reason: "it is a cloud metadata service",
        });
    }

    let address = host.parse::<IpAddr>().ok();
    let scope = match address {
        Some(ip) => address_scope(ip),
        None if is_localhost_name(&host) => AddressScope::Internal,
        None => AddressScope::Public,
    };
    match scope {
        AddressScope::Forbidden => {
            return Err(UpstreamUrlError::Blocked {
                host,
                reason: "it is a metadata, link-local or reserved address",
            })
        }
        AddressScope::Internal if !allow_local => {
            return Err(UpstreamUrlError::Blocked {
                host,
                reason:
                    "only the local_llm and basalt providers can use a loopback or private address",
            })
        }
        _ => {}
    }

    if url.scheme() == "http" && !(allow_local && is_private_network(&host, address)) {
        return Err(UpstreamUrlError::InsecureScheme(
            "an upstream URL must use https://; only local upstreams on a loopback or private address can use http://",
        ));
    }
    Ok(url)
}

/// Whether plain `http://` stays on this host or on a private network.
fn is_private_network(host: &str, address: Option<IpAddr>) -> bool {
    let Some(address) = address else {
        return is_localhost_name(host);
    };
    match address.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

fn raw_host(raw: &str) -> Option<&str> {
    let rest = raw.split_once("://").map_or(raw, |(_, rest)| rest);
    let authority = rest.split(['/', '\\', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host_port.starts_with('[') {
        return None;
    }
    host_port.split(':').next()
}

/// Whether the URL parser reads the host as an IPv4 address although it is not in dotted decimal form.
fn is_unusual_ipv4(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    match Url::parse(&format!("http://{host}/")) {
        Ok(url) => matches!(url.host(), Some(url::Host::Ipv4(_))),
        // The parser refuses numbers that are out of range, such as `1.2.3.999`.
        Err(_) => host.split('.').all(is_number),
    }
}

fn is_number(part: &str) -> bool {
    let hex = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"));
    match hex {
        Some(digits) => digits.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(ip: &str) -> AddressScope {
        address_scope(ip.parse().unwrap())
    }

    #[test]
    fn classifies_addresses_and_their_embedded_forms() {
        for ip in [
            "0.0.0.0",
            "169.254.169.254",
            "169.254.170.2",
            "168.63.129.16",
            "100.100.100.200",
            "192.0.0.192",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "fe80::1",
            "ff02::1",
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd20:ce::254",
            "::169.254.169.254",
            "::ffff:169.254.169.254",
            "::ffff:0:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::169.254.169.254",
            "2002:a9fe:a9fe::1",
            "2001:0:a9fe:a9fe::",
            // Teredo client 169.254.169.254, inverted.
            "2001:0:808:808:0:0:5601:5601",
        ] {
            assert_eq!(scope(ip), AddressScope::Forbidden, "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "127.255.0.9",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.2",
            "100.64.0.1",
            "100.127.255.255",
            "198.18.0.1",
            "::1",
            "fc00::1",
            "fdff::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "64:ff9b::10.0.0.5",
            "2002:0a00:0005::1",
        ] {
            assert_eq!(scope(ip), AddressScope::Internal, "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "192.0.1.1",
            "2606:4700::1111",
            "64:ff9b::8.8.8.8",
        ] {
            assert_eq!(scope(ip), AddressScope::Public, "{ip}");
        }
    }

    #[test]
    fn remote_upstreams_need_https_to_a_public_host() {
        for url in [
            "https://api.openai.com/v1",
            "https://8.8.8.8/v1",
            "https://api.openai.com./v1",
        ] {
            assert!(check_upstream_url(url, false).is_ok(), "{url}");
        }
        for url in [
            "http://api.openai.com/v1",
            "http://127.0.0.1:8000",
            "https://127.0.0.1:8000",
            "http://localhost:8000",
            "https://localhost.:8000",
            "https://api.localhost",
            "https://10.0.0.5",
            "https://172.16.0.1",
            "https://192.168.1.2",
            "https://100.64.0.1",
            "https://[::1]:8000",
            "https://[fd00::1]",
            "https://[::ffff:10.0.0.5]",
            "https://0.0.0.0",
            "https://169.254.169.254",
            "https://metadata.google.internal.",
            "https://2130706433",
            "https://127.1",
            "https://0x7f.0.0.1",
            "https://user@0177.0.0.1:8000",
            "ftp://api.openai.com",
            "https://",
            "api.openai.com",
        ] {
            assert!(check_upstream_url(url, false).is_err(), "{url}");
        }
    }

    #[test]
    fn local_upstreams_can_use_private_addresses_but_never_metadata() {
        for url in [
            "http://127.0.0.1:8000/v1",
            "http://localhost:8000",
            "http://vllm.localhost:8000",
            "http://[::1]:8000",
            "http://10.0.0.5:8000",
            "http://[fd00::1]:8000",
            "https://100.64.0.1",
            "https://llm.example.com",
        ] {
            assert!(check_upstream_url(url, true).is_ok(), "{url}");
        }
        for url in [
            "http://8.8.8.8:8000",
            "http://llm.example.com",
            "http://100.64.0.1",
            "http://0.0.0.0:8000",
            "http://169.254.169.254",
            "http://[::ffff:a9fe:a9fe]",
            "http://2852039166",
            "http://169.254.43518",
            "http://metadata",
        ] {
            assert!(check_upstream_url(url, true).is_err(), "{url}");
        }
    }
}
