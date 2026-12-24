use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use gateway_core::{is_retired_provider, GuardError};
use url::Url;

use crate::error::ProxyError;

const METADATA_HOSTNAMES: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.com",
    "metadata",
];

const METADATA_IPV4_ADDRS: &[Ipv4Addr] = &[
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 23),
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(192, 0, 0, 192),
];

/// AWS IPv6 instance metadata address (`fd00:ec2::254`).
const AWS_METADATA_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

pub fn is_loopback_host(host: &str) -> bool {
    let lower = strip_brackets(host).to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        };
    }
    false
}

/// Returns true when the IP address targets a cloud instance metadata endpoint
/// (including IPv4-mapped IPv6 and IPv4-compatible IPv6 forms).
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6 == AWS_METADATA_IPV6 {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ipv4(mapped);
            }
            if let Some(compat) = v6.to_ipv4() {
                return is_blocked_ipv4(compat);
            }
            false
        }
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    METADATA_IPV4_ADDRS.contains(&v4)
}

fn strip_brackets(host: &str) -> &str {
    let trimmed = host.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
}

fn parse_non_canonical_ipv4(host: &str) -> Option<Ipv4Addr> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Single-integer decimal / hex / octal IPv4 (e.g. 2852039166, 0xa9fea9fe, 025177524776)
    if !trimmed.contains('.') {
        let val = parse_u32_any_radix(trimmed)?;
        return Some(Ipv4Addr::from(val));
    }

    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }

    let mut parsed_parts = Vec::with_capacity(parts.len());
    for part in &parts {
        let val = parse_u32_any_radix(part)?;
        parsed_parts.push(val);
    }

    let addr = match parsed_parts.as_slice() {
        [a] => Ipv4Addr::from(*a),
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => Ipv4Addr::from((*a << 24) | *b),
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => {
            Ipv4Addr::from((*a << 24) | (*b << 16) | *c)
        }
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            Ipv4Addr::new(*a as u8, *b as u8, *c as u8, *d as u8)
        }
        _ => return None,
    };
    Some(addr)
}

fn parse_u32_any_radix(part: &str) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex_digits) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        return u32::from_str_radix(hex_digits, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') && part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return u32::from_str_radix(part, 8).ok();
    }
    if part.bytes().all(|b| b.is_ascii_digit()) {
        return part.parse::<u32>().ok();
    }
    None
}

fn is_non_canonical_ipv4_encoding(host: &str) -> bool {
    let trimmed = strip_brackets(host);
    if trimmed.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    parse_non_canonical_ipv4(trimmed).is_some()
}

fn extract_raw_host(raw: &str) -> Option<&str> {
    let after_scheme = raw.split_once("://").map(|(_, rest)| rest).unwrap_or(raw);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let end = bracketed.find(']')?;
        return Some(&host_port[..=end + 1]);
    }
    Some(host_port.split(':').next().unwrap_or(host_port))
}

/// Validates an upstream URL for SSRF protection, metadata blocking, retired hosts,
/// and HTTPS enforcement for remote endpoints.
pub fn validate_upstream_url(raw_url: &str, allow_http_local: bool) -> Result<Url, ProxyError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::InvalidUrl("URL must not be empty".to_string()));
    }

    // Check raw host before `url::Url` canonicalization so decimal/octal/hex IPv4
    // bypass attempts are always rejected clearly.
    if let Some(raw_host) = extract_raw_host(trimmed) {
        let unbracketed = strip_brackets(raw_host);
        if is_non_canonical_ipv4_encoding(unbracketed) {
            return Err(ProxyError::SsrfBlocked {
                host: unbracketed.to_string(),
                reason: "non-canonical IPv4 encoding (decimal/octal/hex/shortened) is forbidden"
                    .to_string(),
            });
        }
    }

    let parsed = Url::parse(trimmed).map_err(|_| ProxyError::InvalidUrl("malformed URL".into()))?;

    let host = parsed
        .host_str()
        .ok_or_else(|| ProxyError::InvalidUrl("URL must contain a host".to_string()))?;
    let host_unbracketed = strip_brackets(host).trim_end_matches('.');
    let lower_host = host_unbracketed.to_ascii_lowercase();

    if is_retired_provider(&lower_host) {
        return Err(ProxyError::Guard(GuardError::RetiredProvider {
            provider: lower_host,
            message: "Kimi and Moonshot hosts are retired and rejected by policy.".to_string(),
        }));
    }

    if METADATA_HOSTNAMES.contains(&lower_host.as_str()) {
        return Err(ProxyError::SsrfBlocked {
            host: lower_host,
            reason: "cloud metadata hostname is blocked".to_string(),
        });
    }

    if is_non_canonical_ipv4_encoding(host_unbracketed) {
        return Err(ProxyError::SsrfBlocked {
            host: host_unbracketed.to_string(),
            reason: "non-canonical IPv4 encoding is blocked".to_string(),
        });
    }

    if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(ProxyError::SsrfBlocked {
                host: host_unbracketed.to_string(),
                reason: "cloud metadata IP address is blocked".to_string(),
            });
        }
    }

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            if allow_http_local || is_loopback_host(host_unbracketed) {
                Ok(parsed)
            } else {
                Err(ProxyError::InsecureScheme(
                    "remote upstream URLs must use https://".to_string(),
                ))
            }
        }
        other => Err(ProxyError::InsecureScheme(format!(
            "unsupported URL scheme \"{other}\"; only https (or http for local/loopback) is allowed"
        ))),
    }
}
