//! Keeps upstream connections away from internal addresses, also after a DNS lookup.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use gateway_core::{
    address_scope, check_upstream_url, is_localhost_name, is_metadata_hostname, AddressScope,
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::Url;

use crate::error::ProxyError;

/// Checks an upstream URL. `allow_local` opens loopback and private addresses, and plain `http://` to
/// them.
pub fn validate_upstream_url(raw_url: &str, allow_local: bool) -> Result<Url, ProxyError> {
    Ok(check_upstream_url(raw_url, allow_local)?)
}

/// Whether no upstream can use the address, not even a local one.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    address_scope(ip) == AddressScope::Forbidden
}

/// Resolves an upstream name, and refuses an answer with an address that the upstream must not reach.
/// It runs for each new connection, so a changed DNS answer cannot pass the check of the URL.
#[derive(Debug, Clone, Copy)]
pub struct SsrfDnsResolver {
    widest_scope: AddressScope,
}

impl SsrfDnsResolver {
    pub fn new(allow_local: bool) -> Self {
        Self {
            widest_scope: if allow_local {
                AddressScope::Internal
            } else {
                AddressScope::Public
            },
        }
    }

    pub async fn lookup(self, host: &str) -> io::Result<Vec<SocketAddr>> {
        let refused = |what: String| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("SSRF protection refused {what}"),
            )
        };
        if is_metadata_hostname(host) {
            return Err(refused(format!("the metadata host \"{host}\"")));
        }
        let addresses: Vec<SocketAddr> = if is_localhost_name(host) {
            // Never ask DNS for these names (RFC 6761), because the answer could be another machine.
            [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]
            .map(|ip| SocketAddr::new(ip, 0))
            .to_vec()
        } else {
            tokio::net::lookup_host((host, 0)).await?.collect()
        };
        match addresses
            .iter()
            .find(|address| address_scope(address.ip()) > self.widest_scope)
        {
            Some(address) => Err(refused(format!("{} for host \"{host}\"", address.ip()))),
            None => Ok(addresses),
        }
    }
}

impl Resolve for SsrfDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = *self;
        Box::pin(async move {
            let addresses = resolver.lookup(name.as_str()).await?;
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn localhost_names_lead_to_loopback_only_and_not_for_remote_upstreams() {
        for host in ["localhost", "api.localhost", "LLM.LocalHost."] {
            let found = SsrfDnsResolver::new(true).lookup(host).await.unwrap();
            assert!(!found.is_empty());
            assert!(
                found.iter().all(|a| a.ip().is_loopback()),
                "{host}: {found:?}"
            );
            assert!(SsrfDnsResolver::new(false).lookup(host).await.is_err());
        }
    }

    #[tokio::test]
    async fn each_answer_is_checked_against_the_scope_of_the_upstream() {
        // The system resolver returns an address literal as it is, so this works without a network.
        for (address, remote, local) in [
            ("8.8.8.8", true, true),
            ("10.0.0.5", false, true),
            ("127.0.0.1", false, true),
            ("100.64.0.1", false, true),
            ("fd00::1", false, true),
            ("169.254.169.254", false, false),
            ("fd00:ec2::254", false, false),
            ("0.0.0.0", false, false),
        ] {
            for (allow_local, is_allowed) in [(false, remote), (true, local)] {
                let result = SsrfDnsResolver::new(allow_local).lookup(address).await;
                assert_eq!(result.is_ok(), is_allowed, "{address} {allow_local}");
            }
        }
        for host in ["metadata.google.internal", "metadata"] {
            assert!(SsrfDnsResolver::new(true).lookup(host).await.is_err());
        }
    }
}
