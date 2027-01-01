//! Requests to addresses a customer typed in: they may reach the internet, never this host or its networks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::Url;

/// An https address by name; the name is checked again when it resolves.
pub fn is_outside(address: &str) -> bool {
    Url::parse(address).is_ok_and(|url| {
        url.scheme() == "https" && matches!(url.host(), Some(url::Host::Domain(_))) && url.username().is_empty() && url.password().is_none()
    })
}

pub struct OutsideOnly;

impl Resolve for OutsideOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.filter(|found| is_public(found.ip())).collect();
            if found.is_empty() {
                return Err(format!("{} has no public address", name.as_str()).into());
            }
            Ok::<Addrs, Box<dyn std::error::Error + Send + Sync>>(Box::new(found.into_iter()))
        })
    }
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or_else(|| is_public_v6(ip), is_public_v4),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let shared = a == 100 && (64..128).contains(&b);
    let benchmarks = a == 198 && (18..20).contains(&b);
    let reserved = a == 0 || a >= 224 || (a, b, c) == (192, 0, 0);
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_documentation() || shared || benchmarks || reserved)
}

/// Only global unicast, without the ranges that carry an IPv4 address inside (Teredo, 6to4).
fn is_public_v6(ip: Ipv6Addr) -> bool {
    let [first, second, ..] = ip.segments();
    first & 0xe000 == 0x2000 && first != 0x2002 && !(first == 0x2001 && (second < 0x200 || second == 0x0db8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_are_reached() {
        for inside in [
            "127.0.0.1", "10.1.2.3", "172.17.0.1", "192.168.1.1", "169.254.169.254", "100.100.1.1", "0.0.0.0", "224.0.0.1",
            "255.255.255.255", "192.0.0.1", "198.18.0.1", "::1", "::", "fe80::1", "fd7a:115c:a1e0::1", "::ffff:10.0.0.1",
            "64:ff9b::a00:1", "2002:a00:1::", "2001::1", "2001:db8::1", "ff02::1",
        ] {
            assert!(!is_public(inside.parse().unwrap()), "{inside}");
        }
        for outside in ["1.1.1.1", "20.190.128.1", "::ffff:1.1.1.1", "2606:4700:4700::1111", "2a00:1450:4007::200e"] {
            assert!(is_public(outside.parse().unwrap()), "{outside}");
        }
    }

    #[test]
    fn an_address_is_a_plain_https_name() {
        assert!(is_outside("https://login.acme.test/tenant/v2.0"));
        for refused in ["http://login.acme.test", "https://10.0.0.1", "https://[::1]/", "https://user:pw@acme.test", "acme.test"] {
            assert!(!is_outside(refused), "{refused}");
        }
    }

    #[tokio::test]
    async fn a_name_for_this_machine_does_not_resolve() {
        assert!(OutsideOnly.resolve("localhost".parse().unwrap()).await.is_err());
    }
}
