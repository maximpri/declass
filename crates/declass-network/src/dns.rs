// SPDX-License-Identifier: GPL-3.0-or-later
//! Resolver for HTTP clients without an existing checked address pin.
//! Only use the addresses checked here. LAN servers can use an explicit
//! IP literal. A public name resolving to even one private address fails.
use crate::guard;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::SocketAddr;

pub struct Resolver;

fn acceptable(name: &str, addresses: &[SocketAddr]) -> bool {
    !addresses.is_empty()
        && addresses.iter().all(|a| {
            if name.eq_ignore_ascii_case("localhost") {
                a.ip().to_canonical().is_loopback()
            } else {
                guard::refusal(a.ip(), &guard::Allowlist::default(), false).is_none()
            }
        })
}

impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addresses: Vec<_> = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if !acceptable(name.as_str(), &addresses) {
                return Err(std::io::Error::other("outbound DNS address refused").into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_dns_answers_fail_closed() {
        let public = "1.1.1.1:0".parse().unwrap();
        let private = "192.168.1.1:0".parse().unwrap();
        let local = "[::1]:0".parse().unwrap();
        assert!(acceptable("example.org", &[public]));
        assert!(!acceptable("example.org", &[public, private]));
        assert!(!acceptable("example.org", &[local]));
        assert!(!acceptable("example.org", &[]));
        assert!(!acceptable("localhost", &[public]));
        assert!(acceptable("localhost", &[local]));
    }
}
