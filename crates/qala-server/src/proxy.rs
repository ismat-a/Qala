//! Which reverse proxies may set `X-Forwarded-For`. A loopback peer is always trusted; others only
//! if `qala serve` gets them in `QALA_TRUSTED_PROXIES` (comma-separated addresses or CIDR ranges,
//! e.g. `10.0.0.0/8,fd00::/8`), as when Qala runs in a container behind a proxy container.

use std::net::IpAddr;
use std::sync::OnceLock;

use axum::http::HeaderMap;

/// An address range: network address and prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// `1.2.3.4`, `10.0.0.0/8`, `::1` or `fd00::/8`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let net: IpAddr = addr
            .parse()
            .map_err(|_| format!("{s:?} is not an IP address or CIDR range"))?;
        let net = net.to_canonical();
        let max = if net.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("{s:?}: prefix must be 0..={max}"))?,
        };
        Ok(Self { net, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

static TRUSTED: OnceLock<Vec<Cidr>> = OnceLock::new();

/// Sets the trusted proxy list from a comma-separated string, once per process.
pub fn set_trusted_proxies(list: &str) -> Result<(), String> {
    let cidrs = list
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(Cidr::parse)
        .collect::<Result<Vec<_>, _>>()?;
    TRUSTED
        .set(cidrs)
        .map_err(|_| "trusted proxies are already set".to_owned())
}

/// The client address: the peer itself, unless the peer is a trusted proxy. Then the
/// `X-Forwarded-For` entries are read from the right, skipping trusted proxies; the first
/// untrusted one is the client. Entries further left were written by the client and can be
/// spoofed, so they are never used.
pub(crate) fn client_ip(peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    client_ip_with(peer, headers, TRUSTED.get().map_or(&[], Vec::as_slice))
}

fn client_ip_with(peer: IpAddr, headers: &HeaderMap, trusted: &[Cidr]) -> IpAddr {
    let is_trusted =
        |ip: IpAddr| ip.to_canonical().is_loopback() || trusted.iter().any(|c| c.contains(ip));
    if !is_trusted(peer) {
        return peer;
    }
    let mut client = peer;
    let entries = headers
        .get_all("x-forwarded-for")
        .iter()
        .rev()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.rsplit(','));
    for entry in entries {
        let Ok(ip) = entry.trim().parse::<IpAddr>() else {
            break;
        };
        client = ip;
        if !is_trusted(ip) {
            break;
        }
    }
    client
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_parse_and_contains() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains(ip("10.1.2.3")));
        assert!(!c.contains(ip("11.0.0.1")));
        assert!(c.contains(ip("::ffff:10.0.0.1")));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(ip("8.8.8.8")));
        assert!(Cidr::parse("fd00::/8").unwrap().contains(ip("fd12::1")));
        assert!(
            Cidr::parse("192.168.1.5")
                .unwrap()
                .contains(ip("192.168.1.5"))
        );
        assert!(
            !Cidr::parse("192.168.1.5")
                .unwrap()
                .contains(ip("192.168.1.6"))
        );
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("nope").is_err());
    }

    #[test]
    fn forwarded_for_is_read_only_from_trusted_proxies() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 2.2.2.2"),
        );
        let none: &[Cidr] = &[];
        assert_eq!(client_ip_with(ip("127.0.0.1"), &h, none), ip("2.2.2.2"));
        assert_eq!(client_ip_with(ip("::1"), &h, none), ip("2.2.2.2"));
        assert_eq!(client_ip_with(ip("9.9.9.9"), &h, none), ip("9.9.9.9"));
        assert_eq!(
            client_ip_with(ip("127.0.0.1"), &HeaderMap::new(), none),
            ip("127.0.0.1")
        );
        // A proxy container on the bridge network is trusted only when listed.
        let docker = [Cidr::parse("172.16.0.0/12").unwrap()];
        assert_eq!(client_ip_with(ip("172.18.0.5"), &h, none), ip("172.18.0.5"));
        assert_eq!(client_ip_with(ip("172.18.0.5"), &h, &docker), ip("2.2.2.2"));
        // Chained trusted proxies are skipped from the right; the spoofable left part is not used.
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, 3.3.3.3, 172.18.0.9"),
        );
        assert_eq!(client_ip_with(ip("172.18.0.5"), &h, &docker), ip("3.3.3.3"));
    }
}
