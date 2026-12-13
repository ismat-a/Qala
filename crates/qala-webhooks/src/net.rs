use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use http::Uri;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum UrlError {
    #[error("invalid URL")]
    Invalid,
    #[error("only https URLs are allowed")]
    NotHttps,
    #[error("URL cannot contain a username / password")]
    UserInfo,
    #[error("URL can be at most 2048 characters")]
    TooLong,
    #[error("address is not on the public internet (local / private network)")]
    NotGlobal,
}

/// Checks an endpoint URL. `allow_private` is for development and tests only: it allows http and
/// local addresses.
pub fn validate_url(url: &str, allow_private: bool) -> Result<Uri, UrlError> {
    if url.len() > 2048 {
        return Err(UrlError::TooLong);
    }
    let uri: Uri = url.parse().map_err(|_| UrlError::Invalid)?;
    match uri.scheme_str() {
        Some("https") => {}
        Some("http") if allow_private => {}
        Some("http") => return Err(UrlError::NotHttps),
        _ => return Err(UrlError::Invalid),
    }
    let authority = uri.authority().ok_or(UrlError::Invalid)?;
    if authority.as_str().contains('@') {
        return Err(UrlError::UserInfo);
    }
    let host = authority.host();
    if host.is_empty() {
        return Err(UrlError::Invalid);
    }
    if !allow_private {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            if !is_global(ip) {
                return Err(UrlError::NotGlobal);
            }
        } else {
            let h = bare.trim_end_matches('.').to_ascii_lowercase();
            if h == "localhost" || h.ends_with(".localhost") || !h.contains('.') {
                return Err(UrlError::NotGlobal);
            }
        }
    }
    Ok(uri)
}

/// Is the address on the public internet? Private, local, reserved and documentation blocks are
/// `false`.
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => global_v4(v4),
        IpAddr::V6(v6) => global_v6(v6),
    }
}

fn global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0                                  // "this network"
        || a == 10                            // private
        || a == 127                           // loopback
        || (a == 100 && (64..128).contains(&b)) // CGNAT
        || (a == 169 && b == 254)             // link-local, cloud metadata
        || (a == 172 && (16..32).contains(&b))  // private
        || (a == 192 && b == 0 && c == 0)     // IETF
        || (a == 192 && b == 0 && c == 2)     // documentation
        || (a == 192 && b == 88 && c == 99)   // 6to4 relay
        || (a == 192 && b == 168)             // private
        || (a == 198 && (b == 18 || b == 19)) // benchmarking
        || (a == 198 && b == 51 && c == 100)  // documentation
        || (a == 203 && b == 0 && c == 113)   // documentation
        || a >= 224) // multicast, reserved, broadcast
}

fn global_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return global_v4(v4);
    }
    let s = ip.segments();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00                     // unique local
        || (s[0] & 0xffc0) == 0xfe80                     // link-local
        || (s[0] & 0xffc0) == 0xfec0                     // site-local (deprecated)
        || (s[0] == 0x2001 && s[1] == 0x0db8)            // documentation
        || (s[0] == 0x0064 && s[1] == 0xff9b)            // NAT64 (hides the embedded v4)
        || (s[0] == 0x2002)                              // 6to4 (hides the embedded v4)
        || (s[0] == 0x2001 && s[1] == 0)                 // Teredo
        || (s[0..6] == [0, 0, 0, 0, 0, 0])) // IPv4-compatible (deprecated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn private_and_special_addresses_are_not_global() {
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "2001:db8::1",
        ] {
            assert!(!is_global(ip(s)), "{s}");
        }
        for s in [
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "2606:4700::1111",
            "::ffff:1.1.1.1",
        ] {
            assert!(is_global(ip(s)), "{s}");
        }
    }

    #[test]
    fn urls_are_validated() {
        assert!(validate_url("https://hooks.example.com/x?y=1", false).is_ok());
        assert_eq!(
            validate_url("http://hooks.example.com/", false),
            Err(UrlError::NotHttps)
        );
        assert_eq!(
            validate_url("https://127.0.0.1/", false),
            Err(UrlError::NotGlobal)
        );
        assert_eq!(
            validate_url("https://[::1]:8443/", false),
            Err(UrlError::NotGlobal)
        );
        assert_eq!(
            validate_url("https://localhost/", false),
            Err(UrlError::NotGlobal)
        );
        assert_eq!(
            validate_url("https://intranet/", false),
            Err(UrlError::NotGlobal)
        );
        assert_eq!(
            validate_url("https://u:p@example.com/", false),
            Err(UrlError::UserInfo)
        );
        assert_eq!(
            validate_url("ftp://example.com/", false),
            Err(UrlError::Invalid)
        );
        assert!(validate_url("http://127.0.0.1:9/", true).is_ok());
    }
}
