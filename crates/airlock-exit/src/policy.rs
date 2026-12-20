//! Which destinations the exit will carry: public IPv4 only.

use std::net::Ipv4Addr;
use std::str::FromStr;

/// An IPv4 network such as `10.77.0.0/24`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Net {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Option<Self> {
        (prefix <= 32).then_some(Ipv4Net { addr, prefix })
    }

    fn mask(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask()) == (u32::from(self.addr) & self.mask())
    }
}

impl FromStr for Ipv4Net {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (a, p) = s
            .split_once('/')
            .ok_or_else(|| format!("{s}: expected a.b.c.d/n"))?;
        let addr: Ipv4Addr = a.parse().map_err(|_| format!("{s}: bad address"))?;
        let prefix: u8 = p.parse().map_err(|_| format!("{s}: bad prefix"))?;
        Ipv4Net::new(addr, prefix).ok_or_else(|| format!("{s}: prefix above 32"))
    }
}

/// Ranges that are never carried, besides the configured inner subnet.
const BLOCKED: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),      // "this network", unspecified
    (Ipv4Addr::new(10, 0, 0, 0), 8),     // RFC 1918
    (Ipv4Addr::new(100, 64, 0, 0), 10),  // RFC 6598 shared address space
    (Ipv4Addr::new(127, 0, 0, 0), 8),    // loopback
    (Ipv4Addr::new(169, 254, 0, 0), 16), // link-local
    (Ipv4Addr::new(172, 16, 0, 0), 12),  // RFC 1918
    (Ipv4Addr::new(192, 168, 0, 0), 16), // RFC 1918
    (Ipv4Addr::new(224, 0, 0, 0), 4),    // multicast
    (Ipv4Addr::new(240, 0, 0, 0), 4),    // reserved, broadcast
];

/// The refusal reason for destinations that are not public.
pub const NOT_PUBLIC: &str = "destination_not_public";

/// True if `ip` may be carried through the tunnel.
pub fn is_public(ip: Ipv4Addr, inner: &Ipv4Net) -> bool {
    !inner.contains(ip)
        && !BLOCKED
            .iter()
            .any(|&(a, p)| Ipv4Net { addr: a, prefix: p }.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inner() -> Ipv4Net {
        "10.77.0.0/24".parse().unwrap()
    }

    #[test]
    fn refuses_private_ranges() {
        for ip in [
            "10.77.0.2",
            "10.77.0.255",
            "10.0.0.1",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "100.64.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap(), &inner()), "{ip}");
        }
    }

    #[test]
    fn allows_public() {
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "93.184.216.34",
            "104.26.12.205",
        ] {
            assert!(is_public(ip.parse().unwrap(), &inner()), "{ip}");
        }
    }

    #[test]
    fn inner_subnet_is_configurable() {
        let net: Ipv4Net = "198.51.100.0/24".parse().unwrap();
        assert!(!is_public("198.51.100.7".parse().unwrap(), &net));
        assert!(is_public("198.51.101.7".parse().unwrap(), &net));
    }

    #[test]
    fn parses_nets() {
        assert!("10.77.0.0".parse::<Ipv4Net>().is_err());
        assert!("10.77.0.0/33".parse::<Ipv4Net>().is_err());
        assert!(
            "0.0.0.0/0"
                .parse::<Ipv4Net>()
                .unwrap()
                .contains("8.8.8.8".parse().unwrap())
        );
    }
}
