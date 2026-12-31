//! Trusted reverse proxies (M0.5): which peers may tell the API who the client is.
//!
//! Behind the web tier (nginx) or an ingress controller every request reaches the API from a proxy
//! address, so a limiter keyed on the TCP peer puts every user into one shared bucket. The client
//! address is therefore taken from a forwarding header, but ONLY when the TCP peer is a configured
//! trusted proxy (`AXIOM_TRUSTED_PROXY_CIDRS`, default none), and ONLY from the one header the
//! operator names (`AXIOM_FORWARDED_HEADER`: `x-forwarded-for`, the default, or `forwarded`,
//! RFC 7239). Reading the other header too would let a client smuggle its own value past a proxy
//! that only appends to one of them.
//!
//! The chain is walked from the right (nearest hop) and the first hop that is NOT a trusted proxy
//! is the client: everything to its left was written by the client and is never believed
//! (MDN "X-Forwarded-For: Selecting an IP address",
//! <https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For#selecting_an_ip_address>;
//! RFC 7239 §5.2 and §8.1). An unparsable hop ends the walk at the trusted proxy that reported it.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

/// At most this many hops (from the right) are examined; longer chains cannot change the answer
/// unless every hop is a trusted proxy.
pub const MAX_FORWARDED_HOPS: usize = 32;

/// An IPv4 or IPv6 network in CIDR notation. A bare address is a single host (/32 or /128).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// True when `ip` (IPv4-mapped IPv6 addresses are compared as IPv4) is inside this network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(a)) => mask_v4(a, self.prefix) == n,
            (IpAddr::V6(n), IpAddr::V6(a)) => mask_v6(a, self.prefix) == n,
            _ => false,
        }
    }
}

fn mask_v4(a: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let bits = u32::from(a);
    let m = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) };
    Ipv4Addr::from(bits & m)
}

fn mask_v6(a: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let bits = u128::from(a);
    let m = if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix)) };
    Ipv6Addr::from(bits & m)
}

impl FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let ip: IpAddr = addr.parse().map_err(|_| format!("'{s}' is not an IP address or CIDR"))?;
        let ip = ip.to_canonical();
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => match p.parse::<u8>() {
                Ok(v) if v <= max => v,
                _ => return Err(format!("'{s}': prefix length must be 0..={max}")),
            },
        };
        let net = match ip {
            IpAddr::V4(a) => IpAddr::V4(mask_v4(a, prefix)),
            IpAddr::V6(a) => IpAddr::V6(mask_v6(a, prefix)),
        };
        if net != ip {
            return Err(format!("'{s}': host bits are set (did you mean {net}/{prefix}?)"));
        }
        Ok(Self { net, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

/// The single forwarding header the API believes from a trusted proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ForwardedHeader {
    /// `X-Forwarded-For` (nginx `$proxy_add_x_forwarded_for`, most ingress controllers).
    #[default]
    XForwardedFor,
    /// RFC 7239 `Forwarded: for=...`.
    Forwarded,
}

impl ForwardedHeader {
    pub fn name(self) -> &'static str {
        match self {
            Self::XForwardedFor => "x-forwarded-for",
            Self::Forwarded => "forwarded",
        }
    }
}

impl FromStr for ForwardedHeader {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "x-forwarded-for" => Ok(Self::XForwardedFor),
            "forwarded" => Ok(Self::Forwarded),
            other => Err(format!("unknown forwarding header '{other}' (x-forwarded-for | forwarded)")),
        }
    }
}

/// The configured trusted proxies. [`TrustedProxies::default`] trusts nobody: the TCP peer is the
/// client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    nets: Vec<Cidr>,
    header: ForwardedHeader,
}

impl TrustedProxies {
    pub fn new(nets: Vec<Cidr>, header: ForwardedHeader) -> Self {
        Self { nets, header }
    }

    /// Comma-separated CIDRs (empty = none).
    pub fn parse(cidrs: &str, header: ForwardedHeader) -> Result<Self, String> {
        let nets = cidrs.split(',').map(str::trim).filter(|s| !s.is_empty()).map(Cidr::from_str).collect::<Result<Vec<_>, _>>()?;
        Ok(Self { nets, header })
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    pub fn networks(&self) -> &[Cidr] {
        &self.nets
    }

    pub fn header(&self) -> ForwardedHeader {
        self.header
    }

    /// True when a /0 network is configured (every address trusted: any client could pick its own
    /// address). The config guard refuses this.
    pub fn trusts_everything(&self) -> bool {
        self.nets.iter().any(|n| n.prefix == 0)
    }

    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|n| n.contains(ip))
    }

    /// The client address for a request from TCP peer `peer` carrying `values` of the configured
    /// header (every header line, in order). An untrusted peer is always the client, whatever the
    /// headers say.
    pub fn client_ip<'a>(&self, peer: IpAddr, values: impl IntoIterator<Item = &'a str>) -> IpAddr {
        let peer = peer.to_canonical();
        if !self.is_trusted(peer) {
            return peer;
        }
        let hops = match self.header {
            ForwardedHeader::XForwardedFor => xff_hops(values),
            ForwardedHeader::Forwarded => forwarded_hops(values),
        };
        let mut current = peer;
        for hop in hops.iter().rev().take(MAX_FORWARDED_HOPS) {
            match hop {
                Some(ip) if self.is_trusted(*ip) => current = *ip,
                Some(ip) => return *ip,
                // Garbage written by (or passed through) the nearest trusted proxy: stop there.
                None => return current,
            }
        }
        current
    }
}

fn parse_hop(raw: &str) -> Option<IpAddr> {
    let v = raw.trim().trim_matches('"');
    if let Ok(ip) = v.parse::<IpAddr>() {
        return Some(ip.to_canonical());
    }
    if let Ok(sa) = v.parse::<SocketAddr>() {
        return Some(sa.ip().to_canonical());
    }
    // "[2001:db8::1]" without a port.
    v.strip_prefix('[').and_then(|x| x.strip_suffix(']')).and_then(|x| x.parse::<IpAddr>().ok()).map(|ip| ip.to_canonical())
}

/// `X-Forwarded-For: client, proxy1, proxy2` (several header lines are one list, in order).
pub fn xff_hops<'a>(values: impl IntoIterator<Item = &'a str>) -> Vec<Option<IpAddr>> {
    values.into_iter().flat_map(|v| v.split(',')).map(str::trim).filter(|s| !s.is_empty()).map(parse_hop).collect()
}

/// RFC 7239 `Forwarded: for=192.0.2.60;proto=https, for="[2001:db8::1]:4711"`. An element without
/// a usable `for=` (absent, `unknown`, obfuscated `_name`) is an unparsable hop.
pub fn forwarded_hops<'a>(values: impl IntoIterator<Item = &'a str>) -> Vec<Option<IpAddr>> {
    values
        .into_iter()
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|element| {
            element
                .split(';')
                .filter_map(|pair| pair.split_once('='))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("for"))
                .and_then(|(_, v)| parse_hop(v))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn proxies(c: &str) -> TrustedProxies {
        TrustedProxies::parse(c, ForwardedHeader::XForwardedFor).unwrap()
    }

    #[test]
    fn cidr_parsing_and_membership() {
        let n: Cidr = "10.231.0.0/24".parse().unwrap();
        assert!(n.contains(ip("10.231.0.10")));
        assert!(!n.contains(ip("10.231.1.10")));
        assert!(n.contains(ip("::ffff:10.231.0.7")), "IPv4-mapped IPv6 compares as IPv4");
        let h: Cidr = "10.231.0.10".parse().unwrap();
        assert_eq!(h.prefix(), 32);
        let v6: Cidr = "2001:db8::/32".parse().unwrap();
        assert!(v6.contains(ip("2001:db8:1::5")) && !v6.contains(ip("2001:db9::1")));
        assert!("10.231.0.1/24".parse::<Cidr>().unwrap_err().contains("host bits"));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("not-an-ip".parse::<Cidr>().is_err());
        assert!(proxies("0.0.0.0/0").trusts_everything());
        assert!(!proxies("10.0.0.0/8").trusts_everything());
    }

    #[test]
    fn untrusted_peer_spoofed_header_is_ignored() {
        let p = proxies("10.231.0.10/32");
        // A client talking to the API directly cannot choose its rate-limit key.
        assert_eq!(p.client_ip(ip("198.51.100.7"), ["203.0.113.99"]), ip("198.51.100.7"));
        // Nobody trusted (default): the peer is always the client.
        assert_eq!(TrustedProxies::default().client_ip(ip("10.231.0.10"), ["203.0.113.99"]), ip("10.231.0.10"));
    }

    #[test]
    fn right_most_untrusted_hop_is_the_client() {
        let p = proxies("10.231.0.0/24, 192.0.2.0/28");
        // client-forged left part "1.1.1.1" is never believed; 198.51.100.7 is the real client.
        assert_eq!(p.client_ip(ip("10.231.0.10"), ["1.1.1.1, 198.51.100.7"]), ip("198.51.100.7"));
        // ingress (192.0.2.3) -> nginx (10.231.0.10) -> API: both trusted, client further left.
        assert_eq!(p.client_ip(ip("10.231.0.10"), ["9.9.9.9, 198.51.100.7, 192.0.2.3"]), ip("198.51.100.7"));
        // several header lines form one list
        assert_eq!(p.client_ip(ip("10.231.0.10"), ["9.9.9.9", "198.51.100.8"]), ip("198.51.100.8"));
        // no header: the proxy itself
        assert_eq!(p.client_ip(ip("10.231.0.10"), []), ip("10.231.0.10"));
        // garbage nearest the proxy stops the walk at that proxy
        assert_eq!(p.client_ip(ip("10.231.0.10"), ["198.51.100.7, garbage"]), ip("10.231.0.10"));
        // every hop trusted: left-most trusted hop
        assert_eq!(p.client_ip(ip("10.231.0.10"), ["192.0.2.4"]), ip("192.0.2.4"));
        // ports and brackets
        assert_eq!(p.client_ip(ip("10.231.0.10"), ["[2001:db8::7]:4711"]), ip("2001:db8::7"));
        assert_eq!(p.client_ip(ip("10.231.0.10"), ["198.51.100.7:5555"]), ip("198.51.100.7"));
    }

    #[test]
    fn rfc7239_forwarded_only_when_configured() {
        let p = TrustedProxies::parse("10.231.0.10", ForwardedHeader::Forwarded).unwrap();
        let v = ["for=1.1.1.1, for=\"[2001:db8::9]:4711\";proto=https"];
        assert_eq!(p.client_ip(ip("10.231.0.10"), v), ip("2001:db8::9"));
        assert_eq!(p.client_ip(ip("10.231.0.10"), ["for=_hidden"]), ip("10.231.0.10"));
        assert_eq!(p.client_ip(ip("10.231.0.10"), ["proto=https"]), ip("10.231.0.10"));
        assert_eq!("Forwarded".parse::<ForwardedHeader>(), Ok(ForwardedHeader::Forwarded));
        assert!("x-real-ip".parse::<ForwardedHeader>().is_err());
    }
}
