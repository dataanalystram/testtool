//! Outbound network (SSRF) policy for every connector request.
//!
//! Tenant-supplied URLs (connector base URLs, vendor `next` links, OAuth `token_url`s) must not
//! reach Axiom's own network: loopback, private ranges, link-local (including cloud instance
//! metadata such as `169.254.169.254` and `fd00:ec2::254`), carrier-grade NAT, multicast and the
//! special-purpose blocks are refused. The check runs twice:
//!
//! 1. **Before a request is built** ([`EgressPolicy::check_url`]): scheme, embedded credentials,
//!    IP-literal hosts and well-known metadata host names.
//! 2. **At connect time** ([`GuardedResolver`]): every host name is resolved by Axiom, every
//!    returned address is classified, and the name is refused if *any* address is not allowed.
//!    The HTTP client connects only to the addresses this resolver returned, so a DNS answer that
//!    changes between check and use (DNS rebinding) cannot reach a refused address.
//!
//! Plain `http://` is honoured only under a local `axiom-config` profile. Loopback is honoured
//! only under a local profile (fixture servers). Private ranges (RFC 1918, ULA, CGNAT) may be
//! opened per tenant by an explicit, attributed allowlist, and only in BYOC or local profiles
//! (on-premises sources reached from the customer's own network). Link-local, metadata,
//! unspecified, multicast and reserved addresses can never be allowlisted.
//!
//! Address registries: IANA IPv4 / IPv6 Special-Purpose Address Registries
//! (<https://www.iana.org/assignments/iana-ipv4-special-registry/>,
//! <https://www.iana.org/assignments/iana-ipv6-special-registry/>), RFC 1918, RFC 4193 (ULA),
//! RFC 6598 (CGNAT), RFC 3927 / RFC 4291 (link-local), RFC 6052 (NAT64), RFC 3056 (6to4),
//! RFC 4380 (Teredo). Metadata endpoints:
//! <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html>,
//! <https://cloud.google.com/compute/docs/metadata/querying-metadata>,
//! <https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service>.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

/// Re-exported so callers can name the deployment profile a policy is built for.
pub use axiom_config::Profile;

use crate::ConnectorError;

/// What kind of address a destination is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    Public,
    Loopback,
    /// RFC 1918 and IPv6 unique-local (fc00::/7).
    Private,
    /// RFC 6598 shared address space 100.64.0.0/10.
    SharedCgnat,
    /// 169.254.0.0/16 and fe80::/10.
    LinkLocal,
    /// Cloud instance-metadata endpoints.
    Metadata,
    /// 0.0.0.0/8 and `::`.
    Unspecified,
    Multicast,
    /// Documentation, benchmarking, protocol-assignment, reserved, tunnelling and deprecated blocks.
    Reserved,
}

impl AddressClass {
    /// Ranges a tenant allowlist may open (on-premises / BYOC sources).
    pub fn allowlistable(self) -> bool {
        matches!(self, AddressClass::Private | AddressClass::SharedCgnat)
    }
}

impl fmt::Display for AddressClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            AddressClass::Public => "public",
            AddressClass::Loopback => "loopback",
            AddressClass::Private => "private",
            AddressClass::SharedCgnat => "shared (CGNAT)",
            AddressClass::LinkLocal => "link-local",
            AddressClass::Metadata => "instance-metadata",
            AddressClass::Unspecified => "unspecified",
            AddressClass::Multicast => "multicast",
            AddressClass::Reserved => "reserved",
        };
        f.write_str(s)
    }
}

/// Instance-metadata addresses: AWS IMDS / GCP / Azure IMDS (169.254.169.254), AWS ECS task
/// metadata (169.254.170.2), AWS VPC DNS (169.254.169.253), Alibaba (100.100.100.200).
const METADATA_V4: [Ipv4Addr; 4] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 169, 253),
    Ipv4Addr::new(100, 100, 100, 200),
];
/// AWS IMDS over IPv6.
const METADATA_V6: [Ipv6Addr; 1] = [Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)];

/// Host names that always mean the instance-metadata service.
const METADATA_NAMES: [&str; 6] =
    ["metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal", "metadata.azure.internal"];

pub fn classify(ip: IpAddr) -> AddressClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> AddressClass {
    if METADATA_V4.contains(&ip) {
        return AddressClass::Metadata;
    }
    match ip.octets() {
        [0, ..] => AddressClass::Unspecified,
        [127, ..] => AddressClass::Loopback,
        [10, ..] | [192, 168, ..] => AddressClass::Private,
        [172, b, ..] if (16..=31).contains(&b) => AddressClass::Private,
        [100, b, ..] if (64..=127).contains(&b) => AddressClass::SharedCgnat,
        [169, 254, ..] => AddressClass::LinkLocal,
        [192, 0, 0, _] | [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] | [198, 18 | 19, ..] => AddressClass::Reserved,
        [a, ..] if (224..=239).contains(&a) => AddressClass::Multicast,
        [a, ..] if a >= 240 => AddressClass::Reserved,
        _ => AddressClass::Public,
    }
}

fn embedded_v4(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo))
}

fn classify_v6(ip: Ipv6Addr) -> AddressClass {
    if METADATA_V6.contains(&ip) {
        return AddressClass::Metadata;
    }
    // ::ffff:a.b.c.d is the IPv4 address itself.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    if ip.is_unspecified() {
        return AddressClass::Unspecified;
    }
    if ip.is_loopback() {
        return AddressClass::Loopback;
    }
    let s = ip.segments();
    // NAT64 64:ff9b::/96 embeds an IPv4 address; other 64:ff9b:: forms (local-use /48) are refused.
    if s[0] == 0x0064 && s[1] == 0xff9b {
        return if s[2..6] == [0, 0, 0, 0] { classify_v4(embedded_v4(s[6], s[7])) } else { AddressClass::Reserved };
    }
    // Deprecated IPv4-compatible ::a.b.c.d and the rest of ::/96.
    if s[0..6] == [0, 0, 0, 0, 0, 0] {
        return AddressClass::Reserved;
    }
    // 6to4 2002::/16 embeds an IPv4 address in bits 16..48.
    if s[0] == 0x2002 {
        return classify_v4(embedded_v4(s[1], s[2]));
    }
    // Teredo 2001::/32 tunnels to arbitrary IPv4; 2001:db8::/32 is documentation.
    if s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0db8) {
        return AddressClass::Reserved;
    }
    // Discard-only 100::/64.
    if s[0] == 0x0100 && s[1..4] == [0, 0, 0] {
        return AddressClass::Reserved;
    }
    if (s[0] & 0xfe00) == 0xfc00 {
        return AddressClass::Private;
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return AddressClass::LinkLocal;
    }
    // Deprecated site-local fec0::/10.
    if (s[0] & 0xffc0) == 0xfec0 {
        return AddressClass::Reserved;
    }
    if (s[0] & 0xff00) == 0xff00 {
        return AddressClass::Multicast;
    }
    AddressClass::Public
}

/// An IPv4 or IPv6 network in CIDR form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    net: IpAddr,
    prefix: u8,
}

impl IpCidr {
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, ConnectorError> {
        let addr = addr.to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(ConnectorError::Config(format!("CIDR prefix /{prefix} is too long")));
        }
        let net = match addr {
            IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask32(prefix))),
            IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask128(prefix))),
        };
        Ok(Self { net, prefix })
    }

    pub fn network(&self) -> IpAddr {
        self.net
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(a)) => u32::from(a) & mask32(self.prefix) == u32::from(n),
            (IpAddr::V6(n), IpAddr::V6(a)) => u128::from(a) & mask128(self.prefix) == u128::from(n),
            _ => false,
        }
    }
}

fn mask32(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) }
}

fn mask128(prefix: u8) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix)) }
}

impl FromStr for IpCidr {
    type Err = ConnectorError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (a, p) = s.trim().split_once('/').ok_or_else(|| ConnectorError::Config(format!("{s:?} is not in CIDR form")))?;
        let addr: IpAddr = a.parse().map_err(|_| ConnectorError::Config(format!("{a:?} is not an IP address")))?;
        let prefix: u8 = p.parse().map_err(|_| ConnectorError::Config(format!("{p:?} is not a prefix length")))?;
        Self::new(addr, prefix)
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

/// One explicit, attributed opening of a private range for a tenant's on-premises source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateAllowlistEntry {
    pub cidr: IpCidr,
    /// Why the range is opened (e.g. "on-premises CRM database reached over the BYOC VPN").
    pub reason: String,
    /// Who approved it (principal id of the tenant admin).
    pub approved_by: String,
}

/// Egress policy for one tenant connection.
#[derive(Debug, Clone)]
pub struct EgressPolicy {
    profile: Profile,
    tenant: String,
    insecure_http: bool,
    loopback: bool,
    allowlist: Vec<PrivateAllowlistEntry>,
}

/// Audit target for egress decisions that open anything beyond the public internet.
pub const AUDIT_TARGET: &str = "axiom::audit::egress";

impl EgressPolicy {
    /// The strict policy: https only, public addresses only.
    pub fn new(profile: Profile, tenant: impl Into<String>) -> Self {
        Self { profile, tenant: tenant.into(), insecure_http: false, loopback: false, allowlist: Vec::new() }
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// Permit plain `http://` (local fixture servers). Refused outside local profiles.
    pub fn allow_insecure_http(mut self) -> Result<Self, ConnectorError> {
        if !self.profile.is_local() {
            return Err(ConnectorError::Egress(format!("plain http is not allowed under profile {}", self.profile)));
        }
        self.insecure_http = true;
        Ok(self)
    }

    /// Permit loopback destinations (local fixture servers). Refused outside local profiles.
    pub fn allow_loopback(mut self) -> Result<Self, ConnectorError> {
        if !self.profile.is_local() {
            return Err(ConnectorError::Egress(format!("loopback destinations are not allowed under profile {}", self.profile)));
        }
        self.loopback = true;
        Ok(self)
    }

    /// Open a private range for this tenant (BYOC / local profiles only). The entry must name a
    /// reason and an approver; it is written to the audit log target when applied.
    pub fn with_private_allowlist_entry(mut self, entry: PrivateAllowlistEntry) -> Result<Self, ConnectorError> {
        if !(self.profile.is_byoc() || self.profile.is_local()) {
            return Err(ConnectorError::Egress(format!(
                "private-network allowlists are only available in BYOC profiles, not {}",
                self.profile
            )));
        }
        if entry.reason.trim().is_empty() || entry.approved_by.trim().is_empty() {
            return Err(ConnectorError::Egress("allowlist entries need a reason and an approver".into()));
        }
        let class = classify(entry.cidr.network());
        if !class.allowlistable() {
            return Err(ConnectorError::Egress(format!("{} is a {class} range and cannot be allowlisted", entry.cidr)));
        }
        tracing::info!(
            target: AUDIT_TARGET,
            tenant = %self.tenant,
            profile = %self.profile,
            cidr = %entry.cidr,
            reason = %entry.reason,
            approved_by = %entry.approved_by,
            "connector egress allowlist entry applied"
        );
        self.allowlist.push(entry);
        Ok(self)
    }

    pub fn insecure_http_allowed(&self) -> bool {
        self.insecure_http
    }

    /// Check a destination address.
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), ConnectorError> {
        let class = classify(ip);
        match class {
            AddressClass::Public => Ok(()),
            AddressClass::Loopback if self.loopback => Ok(()),
            c if c.allowlistable() => match self.allowlist.iter().find(|e| e.cidr.contains(ip)) {
                Some(e) => {
                    tracing::info!(target: AUDIT_TARGET, tenant = %self.tenant, destination = %ip, cidr = %e.cidr, "connector egress to allowlisted private address");
                    Ok(())
                }
                None => Err(ConnectorError::Egress(format!("destination {ip} is a {c} address"))),
            },
            c => Err(ConnectorError::Egress(format!("destination {ip} is a {c} address"))),
        }
    }

    /// Check a host name before it is resolved.
    pub fn check_host_name(&self, host: &str) -> Result<(), ConnectorError> {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return Err(ConnectorError::Egress("empty host name".into()));
        }
        if METADATA_NAMES.contains(&h.as_str()) {
            return Err(ConnectorError::Egress(format!("{h} is an instance-metadata host")));
        }
        if (h == "localhost" || h.ends_with(".localhost")) && !self.loopback {
            return Err(ConnectorError::Egress(format!("{h} is a loopback host")));
        }
        Ok(())
    }

    /// Check a URL before a request is built: scheme, credentials, host.
    pub fn check_url(&self, url: &Url) -> Result<(), ConnectorError> {
        match url.scheme() {
            "https" => {}
            "http" if self.insecure_http => {}
            other => return Err(ConnectorError::Egress(format!("scheme {other} is not allowed under profile {}", self.profile))),
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(ConnectorError::Egress("URLs must not embed credentials".into()));
        }
        match url.host() {
            Some(Host::Ipv4(ip)) => self.check_ip(IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => self.check_ip(IpAddr::V6(ip)),
            Some(Host::Domain(d)) => {
                // Non-special schemes are not parsed as IPs by `url`; never let one through.
                if let Ok(ip) = d.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
                    return self.check_ip(ip);
                }
                self.check_host_name(d)
            }
            None => Err(ConnectorError::Egress("URL has no host".into())),
        }
    }
}

/// Name resolution used by the guarded resolver (the system resolver in production; tests
/// substitute a fixed table to model DNS rebinding).
#[async_trait]
pub trait HostLookup: Send + Sync + fmt::Debug {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
}

/// The operating system resolver (`getaddrinfo` through tokio).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemLookup;

#[async_trait]
impl HostLookup for SystemLookup {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        Ok(tokio::net::lookup_host((host, 0)).await?.map(|a| a.ip()).collect())
    }
}

/// reqwest resolver that applies the egress policy to every resolved address.
#[derive(Debug, Clone)]
pub struct GuardedResolver {
    policy: Arc<EgressPolicy>,
    lookup: Arc<dyn HostLookup>,
}

impl GuardedResolver {
    pub fn new(policy: Arc<EgressPolicy>, lookup: Arc<dyn HostLookup>) -> Self {
        Self { policy, lookup }
    }

    /// Resolve `host` and return its addresses only if every one of them is allowed.
    pub async fn resolve_checked(&self, host: &str) -> Result<Vec<IpAddr>, ConnectorError> {
        self.policy.check_host_name(host)?;
        let ips = self.lookup.lookup(host).await.map_err(|e| ConnectorError::Transport(format!("resolve {host}: {}", e.kind())))?;
        if ips.is_empty() {
            return Err(ConnectorError::Transport(format!("resolve {host}: no addresses")));
        }
        for ip in &ips {
            self.policy.check_ip(*ip).map_err(|e| ConnectorError::Egress(format!("{host} resolves to a refused address: {e}")))?;
        }
        Ok(ips)
    }
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let this = self.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let ips = this.resolve_checked(&host).await.map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            let addrs: Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// The only HTTP client connectors and token exchanges use: egress-guarded resolver, no proxy
/// (a proxy would resolve names itself), no redirects (credentials never follow a hop), https
/// only unless the policy allows plain http.
#[derive(Debug, Clone)]
pub struct GuardedClient {
    client: reqwest::Client,
    policy: Arc<EgressPolicy>,
}

impl GuardedClient {
    pub fn build(timeout: Duration, policy: EgressPolicy) -> Result<Self, ConnectorError> {
        Self::build_with_lookup(timeout, policy, Arc::new(SystemLookup))
    }

    pub fn build_with_lookup(timeout: Duration, policy: EgressPolicy, lookup: Arc<dyn HostLookup>) -> Result<Self, ConnectorError> {
        let policy = Arc::new(policy);
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(!policy.insecure_http_allowed())
            .dns_resolver(GuardedResolver::new(policy.clone(), lookup))
            .user_agent(concat!("axiom-connector-sdk/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| ConnectorError::Config(format!("http client: {e}")))?;
        Ok(Self { client, policy })
    }

    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// A request builder for `url`, after the URL passed the policy.
    pub fn request(&self, method: reqwest::Method, url: &Url) -> Result<reqwest::RequestBuilder, ConnectorError> {
        self.policy.check_url(url)?;
        Ok(self.client.request(method, url.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classification_table() {
        let cases = [
            ("127.0.0.1", AddressClass::Loopback),
            ("127.255.0.9", AddressClass::Loopback),
            ("::1", AddressClass::Loopback),
            ("10.0.0.1", AddressClass::Private),
            ("172.16.0.1", AddressClass::Private),
            ("172.31.255.255", AddressClass::Private),
            ("192.168.1.1", AddressClass::Private),
            ("fd12:3456::1", AddressClass::Private),
            ("fc00::1", AddressClass::Private),
            ("100.64.0.1", AddressClass::SharedCgnat),
            ("100.127.255.255", AddressClass::SharedCgnat),
            ("169.254.1.1", AddressClass::LinkLocal),
            ("fe80::1", AddressClass::LinkLocal),
            ("169.254.169.254", AddressClass::Metadata),
            ("169.254.170.2", AddressClass::Metadata),
            ("100.100.100.200", AddressClass::Metadata),
            ("fd00:ec2::254", AddressClass::Metadata),
            ("0.0.0.0", AddressClass::Unspecified),
            ("0.1.2.3", AddressClass::Unspecified),
            ("::", AddressClass::Unspecified),
            ("224.0.0.1", AddressClass::Multicast),
            ("ff02::1", AddressClass::Multicast),
            ("255.255.255.255", AddressClass::Reserved),
            ("192.0.2.1", AddressClass::Reserved),
            ("2001:db8::1", AddressClass::Reserved),
            ("2001:0:4136:e378::1", AddressClass::Reserved),
            ("fec0::1", AddressClass::Reserved),
            ("::10.0.0.1", AddressClass::Reserved),
            // IPv4-mapped / NAT64 / 6to4 forms take the class of the embedded IPv4 address.
            ("::ffff:127.0.0.1", AddressClass::Loopback),
            ("::ffff:169.254.169.254", AddressClass::Metadata),
            ("::ffff:10.1.2.3", AddressClass::Private),
            ("64:ff9b::a9fe:a9fe", AddressClass::Metadata),
            ("64:ff9b::7f00:1", AddressClass::Loopback),
            ("2002:7f00:1::1", AddressClass::Loopback),
            ("2002:a9fe:a9fe::", AddressClass::Metadata),
            ("8.8.8.8", AddressClass::Public),
            ("172.32.0.1", AddressClass::Public),
            ("100.128.0.1", AddressClass::Public),
            ("2606:4700::1111", AddressClass::Public),
            ("::ffff:8.8.8.8", AddressClass::Public),
        ];
        for (s, want) in cases {
            assert_eq!(classify(ip(s)), want, "{s}");
        }
    }

    #[test]
    fn cidr_parse_and_contains() {
        let c: IpCidr = "10.20.0.0/16".parse().unwrap();
        assert!(c.contains(ip("10.20.3.4")));
        assert!(c.contains(ip("::ffff:10.20.3.4")));
        assert!(!c.contains(ip("10.21.0.1")));
        let v6: IpCidr = "fd00:1234::/32".parse().unwrap();
        assert!(v6.contains(ip("fd00:1234:5::1")));
        assert!(!v6.contains(ip("fd00:1235::1")));
        assert_eq!("10.20.9.9/16".parse::<IpCidr>().unwrap().to_string(), "10.20.0.0/16");
        assert!("10.0.0.0/33".parse::<IpCidr>().is_err());
        assert!("10.0.0.0".parse::<IpCidr>().is_err());
        assert!("0.0.0.0/0".parse::<IpCidr>().unwrap().contains(ip("1.2.3.4")));
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn production_policy_refuses_internal_destinations_and_http() {
        let p = EgressPolicy::new(Profile::ProductionGcp, "t1");
        for bad in [
            "https://127.0.0.1/",
            "https://10.0.0.1/",
            "https://172.16.5.4/",
            "https://192.168.0.10/",
            "https://100.64.1.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://[fd00:ec2::254]/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:a9fe:a9fe]/",
            "https://[fe80::1]/",
            "https://[fd12::1]/",
            "https://0.0.0.0/",
            "https://224.0.0.1/",
            // WHATWG URL parsing turns these into 127.0.0.1.
            "https://2130706433/",
            "https://0x7f.1/",
            "https://localhost/",
            "https://api.localhost/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://metadata/",
            "http://vendor.example.invalid/",
            "ftp://vendor.example.invalid/",
            "https://user:pw@vendor.example.invalid/",
        ] {
            assert!(matches!(p.check_url(&url(bad)), Err(ConnectorError::Egress(_))), "{bad} must be refused");
        }
        assert!(p.check_url(&url("https://vendor.example.invalid/v1")).is_ok());
        assert!(p.check_url(&url("https://8.8.8.8/")).is_ok());
    }

    #[test]
    fn insecure_http_and_loopback_only_under_local_profiles() {
        for prof in Profile::ALL {
            let http = EgressPolicy::new(prof, "t").allow_insecure_http();
            let lo = EgressPolicy::new(prof, "t").allow_loopback();
            assert_eq!(http.is_ok(), prof.is_local(), "{prof}");
            assert_eq!(lo.is_ok(), prof.is_local(), "{prof}");
        }
        let local = EgressPolicy::new(Profile::LocalCore, "t").allow_insecure_http().unwrap().allow_loopback().unwrap();
        assert!(local.check_url(&url("http://127.0.0.1:8080/")).is_ok());
        assert!(local.check_url(&url("http://localhost:8080/")).is_ok());
        // Loopback permission never opens metadata, link-local or private ranges.
        assert!(local.check_url(&url("http://169.254.169.254/")).is_err());
        assert!(local.check_url(&url("http://10.0.0.1/")).is_err());
        assert!(local.check_url(&url("http://metadata.google.internal/")).is_err());
    }

    fn entry(cidr: &str) -> PrivateAllowlistEntry {
        PrivateAllowlistEntry { cidr: cidr.parse().unwrap(), reason: "on-premises source".into(), approved_by: "admin-1".into() }
    }

    #[test]
    fn private_allowlist_is_byoc_only_explicit_and_never_opens_metadata() {
        assert!(EgressPolicy::new(Profile::ProductionGcp, "t").with_private_allowlist_entry(entry("10.20.0.0/16")).is_err());
        assert!(EgressPolicy::new(Profile::StagingAws, "t").with_private_allowlist_entry(entry("10.20.0.0/16")).is_err());
        let p = EgressPolicy::new(Profile::ByocAws, "t").with_private_allowlist_entry(entry("10.20.0.0/16")).unwrap();
        assert!(p.check_ip(ip("10.20.1.2")).is_ok());
        assert!(p.check_ip(ip("10.21.1.2")).is_err(), "outside the allowlisted range");
        assert!(p.check_ip(ip("127.0.0.1")).is_err());
        for never in ["169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/0", "fe80::/10", "224.0.0.0/4"] {
            assert!(EgressPolicy::new(Profile::ByocGcp, "t").with_private_allowlist_entry(entry(never)).is_err(), "{never}");
        }
        // A broad but valid-looking ULA entry still cannot reach the IPv6 metadata address.
        let p6 = EgressPolicy::new(Profile::ByocAws, "t").with_private_allowlist_entry(entry("fd00::/8")).unwrap();
        assert!(p6.check_ip(ip("fd00:1::5")).is_ok());
        assert!(p6.check_ip(ip("fd00:ec2::254")).is_err());
        let unattributed = PrivateAllowlistEntry { cidr: "10.0.0.0/8".parse().unwrap(), reason: " ".into(), approved_by: "a".into() };
        assert!(EgressPolicy::new(Profile::ByocAws, "t").with_private_allowlist_entry(unattributed).is_err());
    }

    #[derive(Debug)]
    struct Fixed(Vec<IpAddr>);

    #[async_trait]
    impl HostLookup for Fixed {
        async fn lookup(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }
    }

    #[tokio::test]
    async fn resolver_refuses_names_resolving_to_internal_addresses() {
        let p = Arc::new(EgressPolicy::new(Profile::ProductionGcp, "t"));
        let r = |ips: &[&str]| GuardedResolver::new(p.clone(), Arc::new(Fixed(ips.iter().copied().map(ip).collect())));
        assert!(r(&["93.184.215.14"]).resolve_checked("vendor.example.invalid").await.is_ok());
        for ips in [vec!["127.0.0.1"], vec!["10.0.0.7"], vec!["169.254.169.254"], vec!["fd00:ec2::254"], vec!["::ffff:7f00:1"]] {
            let err = r(&ips).resolve_checked("rebind.example.invalid").await.unwrap_err();
            assert!(matches!(err, ConnectorError::Egress(_)), "{ips:?}: {err:?}");
        }
        // One bad address in a mixed answer refuses the whole name.
        assert!(r(&["93.184.215.14", "127.0.0.1"]).resolve_checked("mixed.example.invalid").await.is_err());
        assert!(r(&[]).resolve_checked("empty.example.invalid").await.is_err());
        assert!(r(&["93.184.215.14"]).resolve_checked("metadata.google.internal").await.is_err());
    }
}
