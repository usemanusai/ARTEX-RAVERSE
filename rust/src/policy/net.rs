//! Egress policy: scheme, host, port and address-range checks.
//!
//! The threat this module addresses is server-side request forgery through the
//! agent: a model that can reach the network must not be able to reach cloud
//! metadata endpoints, loopback admin panels or private addressing by default,
//! and an allowlisted deployment must not be able to reach anything outside
//! its allowlist.

use std::net::IpAddr;

use url::Url;

/// How hostnames are matched against configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostMatch {
    /// Exact hostname (case-insensitive), no subdomains.
    Exact,
    /// `*.example.com`: any subdomain, not the apex.
    Subdomain,
    /// `.example.com`: the apex plus any subdomain.
    DomainAndSubdomains,
    /// `*` alone: every host.
    Any,
}

/// Classify an allowlist entry.
pub fn classify_pattern(pattern: &str) -> (HostMatch, String) {
    let trimmed = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed == "*" {
        return (HostMatch::Any, String::new());
    }
    if let Some(rest) = trimmed.strip_prefix("*.") {
        return (HostMatch::Subdomain, rest.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix('.') {
        return (HostMatch::DomainAndSubdomains, rest.to_string());
    }
    (HostMatch::Exact, trimmed)
}

/// Whether a host matches an allowlist or denylist pattern.
pub fn host_matches_pattern(pattern: &str, host: &str) -> bool {
    let (kind, base) = classify_pattern(pattern);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match kind {
        HostMatch::Any => true,
        HostMatch::Exact => host == base,
        HostMatch::Subdomain => host.ends_with(&format!(".{base}")) && host != base,
        HostMatch::DomainAndSubdomains => host == base || host.ends_with(&format!(".{base}")),
    }
}

/// Whether any pattern matches the host.
pub fn host_matches_any(patterns: &[String], host: &str) -> bool {
    patterns.iter().any(|p| host_matches_pattern(p, host))
}

/// Whether an address is outside the globally routable unicast space.
///
/// Used to block SSRF towards loopback, private, link-local (including cloud
/// metadata), carrier-grade NAT, multicast and reserved ranges. IPv4-mapped
/// IPv6 addresses are unwrapped first so `::ffff:127.0.0.1` cannot slip past.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
                || octets[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(mapped));
            }
            let segments = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xffc0) == 0xfec0
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
                || (segments[0] == 0x0064 && segments[1] == 0xff9b)
        }
    }
}

/// Hostname patterns that resolve to local infrastructure without being IP
/// literals. Blocked whenever private addressing is blocked.
pub fn is_local_hostname(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost" {
        return true;
    }
    const SUFFIXES: [&str; 6] = [
        ".localhost",
        ".local",
        ".internal",
        ".localdomain",
        ".home.arpa",
        ".lan",
    ];
    if SUFFIXES.iter().any(|suffix| host.ends_with(suffix)) {
        return true;
    }
    matches!(
        host.as_str(),
        "metadata.google.internal" | "metadata.goog" | "instance-data"
    )
}

/// Result of evaluating a URL against egress policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressVerdict {
    /// The URL may be requested.
    Allowed,
    /// The URL may be requested but the operator must approve it.
    RequiresApproval(String),
    /// The URL is forbidden.
    Denied(String),
}

/// Evaluate a URL against the configured egress rules.
///
/// `resolve_private` is called by the caller with the concrete IPs a hostname
/// resolved to; passing an empty slice means resolution has not happened yet.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_url(
    url: &Url,
    allowed_schemes: &[String],
    allowed_ports: &[u16],
    allow_private: bool,
    allowed_hosts: &[String],
    denied_hosts: &[String],
    allowlist_only: bool,
    resolved_ips: &[IpAddr],
) -> EgressVerdict {
    let scheme = url.scheme().to_ascii_lowercase();
    if !allowed_schemes
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&scheme))
    {
        return EgressVerdict::Denied(format!(
            "scheme `{scheme}` is not in the allowed set ({})",
            allowed_schemes.join(", ")
        ));
    }
    let host = match url.host_str() {
        Some(host) if !host.is_empty() => host,
        _ => return EgressVerdict::Denied("URL has no host".to_string()),
    };
    let lower = host.to_ascii_lowercase();

    if !denied_hosts.is_empty() && host_matches_any(denied_hosts, &lower) {
        return EgressVerdict::Denied(format!("host `{host}` is on the deny list"));
    }

    if let Some(port) = url.port_or_known_default()
        && !allowed_ports.is_empty()
        && !allowed_ports.contains(&port)
    {
        return EgressVerdict::Denied(format!(
            "port {port} is not in the allowed set ({allowed_ports:?})"
        ));
    }

    let host_is_ip = host.parse::<IpAddr>().is_ok();
    let host_allowlisted = !allowed_hosts.is_empty() && host_matches_any(allowed_hosts, &lower);

    if allowlist_only && !host_allowlisted {
        return EgressVerdict::Denied(format!("host `{host}` is not in the egress allowlist"));
    }

    if !allow_private {
        if host_is_ip {
            let ip: IpAddr = match host.parse() {
                Ok(ip) => ip,
                Err(_) => return EgressVerdict::Denied(format!("invalid IP host `{host}`")),
            };
            if is_private_ip(ip) && !host_allowlisted {
                return EgressVerdict::Denied(format!(
                    "address {ip} is private and private egress is disabled"
                ));
            }
        } else if is_local_hostname(&lower) && !host_allowlisted {
            return EgressVerdict::Denied(format!(
                "host `{host}` resolves to local infrastructure and private egress is disabled"
            ));
        }
        for ip in resolved_ips {
            if is_private_ip(*ip) && !host_allowlisted {
                return EgressVerdict::Denied(format!(
                    "host `{host}` resolved to private address {ip}"
                ));
            }
        }
    }

    if allowlist_only {
        return EgressVerdict::Allowed;
    }
    EgressVerdict::Allowed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn url(value: &str) -> Url {
        Url::parse(value).expect("valid url")
    }

    #[test]
    fn wildcard_patterns_match_expected_shapes() {
        assert!(host_matches_pattern("*.example.com", "api.example.com"));
        assert!(!host_matches_pattern("*.example.com", "example.com"));
        assert!(host_matches_pattern(".example.com", "example.com"));
        assert!(host_matches_pattern(".example.com", "deep.api.example.com"));
        assert!(host_matches_pattern("api.example.com", "API.EXAMPLE.COM"));
        assert!(!host_matches_pattern(
            "api.example.com",
            "other.example.com"
        ));
        assert!(host_matches_pattern("*", "anything.test"));
    }

    #[test]
    fn private_address_classes_are_recognized() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
        ] {
            let parsed: IpAddr = ip.parse().expect("ip");
            assert!(is_private_ip(parsed), "{ip} must be private");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            let parsed: IpAddr = ip.parse().expect("ip");
            assert!(!is_private_ip(parsed), "{ip} must be public");
        }
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 0, 1))));
        assert!(is_private_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn local_hostnames_are_recognized() {
        for host in [
            "localhost",
            "api.localhost",
            "printer.local",
            "metadata.google.internal",
            "db.internal",
        ] {
            assert!(is_local_hostname(host), "{host}");
        }
        assert!(!is_local_hostname("example.com"));
    }

    #[test]
    fn open_mode_allows_public_and_denies_private() {
        let schemes = vec!["https".to_string()];
        let verdict = evaluate_url(
            &url("https://api.example.com/v1"),
            &schemes,
            &[],
            false,
            &[],
            &[],
            false,
            &[],
        );
        assert_eq!(verdict, EgressVerdict::Allowed);

        let verdict = evaluate_url(
            &url("https://127.0.0.1/admin"),
            &schemes,
            &[],
            false,
            &[],
            &[],
            false,
            &[],
        );
        assert!(matches!(verdict, EgressVerdict::Denied(_)));

        let verdict = evaluate_url(
            &url("https://api.example.com/v1"),
            &schemes,
            &[],
            false,
            &[],
            &[],
            false,
            &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))],
        );
        assert!(matches!(verdict, EgressVerdict::Denied(_)));
    }

    #[test]
    fn allowlist_mode_requires_membership() {
        let verdict = evaluate_url(
            &url("https://api.example.com/v1"),
            &["https".to_string()],
            &[443],
            false,
            &["*.example.com".to_string()],
            &[],
            true,
            &[],
        );
        assert_eq!(verdict, EgressVerdict::Allowed);

        let verdict = evaluate_url(
            &url("https://evil.test/v1"),
            &["https".to_string()],
            &[443],
            false,
            &["*.example.com".to_string()],
            &[],
            true,
            &[],
        );
        assert!(matches!(verdict, EgressVerdict::Denied(_)));
    }

    #[test]
    fn denylist_and_port_rules_apply() {
        let verdict = evaluate_url(
            &url("https://blocked.example.com:8443/"),
            &["https".to_string()],
            &[443],
            true,
            &[],
            &["*.example.com".to_string()],
            false,
            &[],
        );
        assert!(matches!(verdict, EgressVerdict::Denied(_)));

        let verdict = evaluate_url(
            &url("https://api.example.com:8443/"),
            &["https".to_string()],
            &[443],
            true,
            &[],
            &[],
            false,
            &[],
        );
        assert!(matches!(verdict, EgressVerdict::Denied(_)));
    }

    #[test]
    fn scheme_rules_reject_non_http() {
        let verdict = evaluate_url(
            &url("file:///etc/passwd"),
            &["https".to_string()],
            &[],
            true,
            &[],
            &[],
            false,
            &[],
        );
        assert!(matches!(verdict, EgressVerdict::Denied(_)));
    }
}
