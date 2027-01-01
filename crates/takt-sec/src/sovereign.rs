use anyhow::{Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use url::{Host, Url};

/// Sovereign Network & SSRF Guard:
/// - Strict URL parsing (`url::Url`) defeating prefix-spoofing (`http://127.0.0.1.evil.com`).
/// - Post-DNS resolution IP checks blocking cloud metadata (`169.254.169.254`), link-local,
///   loopback, RFC1918 private, CGNAT, and IPv4-mapped IPv6 addresses on public web fetches.
pub struct SovereignGuard;

impl SovereignGuard {
    pub fn check_endpoint(raw_url: &str, sovereign: bool) -> Result<()> {
        let parsed = Url::parse(raw_url)
            .map_err(|e| anyhow::anyhow!("Invalid endpoint URL '{}': {}", raw_url, e))?;

        match parsed.scheme() {
            "http" | "https" => {}
            other => bail!("Blocked unsupported URL scheme '{}': {}", other, raw_url),
        }

        if is_link_local_or_metadata_url(&parsed) {
            bail!(
                "SSRF BLOCKED: link-local / cloud metadata endpoint '{}' is forbidden",
                raw_url
            );
        }

        if !sovereign {
            return Ok(());
        }

        if !Self::is_local_url(raw_url) {
            bail!("SOVEREIGN LOCK: Blocked external egress to '{}'", raw_url);
        }
        Ok(())
    }

    /// Returns true strictly for loopback or RFC1918 private LAN HTTP(S) URLs.
    /// Explicitly returns `false` for `169.254.0.0/16` link-local / cloud metadata!
    pub fn is_local_url(raw_url: &str) -> bool {
        let Ok(parsed) = Url::parse(raw_url) else {
            return false;
        };
        let Some(host) = parsed.host() else {
            return false;
        };
        match host {
            Host::Domain(d) => {
                let lower = d.to_ascii_lowercase();
                lower == "localhost"
            }
            Host::Ipv4(ip) => is_local_or_private_v4(ip),
            Host::Ipv6(ip) => ip.is_loopback() || is_unique_local_v6(ip),
        }
    }

    pub fn is_domain_allowed(raw_url: &str, allowed_domains: &[String]) -> bool {
        if allowed_domains.is_empty() {
            return true;
        }
        let Ok(parsed) = Url::parse(raw_url) else {
            return false;
        };
        let Some(host_str) = parsed.host_str() else {
            return false;
        };
        let host_lower = host_str.to_ascii_lowercase();
        allowed_domains.iter().any(|d| {
            let d_lower = d.to_ascii_lowercase();
            host_lower == d_lower || host_lower.ends_with(&format!(".{}", d_lower))
        })
    }

    /// Resolves DNS and guarantees that a **public web URL** resolves ONLY to globally routable
    /// public IP addresses (blocks loopback, RFC1918, `169.254.0.0/16` cloud metadata, CGNAT,
    /// unspecified, multicast, IPv6 ULA/link-local, and IPv4-mapped IPv6 bypasses).
    pub fn validate_public_url_post_dns(raw_url: &str) -> Result<Url> {
        let parsed =
            Url::parse(raw_url).map_err(|e| anyhow::anyhow!("Invalid URL '{}': {}", raw_url, e))?;
        match parsed.scheme() {
            "http" | "https" => {}
            other => bail!("Blocked unsupported URL scheme '{}': {}", other, raw_url),
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("URL missing host: '{}'", raw_url))?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            if is_non_public_ip(ip) {
                bail!(
                    "SSRF BLOCKED: public web fetch cannot target non-public IP {} (`{}`)",
                    ip,
                    raw_url
                );
            }
            return Ok(parsed);
        }
        let addrs: Vec<_> = (host, port)
            .to_socket_addrs()
            .map_err(|e| anyhow::anyhow!("DNS resolution failed for '{}': {}", host, e))?
            .collect();
        if addrs.is_empty() {
            bail!("DNS resolution returned no addresses for '{}'", host);
        }
        for sa in addrs {
            if is_non_public_ip(sa.ip()) {
                bail!(
                    "SSRF BLOCKED: host '{}' resolved to non-public IP {} (loopback/LAN/metadata forbidden)",
                    host,
                    sa.ip()
                );
            }
        }
        Ok(parsed)
    }

    /// Resolves DNS for a user-configured connector URL (`http_api` / `mcp_http`) and returns
    /// both the parsed URL and the validated `SocketAddr` list so callers can pin them with
    /// `reqwest::ClientBuilder::resolve_to_addrs` (eliminating DNS-rebinding TOCTOU).
    pub fn resolve_and_validate_connector_addrs(
        raw_url: &str,
        sovereign: bool,
    ) -> Result<(Url, Vec<SocketAddr>)> {
        // In sovereign mode, enforce hostname/IP local-only policy BEFORE issuing any DNS query
        // (prevents DNS exfiltration and blocks public domains proxied onto internal DNS subnets).
        if sovereign {
            Self::check_endpoint(raw_url, true)?;
        }
        let parsed = Url::parse(raw_url)
            .map_err(|e| anyhow::anyhow!("Invalid connector URL '{}': {}", raw_url, e))?;
        match parsed.scheme() {
            "http" | "https" => {}
            other => bail!("Blocked unsupported URL scheme '{}': {}", other, raw_url),
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("Connector URL missing host: '{}'", raw_url))?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            check_connector_ip(ip, sovereign, raw_url)?;
            return Ok((parsed, vec![SocketAddr::new(ip, port)]));
        }
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| anyhow::anyhow!("DNS resolution failed for '{}': {}", host, e))?
            .collect();
        if addrs.is_empty() {
            bail!("DNS resolution returned no addresses for '{}'", host);
        }
        for sa in &addrs {
            check_connector_ip(sa.ip(), sovereign, raw_url)?;
        }
        Ok((parsed, addrs))
    }

    /// Resolves DNS for a user-configured connector URL (`http_api` / `mcp_http`):
    /// - ALWAYS blocks link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), unspecified,
    ///   multicast, and IPv4-mapped metadata addresses.
    /// - When `sovereign == true`, requires EVERY resolved IP to be strictly loopback or RFC1918 LAN.
    pub fn validate_connector_url_post_dns(raw_url: &str, sovereign: bool) -> Result<Url> {
        Ok(Self::resolve_and_validate_connector_addrs(raw_url, sovereign)?.0)
    }
}

fn check_connector_ip(ip: IpAddr, sovereign: bool, raw_url: &str) -> Result<()> {
    if is_always_forbidden_ip(ip) {
        bail!(
            "SSRF BLOCKED: connector URL '{}' resolved to forbidden link-local/metadata/unspecified IP {}",
            raw_url,
            ip
        );
    }
    if sovereign && !is_local_ip(ip) {
        bail!(
            "SOVEREIGN LOCK: connector URL '{}' resolved to non-local IP {}",
            raw_url,
            ip
        );
    }
    Ok(())
}

fn is_link_local_or_metadata_url(parsed: &Url) -> bool {
    match parsed.host() {
        Some(Host::Ipv4(ip)) => is_always_forbidden_v4(ip),
        Some(Host::Ipv6(ip)) => is_always_forbidden_v6(ip),
        _ => false,
    }
}

fn is_local_or_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private()
}

fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

fn is_always_forbidden_v4(ip: Ipv4Addr) -> bool {
    ip.is_link_local() || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast()
}

fn is_unique_local_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn is_link_local_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_always_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_always_forbidden_v4(v4);
    }
    ip.is_unspecified() || ip.is_multicast() || is_link_local_v6(ip)
}

pub fn is_always_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_always_forbidden_v4(v4),
        IpAddr::V6(v6) => is_always_forbidden_v6(v6),
    }
}

/// Returns true for ANY IP address that is not globally routable public internet
/// (loopback, RFC1918 private, link-local/cloud metadata 169.254.0.0/16, CGNAT,
/// unspecified, broadcast, multicast, IPv6 ULA/link-local, IPv4-mapped private/loopback).
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_cgnat_v4(v4)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local_v6(v6)
                || is_link_local_v6(v6)
        }
    }
}

pub fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_or_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_local_or_private_v4(v4);
            }
            v6.is_loopback() || is_unique_local_v6(v6)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sovereign_blocks_prefix_spoof_metadata_and_allows_lan() {
        assert!(SovereignGuard::check_endpoint("http://127.0.0.1:8000/v1", true).is_ok());
        assert!(SovereignGuard::check_endpoint("http://localhost:11434/v1", true).is_ok());
        assert!(SovereignGuard::check_endpoint("http://10.0.0.42:8000/v1", true).is_ok());
        assert!(SovereignGuard::check_endpoint("https://192.168.1.50/v1", true).is_ok());

        // Cloud metadata & link-local MUST ALWAYS be blocked even when sovereign=false!
        assert!(
            SovereignGuard::check_endpoint("http://169.254.169.254/latest/meta-data", false)
                .is_err()
        );
        assert!(
            SovereignGuard::check_endpoint("http://169.254.169.254/latest/meta-data", true)
                .is_err()
        );
        assert!(!SovereignGuard::is_local_url("http://169.254.169.254/"));

        // Spoofed prefix MUST be blocked!
        assert!(SovereignGuard::check_endpoint("http://127.0.0.1.evil.com/v1", true).is_err());
        assert!(SovereignGuard::check_endpoint("https://api.openai.com/v1", true).is_err());
        assert!(SovereignGuard::check_endpoint("file:///etc/passwd", false).is_err());
    }

    #[test]
    fn public_post_dns_blocks_loopback_private_metadata_and_ipv4_mapped() {
        assert!(SovereignGuard::validate_public_url_post_dns("http://127.0.0.1:3847/").is_err());
        assert!(SovereignGuard::validate_public_url_post_dns("http://localhost:3847/").is_err());
        assert!(SovereignGuard::validate_public_url_post_dns("http://10.0.0.1/").is_err());
        assert!(SovereignGuard::validate_public_url_post_dns("http://169.254.169.254/").is_err());
        assert!(
            SovereignGuard::validate_public_url_post_dns("http://[::ffff:127.0.0.1]/").is_err()
        );
        assert!(
            SovereignGuard::validate_public_url_post_dns("http://[::ffff:169.254.169.254]/")
                .is_err()
        );
        assert!(SovereignGuard::validate_public_url_post_dns("http://93.184.216.34/").is_ok());
    }

    #[test]
    fn domain_allowlist_blocks_substring_spoof() {
        let allowed = vec!["docs.rs".into()];
        assert!(SovereignGuard::is_domain_allowed(
            "https://docs.rs/tokio",
            &allowed
        ));
        assert!(SovereignGuard::is_domain_allowed(
            "https://sub.docs.rs/tokio",
            &allowed
        ));
        assert!(!SovereignGuard::is_domain_allowed(
            "https://evil.com/?q=docs.rs",
            &allowed
        ));
        assert!(!SovereignGuard::is_domain_allowed(
            "https://fakedocs.rs/x",
            &allowed
        ));
    }
}
