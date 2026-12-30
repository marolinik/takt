use anyhow::{Result, bail};
use std::net::{IpAddr, Ipv4Addr};
use url::{Host, Url};

/// Sovereign Network Lock:
/// Uses strict URL parsing (`url::Url`) to guarantee zero egress beyond loopback or
/// RFC1918 private LAN endpoints when `--sovereign` is active.
/// Defeats prefix-spoofing attacks like `http://127.0.0.1.evil.com`.
pub struct SovereignGuard;

impl SovereignGuard {
    pub fn check_endpoint(raw_url: &str, sovereign: bool) -> Result<()> {
        let parsed = Url::parse(raw_url)
            .map_err(|e| anyhow::anyhow!("Invalid endpoint URL '{}': {}", raw_url, e))?;

        match parsed.scheme() {
            "http" | "https" => {}
            other => bail!("Blocked unsupported URL scheme '{}': {}", other, raw_url),
        }

        if !sovereign {
            return Ok(());
        }

        if !Self::is_local_url(raw_url) {
            bail!(
                "SOVEREIGN LOCK: Blocked external egress to '{}'",
                raw_url
            );
        }
        Ok(())
    }

    /// Returns true strictly for loopback or RFC1918 private LAN HTTP(S) URLs.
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
}

fn is_local_or_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private()
}

fn is_unique_local_v6(ip: std::net::Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

pub fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_or_private_v4(v4),
        IpAddr::V6(v6) => v6.is_loopback() || is_unique_local_v6(v6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sovereign_blocks_prefix_spoof_and_allows_lan() {
        assert!(SovereignGuard::check_endpoint("http://127.0.0.1:8000/v1", true).is_ok());
        assert!(SovereignGuard::check_endpoint("http://localhost:11434/v1", true).is_ok());
        assert!(SovereignGuard::check_endpoint("http://10.0.0.42:8000/v1", true).is_ok());
        assert!(SovereignGuard::check_endpoint("https://192.168.1.50/v1", true).is_ok());

        // Spoofed prefix MUST be blocked!
        assert!(SovereignGuard::check_endpoint("http://127.0.0.1.evil.com/v1", true).is_err());
        assert!(SovereignGuard::check_endpoint("https://api.openai.com/v1", true).is_err());
        assert!(SovereignGuard::check_endpoint("file:///etc/passwd", false).is_err());
    }

    #[test]
    fn domain_allowlist_blocks_substring_spoof() {
        let allowed = vec!["docs.rs".into()];
        assert!(SovereignGuard::is_domain_allowed("https://docs.rs/tokio", &allowed));
        assert!(SovereignGuard::is_domain_allowed("https://sub.docs.rs/tokio", &allowed));
        assert!(!SovereignGuard::is_domain_allowed("https://evil.com/?q=docs.rs", &allowed));
        assert!(!SovereignGuard::is_domain_allowed("https://fakedocs.rs/x", &allowed));
    }
}
