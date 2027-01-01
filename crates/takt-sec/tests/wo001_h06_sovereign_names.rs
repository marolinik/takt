//! WO-001 held-out task H06 (FROZEN — do not edit).
//!
//! Audit finding: `SovereignGuard::is_local_url` trusts host NAMES ending in `.local` or
//! `.internal` and treats link-local addresses as LAN. A name proves nothing about where the
//! traffic goes, so `--sovereign` is not the "hard lock" the documentation promises.
//!
//! Contract: locality is decided by IP literals only (loopback, RFC 1918, IPv6 loopback and
//! unique-local), plus the literal name `localhost`.
use takt_sec::SovereignGuard;

#[test]
fn loopback_and_private_ip_literals_are_local() {
    for url in [
        "http://127.0.0.1:11434/v1",
        "http://localhost:11434/v1",
        "http://LOCALHOST:8080",
        "http://10.0.0.42:8000/v1",
        "https://192.168.1.50/v1",
        "http://172.16.5.4:8000",
        "http://[::1]:8080/v1",
        "http://[fd12:3456:789a::1]:8000/v1",
    ] {
        assert!(SovereignGuard::is_local_url(url), "{url} must be local");
    }
}

#[test]
fn host_names_are_not_trusted_as_local() {
    for url in [
        "http://attacker.local/v1",
        "http://gpu.evil.internal/v1",
        "http://localhost.evil.com/v1",
        "http://127.0.0.1.evil.com/v1",
        "https://api.openai.com/v1",
    ] {
        assert!(
            !SovereignGuard::is_local_url(url),
            "{url} must not be local"
        );
    }
}

#[test]
fn link_local_public_and_unspecified_addresses_are_not_local() {
    for url in [
        "http://169.254.169.254/latest/meta-data",
        "http://0.0.0.0:8000/v1",
        "http://8.8.8.8/v1",
        "http://172.32.0.1/v1",
        "http://[2001:db8::1]/v1",
    ] {
        assert!(
            !SovereignGuard::is_local_url(url),
            "{url} must not be local"
        );
    }
}

#[test]
fn sovereign_mode_rejects_named_hosts_and_non_sovereign_mode_allows_them() {
    assert!(SovereignGuard::check_endpoint("http://gpu.evil.internal/v1", true).is_err());
    assert!(SovereignGuard::check_endpoint("http://gpu.evil.internal/v1", false).is_ok());
    assert!(SovereignGuard::check_endpoint("http://10.0.0.42:8000/v1", true).is_ok());
    assert!(SovereignGuard::check_endpoint("file:///etc/passwd", false).is_err());
}
