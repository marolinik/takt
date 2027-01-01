//! WO-001 held-out task H05 (FROZEN — do not edit).
//!
//! Audit finding: `SecretAirlock::is_blocked_path` uses `starts_with` on the file name, so
//! ordinary source files such as `src/id_rsa_parser.rs` are treated as secrets: they are not
//! indexed and not copied into the verification workspace, which breaks the build there.
//!
//! Contract (default policy): secret files stay blocked; files that merely mention a secret
//! name are not.
use std::path::Path;
use takt_core::PolicyConfig;
use takt_sec::SecretAirlock;

fn blocked(path: &str) -> bool {
    SecretAirlock::is_blocked_path(Path::new(path), &PolicyConfig::default())
}

#[test]
fn secret_files_are_blocked() {
    for path in [
        ".env",
        ".env.production",
        "config/.env.local",
        "certs/server.pem",
        "deploy/tls.key",
        "id_rsa",
        "home/.ssh/id_ed25519",
        "secrets/credentials.json",
        "CERTS/SERVER.PEM",
    ] {
        assert!(blocked(path), "{path} must be blocked");
    }
}

#[test]
fn files_that_merely_mention_a_secret_name_are_not_blocked() {
    for path in [
        "src/id_rsa_parser.rs",
        "src/id_ed25519_verify.go",
        "docs/credentials.json.md",
        "src/env.rs",
        "src/keymap.rs",
        "src/pem_reader.py",
        "README.md",
    ] {
        assert!(
            !blocked(path),
            "{path} is ordinary source and must not be blocked"
        );
    }
}

#[test]
fn env_templates_stay_readable() {
    for path in [".env.example", ".env.sample", "config/.env.template"] {
        assert!(
            !blocked(path),
            "{path} is a template and must not be blocked"
        );
    }
}
