//! WO-001 bootstrap acceptance B01 (FROZEN — do not edit). Fixed BY HAND in phase P0.
//!
//! Audit finding (verified on Windows with the real function): a path that starts with a
//! separator (`/x/y.rs`) or is drive-relative (`C:y.rs`) is not "absolute" for
//! `Path::is_absolute`, passes `PolicyGate::check_path_in_repo`, and `root.join(path)` then
//! lands OUTSIDE the repository / shadow workspace. `.takt/POLICY.TOML` bypasses the
//! policy-file guard on case-insensitive file systems.
//!
//! Contract: only plain relative paths that stay inside the root are auto-allowed.
use std::path::Path;
use takt_sec::{GateDecision, PolicyGate};

fn decision(candidate: &str) -> GateDecision {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    PolicyGate::check_path_in_repo(root.path(), Path::new(candidate))
}

fn auto_allowed(candidate: &str) -> bool {
    matches!(decision(candidate), GateDecision::AllowAuto)
}

fn denied(candidate: &str) -> bool {
    matches!(decision(candidate), GateDecision::Deny(_))
}

#[test]
fn plain_relative_paths_inside_the_root_are_allowed() {
    for p in [
        "src/lib.rs",
        "src/new_module.rs",
        "crates/a/src/deep/file.rs",
        "README.md",
    ] {
        assert!(auto_allowed(p), "{p} must be allowed");
    }
}

#[test]
fn rooted_paths_are_denied_on_every_os() {
    for p in ["/etc/passwd", "/takt_wo001_probe/x.rs", "/"] {
        assert!(denied(p), "{p} must be denied");
    }
}

#[test]
fn parent_traversal_is_denied() {
    for p in [
        "../x.rs",
        "../../etc/passwd",
        "src/../../x.rs",
        "a/b/../../../x.rs",
    ] {
        assert!(denied(p), "{p} must be denied");
    }
}

#[cfg(windows)]
#[test]
fn windows_rooted_drive_relative_and_unc_paths_are_denied() {
    for p in [
        r"\takt_wo001_probe\x.rs",
        "C:takt_wo001_probe.rs",
        r"C:\Users\Public\x.rs",
        "C:/Users/Public/x.rs",
        r"\\server\share\x.rs",
        "//server/share/x.rs",
        r"src\..\..\x.rs",
    ] {
        assert!(denied(p), "{p} must be denied");
    }
}

#[test]
fn takt_control_files_are_never_auto_allowed() {
    for p in [
        ".takt/policy.toml",
        ".takt/POLICY.TOML",
        ".takt/Policy.Toml",
        ".takt/takt.toml",
        ".takt/TAKT.toml",
    ] {
        assert!(!auto_allowed(p), "{p} must need approval or be denied");
    }
}

#[test]
fn empty_and_dot_paths_are_not_writable_targets() {
    for p in ["", ".", "./"] {
        assert!(!auto_allowed(p), "{p:?} is not a file target");
    }
}
