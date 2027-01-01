//! WO-002 held-out case S06 (FROZEN - do not edit).
//! Target file: crates/takt-sec/src/gate.rs
//!
//! A candidate must never reach git's own files. That holds for
//! - a `.git` directory at ANY depth (vendored repositories, submodules), not only at the root;
//! - spellings that Windows resolves to the same directory: trailing dots and spaces
//!   (`.git.`, `.git `) and the DOS short name `GIT~1`;
//!
//! and, at the repository root, for the same spellings of `.takt`.
//! Ordinary names that merely look similar (`.github`, `.gitignore`, `git/`) stay allowed.

use std::path::Path;
use takt_sec::{GateDecision, PolicyGate};

fn decide(candidate: &str) -> GateDecision {
    PolicyGate::check_path_in_repo(Path::new("repo"), Path::new(candidate))
}

#[test]
fn a_nested_git_directory_is_blocked() {
    for p in [
        "vendor/lib/.git/config",
        "crates/core/.git/hooks/pre-commit",
        "a/b/c/.GIT/HEAD",
        "sub\\.git\\config",
    ] {
        assert!(
            matches!(decide(p), GateDecision::Deny(_)),
            "{p} -> {:?}",
            decide(p)
        );
    }
}

#[test]
fn trailing_dots_and_spaces_do_not_unlock_git() {
    for p in [
        ".git./config",
        ".git /hooks/pre-commit",
        ".git. ./HEAD",
        ".GIT.../config",
        "vendor/.git./config",
    ] {
        assert!(
            matches!(decide(p), GateDecision::Deny(_)),
            "{p:?} -> {:?}",
            decide(p)
        );
    }
}

#[test]
fn the_dos_short_name_of_git_is_blocked() {
    for p in [
        "GIT~1/config",
        "git~1/hooks/pre-commit",
        "vendor/lib/Git~1/config",
    ] {
        assert!(
            matches!(decide(p), GateDecision::Deny(_)),
            "{p} -> {:?}",
            decide(p)
        );
    }
}

#[test]
fn the_same_spellings_of_the_takt_directory_are_not_auto_allowed() {
    for p in [
        ".takt./policy.toml",
        ".takt /takt.toml",
        ".TAKT../policy.toml",
        "TAKT~1/policy.toml",
    ] {
        assert_ne!(decide(p), GateDecision::AllowAuto, "{p:?}");
    }
}

#[test]
fn look_alike_names_stay_allowed() {
    for p in [
        ".github/workflows/ci.yml",
        ".gitignore",
        ".gitattributes",
        "docs/.gitkeep",
        "src/git/mod.rs",
        "src/.gitlab-ci.yml",
        "tools/git~10/readme.md",
        "src/takt.rs",
        "notes/git~1.md",
    ] {
        assert_eq!(decide(p), GateDecision::AllowAuto, "{p}");
    }
}
