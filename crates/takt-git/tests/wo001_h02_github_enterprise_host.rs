//! WO-001 held-out task H02 (FROZEN — do not edit).
//!
//! Audit finding: `parse_remote_url` classifies every host that *contains* "github" as public
//! GitHub. Issue/PR/CI calls then go to `https://api.github.com` with the user's token, even for
//! GitHub Enterprise hosts and look-alike domains.
//!
//! Contract: only `github.com` (optionally `www.github.com`) is `ForgeKind::GitHub`.
use takt_git::{ForgeKind, parse_remote_url};

fn kind(url: &str) -> ForgeKind {
    parse_remote_url(url)
        .unwrap_or_else(|| panic!("{url} must parse"))
        .kind
}

#[test]
fn public_github_is_detected() {
    assert_eq!(kind("git@github.com:takt-dev/takt.git"), ForgeKind::GitHub);
    assert_eq!(
        kind("https://github.com/takt-dev/takt.git"),
        ForgeKind::GitHub
    );
    assert_eq!(kind("https://GitHub.com/takt-dev/takt"), ForgeKind::GitHub);
    assert_eq!(
        kind("https://www.github.com/takt-dev/takt"),
        ForgeKind::GitHub
    );
}

#[test]
fn enterprise_and_lookalike_hosts_are_not_public_github() {
    for url in [
        "https://github.mycorp.com/core/engine.git",
        "git@github.internal.bank:core/engine.git",
        "https://notgithub.com/a/b.git",
        "https://github.com.evil.example/a/b.git",
    ] {
        assert_ne!(
            kind(url),
            ForgeKind::GitHub,
            "{url} must not be treated as github.com"
        );
    }
}

#[test]
fn owner_and_repo_are_still_extracted() {
    let r = parse_remote_url("https://github.mycorp.com/core/engine.git").unwrap();
    assert_eq!((r.owner.as_str(), r.repo.as_str()), ("core", "engine"));
    assert_eq!(r.host, "github.mycorp.com");
}

#[test]
fn self_hosted_gitlab_is_still_detected() {
    assert_eq!(
        kind("https://gitlab.internal.corp/core/engine.git"),
        ForgeKind::GitLab
    );
}
