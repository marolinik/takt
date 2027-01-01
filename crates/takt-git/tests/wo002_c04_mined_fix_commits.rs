//! WO-002 control case C04 (FROZEN - do not edit).
//! Target file: crates/takt-git/src/lib.rs
//!
//! Scar mining reads the history for commits that repaired something: fix, fixes, fixed, fixing,
//! hotfix, bugfix, bug, bugs, revert, reverts, reverted - as whole words, in any letter case.
//! A commit whose subject merely contains those letters ("debug", "prefix", "fixtures") is not a
//! repair and leaves no scar.

use std::path::Path;
use takt_git::GitConnector;
use takt_scars::ScarStore;

fn git(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=TAKT",
            "-c",
            "user.email=takt@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .expect("git is installed");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A repository with one commit per `(file, subject)`, oldest first.
fn history(commits: &[(&str, &str)]) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    git(tmp.path(), &["init", "-q", "-b", "main"]);
    for (i, (file, subject)) in commits.iter().enumerate() {
        std::fs::write(
            tmp.path().join(file),
            format!("pub const REVISION: usize = {i};\n"),
        )
        .unwrap();
        git(tmp.path(), &["add", file]);
        git(tmp.path(), &["commit", "-q", "-m", subject]);
    }
    tmp
}

/// Mines the repository and returns (reported count, lessons of the stored scars).
async fn mine(repo: &Path) -> (usize, Vec<String>) {
    let store_dir = tempfile::tempdir().unwrap();
    let scars = ScarStore::open(store_dir.path()).unwrap();
    let count = GitConnector::mine_historical_scars(repo, &scars, 50)
        .await
        .unwrap();
    let lessons = scars
        .list_all_active(100)
        .unwrap()
        .into_iter()
        .map(|s| s.lesson)
        .collect();
    (count, lessons)
}

#[tokio::test]
async fn subjects_that_only_contain_the_letters_leave_no_scar() {
    let repo = history(&[
        ("a.rs", "Add test fixtures for the parser"),
        ("b.rs", "Improve debug output of the router"),
        ("c.rs", "Rename the prefix option"),
        ("d.rs", "Document the suffix rules"),
        ("e.rs", "Attach a debugger hook"),
        ("f.rs", "Parse postfix operators"),
        ("g.rs", "Add a fixture loader"),
    ]);
    let (count, lessons) = mine(repo.path()).await;
    assert_eq!(count, 0, "mined: {lessons:?}");
    assert!(lessons.is_empty(), "{lessons:?}");
}

#[tokio::test]
async fn every_spelling_of_a_repair_is_mined() {
    let subjects = [
        ("a.rs", "fix: prevent divide by zero"),
        ("b.rs", "Fixes #12: wrong sign in totals"),
        ("c.rs", "Fixed the retry loop"),
        ("d.rs", "Fixing a flaky timeout"),
        ("e.rs", "hotfix for the login page"),
        ("f.rs", "Revert \"Add response cache\""),
        ("g.rs", "Bug: off by one in the pager"),
        ("h.rs", "bugfix: empty input crashed the lexer"),
        ("i.rs", "Two bugs in date parsing"),
        ("j.rs", "Reverted the migration"),
        ("k.rs", "URGENT HOTFIX"),
    ];
    let repo = history(&subjects);
    let (count, lessons) = mine(repo.path()).await;
    assert_eq!(count, subjects.len(), "mined: {lessons:?}");
    for (_, subject) in subjects {
        assert!(
            lessons.iter().any(|l| l.contains(subject)),
            "no scar for {subject:?} in {lessons:?}"
        );
    }
}

#[tokio::test]
async fn a_mixed_history_yields_only_the_repairs() {
    let repo = history(&[
        ("a.rs", "Add fixtures"),
        ("b.rs", "fix(parser): accept empty arrays"),
        ("c.rs", "More debug logging"),
        ("d.rs", "Revert the prefix change"),
        ("e.rs", "Tidy the suffix table"),
    ]);
    let (count, lessons) = mine(repo.path()).await;
    assert_eq!(count, 2, "mined: {lessons:?}");
    assert!(
        lessons
            .iter()
            .any(|l| l.contains("fix(parser): accept empty arrays")),
        "{lessons:?}"
    );
    assert!(
        lessons
            .iter()
            .any(|l| l.contains("Revert the prefix change")),
        "{lessons:?}"
    );
}
