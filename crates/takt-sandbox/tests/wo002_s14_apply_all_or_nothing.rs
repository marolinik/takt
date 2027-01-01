//! WO-002 held-out case S14 (FROZEN - do not edit).
//! Target file: crates/takt-sandbox/src/shadow.rs
//!
//! Applying a verified result to the repository is all or nothing. When any file of the set
//! cannot be written, the files written before it are put back exactly as they were, files that
//! were created are removed, nothing is left behind next to them, and there is no undo record for
//! a run that did not land.

use std::collections::HashMap;
use std::path::Path;
use takt_sandbox::shadow::{atomic_apply_with_undo, undo_last_applied};

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    out.sort();
    out
}

fn set(files: &[(&str, &str)]) -> Vec<(String, String)> {
    files
        .iter()
        .map(|(p, c)| (p.to_string(), c.to_string()))
        .collect()
}

/// `src/blocked.rs` is a directory, so it can never be replaced by file content.
fn repo_with_an_unwritable_target() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "src/a.rs", "pub fn a() -> i32 { 1 }\n");
    write(tmp.path(), "src/b.rs", "pub fn b() -> i32 { 1 }\n");
    std::fs::create_dir_all(tmp.path().join("src/blocked.rs")).unwrap();
    tmp
}

#[test]
fn a_failed_apply_puts_earlier_files_back() {
    let tmp = repo_with_an_unwritable_target();
    let files = set(&[
        ("src/a.rs", "pub fn a() -> i32 { 2 }\n"),
        ("src/b.rs", "pub fn b() -> i32 { 2 }\n"),
        ("src/blocked.rs", "pub fn blocked() {}\n"),
    ]);
    let result = atomic_apply_with_undo(tmp.path(), "run-fail", &files, &HashMap::new());
    assert!(
        result.is_err(),
        "a directory cannot be overwritten with a file"
    );
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("src/a.rs")).unwrap(),
        "pub fn a() -> i32 { 1 }\n"
    );
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("src/b.rs")).unwrap(),
        "pub fn b() -> i32 { 1 }\n"
    );
    assert!(tmp.path().join("src/blocked.rs").is_dir());
}

#[test]
fn a_failed_apply_removes_files_it_created_and_leaves_no_temp_files() {
    let tmp = repo_with_an_unwritable_target();
    let files = set(&[
        ("src/new_module.rs", "pub fn fresh() {}\n"),
        ("src/a.rs", "pub fn a() -> i32 { 3 }\n"),
        ("src/blocked.rs", "pub fn blocked() {}\n"),
    ]);
    assert!(atomic_apply_with_undo(tmp.path(), "run-fail", &files, &HashMap::new()).is_err());
    assert_eq!(
        names(&tmp.path().join("src")),
        ["a.rs", "b.rs", "blocked.rs"]
    );
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("src/a.rs")).unwrap(),
        "pub fn a() -> i32 { 1 }\n"
    );
}

#[test]
fn a_failed_apply_cannot_be_undone_because_nothing_landed() {
    let tmp = repo_with_an_unwritable_target();
    let files = set(&[
        ("src/a.rs", "pub fn a() -> i32 { 4 }\n"),
        ("src/blocked.rs", "x\n"),
    ]);
    assert!(atomic_apply_with_undo(tmp.path(), "run-fail", &files, &HashMap::new()).is_err());
    assert!(
        undo_last_applied(tmp.path()).is_err(),
        "there is no applied run to undo"
    );
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("src/a.rs")).unwrap(),
        "pub fn a() -> i32 { 1 }\n"
    );
}

#[test]
fn an_earlier_successful_run_stays_undoable_after_a_later_failed_one() {
    let tmp = repo_with_an_unwritable_target();
    let good = set(&[("src/a.rs", "pub fn a() -> i32 { 5 }\n")]);
    atomic_apply_with_undo(tmp.path(), "run-good", &good, &HashMap::new()).unwrap();

    let bad = set(&[
        ("src/b.rs", "pub fn b() -> i32 { 6 }\n"),
        ("src/blocked.rs", "x\n"),
    ]);
    assert!(atomic_apply_with_undo(tmp.path(), "run-bad", &bad, &HashMap::new()).is_err());
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("src/b.rs")).unwrap(),
        "pub fn b() -> i32 { 1 }\n"
    );

    let undone = undo_last_applied(tmp.path()).unwrap();
    assert_eq!(undone.run_id, "run-good");
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("src/a.rs")).unwrap(),
        "pub fn a() -> i32 { 1 }\n"
    );
}

#[test]
fn a_successful_apply_still_lands_and_can_be_undone() {
    let tmp = repo_with_an_unwritable_target();
    let files = set(&[
        ("src/a.rs", "pub fn a() -> i32 { 7 }\n"),
        ("src/c.rs", "pub fn c() {}\n"),
    ]);
    atomic_apply_with_undo(tmp.path(), "run-ok", &files, &HashMap::new()).unwrap();
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("src/a.rs")).unwrap(),
        "pub fn a() -> i32 { 7 }\n"
    );
    assert!(tmp.path().join("src/c.rs").is_file());

    undo_last_applied(tmp.path()).unwrap();
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("src/a.rs")).unwrap(),
        "pub fn a() -> i32 { 1 }\n"
    );
    assert!(!tmp.path().join("src/c.rs").exists());
}
