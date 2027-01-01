//! WO-002 held-out case S07 (FROZEN - do not edit).
//! Target file: crates/takt-sec/src/gate.rs
//!
//! `normalize_repo_rel` promises one clean spelling per file: forward slashes, no `.` segments,
//! no doubled separators, no `..` left inside. The engine compares paths as text, so
//! `src/./lib.rs` and `src/lib.rs` must come out identical.

use takt_sec::PolicyGate;

fn norm(root: &std::path::Path, raw: &str) -> String {
    PolicyGate::normalize_repo_rel(root, raw).unwrap_or_else(|e| panic!("{raw:?} was refused: {e}"))
}

#[test]
fn dot_segments_and_doubled_separators_are_removed() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(norm(tmp.path(), "src/./lib.rs"), "src/lib.rs");
    assert_eq!(norm(tmp.path(), "./src//lib.rs"), "src/lib.rs");
    assert_eq!(norm(tmp.path(), "src/./util/./mod.rs"), "src/util/mod.rs");
    assert_eq!(norm(tmp.path(), "src\\.\\lib.rs"), "src/lib.rs");
}

#[test]
fn parent_segments_that_stay_inside_are_resolved() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(norm(tmp.path(), "src/util/../lib.rs"), "src/lib.rs");
    assert_eq!(norm(tmp.path(), "src/a/b/../../c/./d.rs"), "src/c/d.rs");
    assert_eq!(norm(tmp.path(), "src\\util\\..\\lib.rs"), "src/lib.rs");
}

#[test]
fn clean_paths_are_returned_unchanged_and_the_result_is_stable() {
    let tmp = tempfile::tempdir().unwrap();
    for raw in ["src/lib.rs", "Cargo.toml", "crates/core/src/a_b.rs"] {
        assert_eq!(norm(tmp.path(), raw), raw);
    }
    let once = norm(tmp.path(), "./src/x/../y//z.rs");
    assert_eq!(once, "src/y/z.rs");
    assert_eq!(norm(tmp.path(), &once), once);
}

#[test]
fn paths_that_leave_the_repository_or_name_control_files_are_still_refused() {
    let tmp = tempfile::tempdir().unwrap();
    for raw in [
        "../outside.rs",
        "src/../../outside.rs",
        "src/../.git/config",
        ".",
        "src/..",
    ] {
        assert!(
            PolicyGate::normalize_repo_rel(tmp.path(), raw).is_err(),
            "{raw:?} must be refused"
        );
    }
}
