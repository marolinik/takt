//! WO-002 control case C06 (FROZEN - do not edit).
//! Target file: crates/takt-scars/src/lib.rs
//!
//! A scar is a failure plus the lesson learned from it. When the same failure is recorded again
//! without a lesson (empty or blank text), the lesson already stored is kept: a repeat raises the
//! hit count, it never erases knowledge. A repeat that brings a new lesson replaces the old one.

use takt_scars::{Scar, ScarStore};

const SCOPE: &str = "src/db.rs";
const SIGNATURE: &str = "sig-wal-copy";
const LESSON: &str = "Checkpoint the WAL before copying the database file.";

fn store() -> (tempfile::TempDir, ScarStore) {
    let tmp = tempfile::tempdir().unwrap();
    let store = ScarStore::open(tmp.path()).unwrap();
    (tmp, store)
}

fn only_scar(store: &ScarStore) -> Scar {
    let mut all = store.list_all_active(10).unwrap();
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

#[test]
fn a_repeat_without_a_lesson_keeps_the_stored_lesson() {
    let (_tmp, store) = store();
    let first = store
        .record_scar(SCOPE, SIGNATURE, LESSON, "draft_revert")
        .unwrap();
    let second = store
        .record_scar(SCOPE, SIGNATURE, "", "draft_revert")
        .unwrap();
    assert_eq!(first, second, "the same failure is the same scar");
    let scar = only_scar(&store);
    assert_eq!(scar.lesson, LESSON);
    assert_eq!(scar.hits, 2);
}

#[test]
fn a_repeat_with_a_blank_lesson_keeps_the_stored_lesson() {
    let (_tmp, store) = store();
    store
        .record_scar(SCOPE, SIGNATURE, LESSON, "draft_revert")
        .unwrap();
    store
        .record_scar(SCOPE, SIGNATURE, "  \n\t ", "draft_revert")
        .unwrap();
    store
        .record_scar(SCOPE, SIGNATURE, "", "human_reject")
        .unwrap();
    let scar = only_scar(&store);
    assert_eq!(scar.lesson, LESSON);
    assert_eq!(scar.hits, 3);
}

#[test]
fn a_repeat_with_a_new_lesson_replaces_the_old_one() {
    let (_tmp, store) = store();
    store
        .record_scar(SCOPE, SIGNATURE, LESSON, "draft_revert")
        .unwrap();
    store
        .record_scar(SCOPE, SIGNATURE, "Open the copy read-only.", "draft_revert")
        .unwrap();
    assert_eq!(only_scar(&store).lesson, "Open the copy read-only.");
}

#[test]
fn a_first_record_without_a_lesson_is_filled_in_later() {
    let (_tmp, store) = store();
    store
        .record_scar(SCOPE, SIGNATURE, "", "draft_revert")
        .unwrap();
    assert_eq!(only_scar(&store).lesson, "");
    store
        .record_scar(SCOPE, SIGNATURE, LESSON, "draft_revert")
        .unwrap();
    let scar = only_scar(&store);
    assert_eq!(scar.lesson, LESSON);
    assert_eq!(scar.hits, 2);
}

#[test]
fn the_kept_lesson_is_still_found_by_a_text_query() {
    let (_tmp, store) = store();
    store
        .record_scar(SCOPE, SIGNATURE, LESSON, "draft_revert")
        .unwrap();
    store
        .record_scar(SCOPE, SIGNATURE, "", "draft_revert")
        .unwrap();
    let found = store
        .query_relevant("src/other.rs", Some("checkpoint WAL database"), 5)
        .unwrap();
    assert!(found.iter().any(|s| s.lesson == LESSON), "{found:?}");
}
