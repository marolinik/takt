//! WO-002 control case C03 (FROZEN - do not edit).
//! Target file: crates/takt-core/src/lease.rs
//!
//! A symbol is leased by its id, `<file>::<symbol>`. On Windows the same file is written with
//! `\` or `/`, with or without a leading `./`. These spellings name one symbol: a lease taken
//! under one of them is seen, renewed and released under all of them.

use takt_core::lease::SymbolLeaseTable;

fn table() -> (tempfile::TempDir, SymbolLeaseTable) {
    let tmp = tempfile::tempdir().unwrap();
    let table = SymbolLeaseTable::open(tmp.path()).unwrap();
    (tmp, table)
}

#[test]
fn another_owner_cannot_take_the_same_symbol_under_another_spelling() {
    let (_tmp, t) = table();
    assert!(
        t.acquire("src\\auth.rs::verify_jwt", "alice", "loop-1", 60)
            .unwrap()
            .is_ok()
    );
    let conflict = t
        .acquire("src/auth.rs::verify_jwt", "bob", "loop-2", 60)
        .unwrap()
        .unwrap_err();
    assert_eq!(conflict.current_owner, "alice");

    let (_tmp, t) = table();
    assert!(
        t.acquire(
            "./crates/core/src/lib.rs::Engine::run",
            "alice",
            "loop-1",
            60
        )
        .unwrap()
        .is_ok()
    );
    assert!(
        t.acquire(
            "crates\\core\\src\\lib.rs::Engine::run",
            "bob",
            "loop-2",
            60
        )
        .unwrap()
        .is_err()
    );
    assert!(
        t.acquire("crates/core/src/lib.rs::Engine::run", "bob", "loop-2", 60)
            .unwrap()
            .is_err()
    );
}

#[test]
fn renewing_under_another_spelling_keeps_a_single_lease() {
    let (_tmp, t) = table();
    t.acquire("src/auth.rs::verify_jwt", "alice", "loop-1", 60)
        .unwrap()
        .unwrap();
    t.acquire("src\\auth.rs::verify_jwt", "alice", "loop-1", 60)
        .unwrap()
        .unwrap();
    t.acquire("./src/auth.rs::verify_jwt", "alice", "loop-1", 60)
        .unwrap()
        .unwrap();
    assert_eq!(t.list_active().unwrap().len(), 1);
}

#[test]
fn a_lease_is_released_under_any_spelling() {
    let (_tmp, t) = table();
    t.acquire("src/auth.rs::verify_jwt", "alice", "loop-1", 60)
        .unwrap()
        .unwrap();
    t.release("src\\auth.rs::verify_jwt", "alice").unwrap();
    assert!(t.list_active().unwrap().is_empty());
    assert!(
        t.acquire("src/auth.rs::verify_jwt", "bob", "loop-2", 60)
            .unwrap()
            .is_ok()
    );
}

#[test]
fn release_by_someone_else_changes_nothing_under_any_spelling() {
    let (_tmp, t) = table();
    t.acquire("src/auth.rs::verify_jwt", "alice", "loop-1", 60)
        .unwrap()
        .unwrap();
    t.release("src\\auth.rs::verify_jwt", "bob").unwrap();
    assert!(
        t.acquire("./src/auth.rs::verify_jwt", "bob", "loop-2", 60)
            .unwrap()
            .is_err()
    );
}

#[test]
fn different_symbols_and_different_files_do_not_collide() {
    let (_tmp, t) = table();
    t.acquire("src/auth.rs::verify_jwt", "alice", "loop-1", 60)
        .unwrap()
        .unwrap();
    assert!(
        t.acquire("src\\auth.rs::issue_jwt", "bob", "loop-2", 60)
            .unwrap()
            .is_ok()
    );
    assert!(
        t.acquire("src/auth/rs.rs::verify_jwt", "bob", "loop-2", 60)
            .unwrap()
            .is_ok()
    );
    assert!(
        t.acquire("lib/src/auth.rs::verify_jwt", "bob", "loop-2", 60)
            .unwrap()
            .is_ok()
    );
    assert_eq!(t.list_active().unwrap().len(), 4);
}
