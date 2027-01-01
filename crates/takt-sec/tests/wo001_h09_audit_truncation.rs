//! WO-001 held-out task H09 (FROZEN — do not edit).
//!
//! Audit finding: `AuditLedger::verify_chain` reports VALID after the tail of
//! `.takt/audit.jsonl` (or the whole file) has been deleted, because nothing records how long
//! the chain is supposed to be.
//!
//! Contract: truncation is detected. (A reader with write access to everything under `.takt/`
//! can still forge a consistent state; that limit must be documented, not hidden.)
use takt_sec::AuditLedger;

fn ledger_path(root: &std::path::Path) -> std::path::PathBuf {
    root.join(".takt").join("audit.jsonl")
}

#[test]
fn deleting_the_tail_of_the_ledger_is_detected() {
    let tmp = tempfile::tempdir().unwrap();
    let mut ledger = AuditLedger::open(tmp.path()).unwrap();
    ledger.record("LOOP_START", "id=1").unwrap();
    ledger.record("LOOP_APPLIED", "id=1 files=2").unwrap();
    ledger.record("LOOP_START", "id=2").unwrap();
    drop(ledger);
    assert!(AuditLedger::verify_chain(tmp.path()).unwrap().valid);

    let text = std::fs::read_to_string(ledger_path(tmp.path())).unwrap();
    let first_line = text.lines().next().unwrap().to_string() + "\n";
    std::fs::write(ledger_path(tmp.path()), first_line).unwrap();

    let report = AuditLedger::verify_chain(tmp.path()).unwrap();
    assert!(
        !report.valid,
        "a ledger that lost its last two entries must not verify"
    );
}

#[test]
fn deleting_the_whole_ledger_after_use_is_detected() {
    let tmp = tempfile::tempdir().unwrap();
    let mut ledger = AuditLedger::open(tmp.path()).unwrap();
    ledger.record("LOOP_START", "id=1").unwrap();
    ledger.record("LOOP_APPLIED", "id=1").unwrap();
    drop(ledger);

    std::fs::remove_file(ledger_path(tmp.path())).unwrap();
    assert!(!AuditLedger::verify_chain(tmp.path()).unwrap().valid);
}

#[test]
fn a_repository_that_never_recorded_anything_verifies() {
    let tmp = tempfile::tempdir().unwrap();
    let report = AuditLedger::verify_chain(tmp.path()).unwrap();
    assert!(report.valid);
    assert_eq!(report.entries_checked, 0);
}

#[test]
fn reopening_and_appending_keeps_the_chain_valid() {
    let tmp = tempfile::tempdir().unwrap();
    AuditLedger::open(tmp.path())
        .unwrap()
        .record("A", "1")
        .unwrap();
    AuditLedger::open(tmp.path())
        .unwrap()
        .record("B", "2")
        .unwrap();
    let mut third = AuditLedger::open(tmp.path()).unwrap();
    third.record("C", "3").unwrap();
    third.record("D", "4").unwrap();

    let report = AuditLedger::verify_chain(tmp.path()).unwrap();
    assert!(report.valid);
    assert_eq!(report.entries_checked, 4);
}

#[test]
fn editing_an_entry_is_still_detected() {
    let tmp = tempfile::tempdir().unwrap();
    let mut ledger = AuditLedger::open(tmp.path()).unwrap();
    ledger.record("LOOP_START", "goal=fast").unwrap();
    ledger.record("LOOP_APPLIED", "ms=12").unwrap();
    drop(ledger);

    let text = std::fs::read_to_string(ledger_path(tmp.path())).unwrap();
    std::fs::write(
        ledger_path(tmp.path()),
        text.replace("goal=fast", "goal=evil"),
    )
    .unwrap();
    let report = AuditLedger::verify_chain(tmp.path()).unwrap();
    assert!(!report.valid);
    assert_eq!(report.first_corrupt_line, Some(1));
}
