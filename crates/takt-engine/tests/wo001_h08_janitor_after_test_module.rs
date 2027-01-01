//! WO-001 held-out task H08 (FROZEN — do not edit).
//!
//! Audit finding: `scan_janitor_proposals` sets `in_test_mod` at the first `#[cfg(test)]` and
//! never resets it, so all production code that follows an inline test module is skipped.
//!
//! Contract: only code inside the test module is skipped.
use takt_core::PolicyConfig;
use takt_engine::scan_janitor_proposals;

const MIXED: &str = "pub fn early() -> i32 {
    1
}

#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        Some(1).unwrap();
        Some(2).unwrap();
        Some(3).unwrap();
    }
}

pub fn late(a: Option<i32>, b: Option<i32>, c: Option<i32>) -> i32 {
    let x = a.unwrap();
    let y = b.unwrap();
    let z = c.unwrap();
    x + y + z
}
";

const TESTS_ONLY: &str = "pub fn fine() -> i32 {
    1
}

#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        Some(1).unwrap();
        Some(2).unwrap();
        Some(3).unwrap();
    }
}
";

fn scan(source: &str) -> Vec<takt_engine::JanitorProposal> {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(tmp.path().join("src/worker.rs"), source).unwrap();
    scan_janitor_proposals(tmp.path(), &PolicyConfig::default()).unwrap()
}

#[test]
fn production_code_after_an_inline_test_module_is_scanned() {
    let proposals = scan(MIXED);
    let hit = proposals
        .iter()
        .find(|p| p.category == "panic_safety")
        .expect("the three unwraps in `late` must be reported");
    assert_eq!(hit.line, 16, "must point at the first unwrap inside `late`");
    assert!(
        hit.summary.starts_with("3 "),
        "exactly the three production unwraps: {}",
        hit.summary
    );
}

#[test]
fn unwraps_inside_a_test_module_are_not_reported() {
    let proposals = scan(TESTS_ONLY);
    assert!(
        proposals.iter().all(|p| p.category != "panic_safety"),
        "{proposals:?}"
    );
}
