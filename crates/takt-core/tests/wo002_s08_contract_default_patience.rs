//! WO-002 held-out case S08 (FROZEN - do not edit).
//! Target file: crates/takt-core/src/contract.rs
//!
//! A contract loaded from a file without a `patience` value must behave like a contract built in
//! code: the default patience is 3 draft ticks. An explicit value - including 0 - is kept.

use takt_core::LoopContract;

const MINIMAL: &str =
    r#"{"id":"c-1","target_file":"src/lib.rs","goal":"make it pass","oracle_cmd":"cargo test"}"#;

#[test]
fn a_loaded_contract_without_patience_gets_the_default() {
    let loaded: LoopContract = serde_json::from_str(MINIMAL).unwrap();
    assert_eq!(loaded.patience, 3);
}

#[test]
fn loading_and_building_agree_on_every_default() {
    let loaded: LoopContract = serde_json::from_str(MINIMAL).unwrap();
    let built = LoopContract::new("c-1", "src/lib.rs", "make it pass", "cargo test");
    assert_eq!(built.patience, 3);
    assert_eq!(loaded.patience, built.patience);
    assert_eq!(loaded.max_ticks, built.max_ticks);
    assert_eq!(loaded.ratchet, built.ratchet);
    assert_eq!(loaded.bank, built.bank);
    assert_eq!(loaded.allow_manifest, built.allow_manifest);
}

#[test]
fn an_explicit_patience_is_kept_even_when_it_is_zero() {
    let zero = MINIMAL.replace("\"goal\"", "\"patience\":0,\"goal\"");
    let seven = MINIMAL.replace("\"goal\"", "\"patience\":7,\"goal\"");
    assert_eq!(
        serde_json::from_str::<LoopContract>(&zero)
            .unwrap()
            .patience,
        0
    );
    assert_eq!(
        serde_json::from_str::<LoopContract>(&seven)
            .unwrap()
            .patience,
        7
    );
}

#[test]
fn a_contract_survives_a_round_trip_unchanged() {
    let mut built = LoopContract::new("c-2", "src/a.rs", "g", "cargo test -p a");
    built.patience = 5;
    let text = serde_json::to_string(&built).unwrap();
    let back: LoopContract = serde_json::from_str(&text).unwrap();
    assert_eq!(back.patience, 5);
    assert_eq!(back.target_file, "src/a.rs");
}
