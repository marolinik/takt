//! WO-001 held-out task H01 (FROZEN — do not edit).
//!
//! Audit finding: `search_and_distill` derives the crates.io lookup term with
//! `query.replace("rust", "").replace("crate", "")`, which also mangles words that merely
//! contain those letters ("trust-dns" becomes "t-dns", "rustls" becomes "ls").
//!
//! Contract: expose `takt_web::crates_lookup_term(query) -> String` and use it in
//! `search_and_distill`. It removes the standalone filler words `rust`, `crate`, `crates` and
//! `cargo` (ASCII case-insensitive), collapses whitespace, and falls back to the trimmed
//! original query when nothing else is left.
use takt_web::crates_lookup_term;

#[test]
fn standalone_filler_words_are_removed() {
    assert_eq!(crates_lookup_term("rust tokio"), "tokio");
    assert_eq!(crates_lookup_term("tokio rust crate"), "tokio");
    assert_eq!(
        crates_lookup_term("Cargo crates for serde json"),
        "for serde json"
    );
    assert_eq!(crates_lookup_term("  serde   json  RUST "), "serde json");
}

#[test]
fn words_that_only_contain_a_filler_word_are_kept_intact() {
    assert_eq!(crates_lookup_term("trust-dns crate"), "trust-dns");
    assert_eq!(crates_lookup_term("rustls"), "rustls");
    assert_eq!(
        crates_lookup_term("rust crossbeam-crate-utils"),
        "crossbeam-crate-utils"
    );
}

#[test]
fn falls_back_to_the_trimmed_query_when_only_filler_remains() {
    assert_eq!(crates_lookup_term("  Rust Crate "), "Rust Crate");
    assert_eq!(crates_lookup_term(""), "");
}
