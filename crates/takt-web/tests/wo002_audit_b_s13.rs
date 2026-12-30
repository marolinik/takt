//! Audit B probe (reviewer, not part of the proof): inputs the S13 tests do not cover.
use std::sync::mpsc;
use std::time::Duration;
use takt_web::strip_html_structure;

fn within_5s(html: &'static str) -> Option<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(strip_html_structure(html));
    });
    rx.recv_timeout(Duration::from_secs(5)).ok()
}

#[test]
fn a_page_that_starts_with_a_doctype_is_processed() {
    let out = within_5s("<!DOCTYPE html><html><body><p>Hello</p></body></html>");
    assert_eq!(out.as_deref(), Some("Hello"), "None = no result within 5 s");
}

#[test]
fn a_less_than_sign_in_running_text_is_processed() {
    let out = within_5s("<p>if a < b then stop</p>");
    assert!(out.is_some(), "no result within 5 s");
}

#[test]
fn a_less_than_sign_at_the_end_is_processed() {
    let out = within_5s("x <");
    assert!(out.is_some(), "no result within 5 s");
}
