//! WO-001 held-out task H04 (FROZEN — do not edit).
//!
//! Audit finding: `extract_metric_value` ignores units (`p99=1840us` is read as 1840 while
//! `p99=1.84ms` is read as 1.84) and returns the FIRST occurrence, so a progress line beats the
//! final measurement.
//!
//! Contract:
//!   * a named metric with a time unit attached (`ns`, `us`, `µs`, `ms`, `s`; optionally one
//!     space before the unit) is normalized to milliseconds;
//!   * a value without a unit is returned unchanged;
//!   * when a metric is reported several times, the last report wins;
//!   * the `cargo bench` form `N ns/iter` is still reported as N.
use takt_oracle::extract_metric_value;

fn close(got: Option<f64>, want: f64) -> bool {
    matches!(got, Some(v) if (v - want).abs() < 1e-9)
}

#[test]
fn time_units_are_normalized_to_milliseconds() {
    assert!(close(
        extract_metric_value("result: p99=1.84ms ok", "p99"),
        1.84
    ));
    assert!(close(extract_metric_value("p99=1840us", "p99"), 1.84));
    assert!(close(extract_metric_value("p99=1840µs", "p99"), 1.84));
    assert!(close(extract_metric_value("p99=1840000ns", "p99"), 1.84));
    assert!(close(extract_metric_value("p99=0.00184s", "p99"), 1.84));
    assert!(close(extract_metric_value("p99: 1.84 ms", "p99"), 1.84));
}

#[test]
fn values_without_a_unit_are_returned_unchanged() {
    assert!(close(
        extract_metric_value("latency = 12.5", "latency"),
        12.5
    ));
    assert!(close(
        extract_metric_value("BENCH_METRIC=420.5\n", "latency"),
        420.5
    ));
    assert!(close(
        extract_metric_value("throughput=1,250", "throughput"),
        1250.0
    ));
    // "s" here starts a word, it is not the unit "seconds".
    assert!(close(
        extract_metric_value("p99=2 samples collected", "p99"),
        2.0
    ));
}

#[test]
fn the_last_report_of_a_metric_wins() {
    let out = "warmup p99=9.0ms\nround 1 p99=4.5ms\nfinal p99=1.5ms\n";
    assert!(close(extract_metric_value(out, "p99"), 1.5));
}

#[test]
fn cargo_bench_ns_per_iter_is_still_reported_as_is() {
    let out = "test bench_hot ... bench:       1,240 ns/iter (+/- 12)";
    assert!(close(extract_metric_value(out, "bench_hot"), 1240.0));
}

#[test]
fn a_missing_metric_is_none() {
    assert_eq!(extract_metric_value("nothing to see here", "p99"), None);
}
