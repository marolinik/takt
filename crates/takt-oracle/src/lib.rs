pub mod polyglot;
pub mod verdict;

pub use polyglot::{PolyglotParseResult, parse_polyglot_output};
pub use verdict::{
    BinaryRunInfo, FailureLineBudget, FormattedFailures, ParsedOracleVerdict,
    format_failures_detailed, format_failures_for_capsule, format_guard_regressions_detailed,
    format_guard_regressions_for_capsule, parse_oracle_output, parse_oracle_run, run_parsed_oracle,
    shorten_failure_section, tail_abnormal_output,
};

use anyhow::Result;
use regex::Regex;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::OnceLock;
use takt_core::{MetricDirection, MetricTarget, PolicyConfig};
use takt_graph::verify_syntax;
use takt_sandbox::CoWSandbox;
use takt_sec::SovereignGuard;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OracleStage {
    AstSyntax,
    Command,
    HttpDomProbe,
    MetricGate,
    AllPassed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleVerdict {
    pub passed: bool,
    pub failed_stage: Option<OracleStage>,
    pub duration_ms: u128,
    pub fitness_score: u64,
    pub warning_count: usize,
    pub metric_value: Option<f64>,
    pub compressed_output: String,
    pub raw_output: String,
}

/// Fail-Fast Verification Pipeline supporting single- or multi-file candidate patches:
/// 1. Native tree-sitter AST syntax check across ALL modified files (< 2ms, zero process spawn)
/// 2. Sandboxed compiler / test / benchmark command (Win32 Job Object + stripped env)
/// 3. Optional HTTP / DOM White-Screen & Error Probe (for Vibe live apps)
/// 4. Optional Hill-Climbing Metric Extractor (e.g. `p99=1.8ms`, `BENCH_METRIC=42.5`, `ns/iter`)
#[allow(clippy::too_many_arguments)]
pub async fn verify_candidate_files(
    sandbox: &CoWSandbox,
    files: &[(String, String)],
    oracle_cmd: &str,
    http_probe_url: Option<&str>,
    metric_target: Option<&MetricTarget>,
    diff_lines: usize,
    policy: &PolicyConfig,
    sovereign: bool,
) -> Result<OracleVerdict> {
    let t0 = std::time::Instant::now();

    // Stage 1: Native AST Syntax Gate across every touched file (<2ms)
    for (rel_path, code) in files {
        let syntax = verify_syntax(Path::new(rel_path), code);
        if !syntax.valid {
            let diag = syntax
                .errors
                .iter()
                .map(|e| format!("{}:{}:{}: {}", rel_path, e.line, e.col, e.message))
                .collect::<Vec<_>>()
                .join("\n");
            return Ok(OracleVerdict {
                passed: false,
                failed_stage: Some(OracleStage::AstSyntax),
                duration_ms: t0.elapsed().as_millis(),
                fitness_score: 50,
                warning_count: 0,
                metric_value: None,
                compressed_output: format!("[AST FAIL-FAST]\n{}", diag),
                raw_output: diag,
            });
        }
    }

    // Stage 2: Sandboxed Command Oracle
    let run = sandbox.run_command(oracle_cmd, policy).await?;
    let warning_count = count_warnings(&run.combined);
    let compressed = compress_oracle_output(&run.combined);

    if !run.success {
        let score = if run.timed_out { 100 } else { 250 };
        return Ok(OracleVerdict {
            passed: false,
            failed_stage: Some(OracleStage::Command),
            duration_ms: t0.elapsed().as_millis(),
            fitness_score: score,
            warning_count,
            metric_value: None,
            compressed_output: compressed,
            raw_output: run.combined,
        });
    }

    // Stage 3: Optional HTTP / DOM Self-Healing Probe
    if let Some(url) = http_probe_url {
        SovereignGuard::check_endpoint(url, sovereign)?;
        if let Err(err_msg) = run_http_dom_probe(url).await {
            return Ok(OracleVerdict {
                passed: false,
                failed_stage: Some(OracleStage::HttpDomProbe),
                duration_ms: t0.elapsed().as_millis(),
                fitness_score: 420,
                warning_count,
                metric_value: None,
                compressed_output: format!("[HTTP/DOM PROBE FAILED] {}", err_msg),
                raw_output: err_msg,
            });
        }
    }

    // Stage 4: Optional Benchmark Metric Extraction (Hill-Climbing Loops)
    let metric_value = metric_target.and_then(|mt| extract_metric_value(&run.combined, &mt.name));

    let duration_ms = t0.elapsed().as_millis();
    let fitness_score = compute_fitness_score(duration_ms, diff_lines, warning_count);

    Ok(OracleVerdict {
        passed: true,
        failed_stage: None,
        duration_ms,
        fitness_score,
        warning_count,
        metric_value,
        compressed_output: compressed,
        raw_output: run.combined,
    })
}

/// Convenience wrapper for single-file verification.
#[allow(clippy::too_many_arguments)]
pub async fn verify_candidate(
    sandbox: &CoWSandbox,
    target_rel_path: &str,
    candidate_code: &str,
    oracle_cmd: &str,
    http_probe_url: Option<&str>,
    diff_lines: usize,
    policy: &PolicyConfig,
    sovereign: bool,
) -> Result<OracleVerdict> {
    let files = vec![(target_rel_path.to_string(), candidate_code.to_string())];
    verify_candidate_files(
        sandbox,
        &files,
        oracle_cmd,
        http_probe_url,
        None,
        diff_lines,
        policy,
        sovereign,
    )
    .await
}

/// Extracts a floating-point benchmark metric from Oracle stdout/stderr.
/// Supports:
/// - `BENCH_METRIC=1.84` / `TAKT_METRIC=42.0`
/// - Named metrics: `p99=1.84ms`, `p99: 1.84 ms`, `latency = 12.5`
/// - Rust `cargo bench` style: `1,234 ns/iter`
pub fn extract_metric_value(output: &str, metric_name: &str) -> Option<f64> {
    let escaped = regex::escape(metric_name);

    // Named metric with optional time unit; captures the last occurrence.
    let named_pat = format!(
        r"(?i)(?:{}|BENCH_METRIC|TAKT_METRIC)\s*[:=]\s*([0-9][0-9,_]*(?:\.[0-9]+)?)\s*(ns|µs|us|ms|s)?\b",
        escaped
    );
    if let Ok(re) = Regex::new(&named_pat)
        && let Some(caps) = re.captures_iter(output).last()
    {
        let cleaned = caps[1].replace([',', '_'], "");
        if let Ok(v) = cleaned.parse::<f64>() {
            let unit = caps.get(2).map(|m| m.as_str());
            return Some(match unit {
                Some("ns") => v / 1_000_000.0,
                Some("us") | Some("µs") => v / 1_000.0,
                Some("ms") => v,
                Some("s") => v * 1_000.0,
                _ => v,
            });
        }
    }

    // cargo bench style: N ns/iter — reported as-is (no unit conversion).
    static NS_ITER_RE: OnceLock<Regex> = OnceLock::new();
    let ns_re = NS_ITER_RE.get_or_init(|| Regex::new(r"([0-9][0-9,]*)\s+ns/iter").unwrap());
    if let Some(caps) = ns_re.captures(output) {
        let cleaned = caps[1].replace(',', "");
        if let Ok(v) = cleaned.parse::<f64>() {
            return Some(v);
        }
    }
    None
}

pub fn is_metric_better(candidate: f64, incumbent: f64, dir: MetricDirection) -> bool {
    match dir {
        MetricDirection::Minimize => candidate < incumbent,
        MetricDirection::Maximize => candidate > incumbent,
    }
}

pub fn meets_metric_threshold(val: f64, target: &MetricTarget) -> bool {
    let Some(thresh) = target.threshold else {
        return false;
    };
    match target.direction {
        MetricDirection::Minimize => val <= thresh,
        MetricDirection::Maximize => val >= thresh,
    }
}

pub fn compute_fitness_score(duration_ms: u128, diff_lines: usize, warning_count: usize) -> u64 {
    let base: u64 = 600;
    // Code quality (zero warnings + minimal surgical diff) dominates coarse compile-time jitter.
    let clean_bonus: u64 = if warning_count == 0 {
        160
    } else {
        160u64.saturating_sub((warning_count as u64) * 60)
    };
    let diff_bonus: u64 = 180u64.saturating_sub((diff_lines as u64) * 5);
    let speed_bonus: u64 = 60u64.saturating_sub((duration_ms / 250) as u64);
    base + clean_bonus + diff_bonus + speed_bonus
}

pub fn compress_oracle_output(raw: &str) -> String {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let ansi_re = ANSI_RE.get_or_init(|| Regex::new(r"\x1b\[[0-9;]*[A-Za-z]").unwrap());
    let clean = ansi_re.replace_all(raw, "");

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BlockState {
        None,
        Error,
        Warning,
    }

    const MAX_LINES: usize = 40;

    let mut error_lines: Vec<&str> = Vec::new();
    let mut error_summary_lines: Vec<&str> = Vec::new();
    let mut warning_lines: Vec<&str> = Vec::new();
    let mut other_high_signal: Vec<&str> = Vec::new();
    let mut fallback_lines: Vec<&str> = Vec::new();
    let mut state = BlockState::None;

    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            state = BlockState::None;
            continue;
        }
        if trimmed.starts_with("Compiling ")
            || trimmed.starts_with("Checking ")
            || trimmed.starts_with("Downloading ")
            || trimmed.starts_with("Fresh ")
            || trimmed.starts_with("Finished ")
            || trimmed.starts_with("Blocking waiting for file lock")
            || trimmed.starts_with("note: run with `RUST_BACKTRACE")
            || trimmed.contains("node_modules/")
            || trimmed.contains("node_modules\\")
        {
            state = BlockState::None;
            continue;
        }

        let is_summary_error = trimmed.starts_with("error: could not compile")
            || trimmed.starts_with("error: aborting due to")
            || trimmed.starts_with("error: test failed");
        let is_error_header = trimmed.starts_with("error:")
            || trimmed.starts_with("error[")
            || trimmed.contains(": error:")
            || trimmed.contains(": error TS");
        let is_warning_header = trimmed.starts_with("warning:")
            || trimmed.starts_with("warning[")
            || trimmed.contains(": warning:");
        let is_section_break = trimmed.starts_with("test ")
            || trimmed == "failures:"
            || trimmed.starts_with("---- ")
            || trimmed.starts_with("test result:")
            || trimmed.starts_with("running ")
            || trimmed.starts_with("Running ");

        if is_error_header {
            if is_summary_error {
                state = BlockState::None;
                error_summary_lines.push(line);
            } else {
                state = BlockState::Error;
                error_lines.push(line);
            }
            continue;
        }

        if is_warning_header {
            state = BlockState::Warning;
            warning_lines.push(line);
            continue;
        }

        if is_section_break {
            state = BlockState::None;
        }

        match state {
            BlockState::Error => {
                error_lines.push(line);
            }
            BlockState::Warning => {
                warning_lines.push(line);
            }
            BlockState::None => {
                let lower = trimmed.to_ascii_lowercase();
                let is_high_signal = lower.contains("error")
                    || lower.contains("failed")
                    || lower.contains("panicked")
                    || lower.contains("assertion")
                    || lower.contains("expected")
                    || lower.contains("mismatch")
                    || lower.contains("bench_metric")
                    || trimmed.starts_with("-->")
                    || trimmed.starts_with('|')
                    || trimmed.starts_with("left:")
                    || trimmed.starts_with("right:");

                if is_high_signal {
                    other_high_signal.push(line);
                } else {
                    fallback_lines.push(line);
                }
            }
        }
    }

    // WO-002 B02: Whenever at least one compiler error exists, put error blocks first and
    // drop warning blocks completely; keep output <= 40 lines.
    let mut selected: Vec<&str> = Vec::with_capacity(MAX_LINES);
    if !error_lines.is_empty() || !error_summary_lines.is_empty() {
        for l in error_lines
            .into_iter()
            .chain(error_summary_lines)
            .chain(other_high_signal)
        {
            if selected.len() >= MAX_LINES {
                break;
            }
            selected.push(l);
        }
    } else if !other_high_signal.is_empty() || !warning_lines.is_empty() {
        for l in other_high_signal.into_iter().chain(warning_lines) {
            if selected.len() >= MAX_LINES {
                break;
            }
            selected.push(l);
        }
    } else {
        selected = fallback_lines
            .into_iter()
            .rev()
            .take(20)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
    }

    selected.join("\n")
}

fn count_warnings(raw: &str) -> usize {
    raw.lines()
        .filter(|l| {
            let t = l.trim_start();
            t.starts_with("warning:") || t.starts_with("warning[")
        })
        .count()
}

pub async fn run_http_dom_probe(url: &str) -> std::result::Result<(), String> {
    let mut builder = Client::builder().timeout(std::time::Duration::from_secs(10));
    if SovereignGuard::is_local_url(url) {
        builder = builder.no_proxy();
    }
    let client = builder.build().map_err(|e| e.to_string())?;
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {} from {}", resp.status(), url));
    }
    let body = resp.text().await.map_err(|e| e.to_string())?;
    if body.trim().is_empty() {
        return Err(format!(
            "White-screen detected: empty response body from {}",
            url
        ));
    }
    let lower = body.to_ascii_lowercase();
    for bad_marker in [
        "unhandled runtime error",
        "application error: a client-side exception",
        "traceback (most recent call last)",
        "internal server error",
    ] {
        if lower.contains(bad_marker) {
            return Err(format!(
                "Runtime error banner detected in DOM: `{}`",
                bad_marker
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compresses_noisy_compiler_logs() {
        let noisy = "   Compiling serde v1.0.0\n   Compiling tokio v1.42.0\nerror[E0308]: mismatched types\n --> src/lib.rs:4:5\n  |\n  = note: expected `i32`, found `&str`\n    at Object.<anonymous> (node_modules/jest/run.js:12:4)\n";
        let out = compress_oracle_output(noisy);
        assert!(out.contains("E0308"));
        assert!(out.contains("src/lib.rs:4:5"));
        assert!(!out.contains("Compiling serde"));
        assert!(!out.contains("node_modules"));
    }

    #[test]
    fn fitness_rewards_faster_smaller_cleaner_solutions() {
        let clean_fast = compute_fitness_score(120, 4, 0);
        let slow_noisy = compute_fitness_score(5000, 60, 4);
        assert!(clean_fast > slow_noisy);
        assert!(clean_fast >= 900);
    }

    #[test]
    fn extracts_hill_climbing_benchmark_metrics() {
        assert_eq!(
            extract_metric_value("result: p99=1.84ms ok", "p99"),
            Some(1.84)
        );
        assert_eq!(
            extract_metric_value("BENCH_METRIC=420.5\n", "latency"),
            Some(420.5)
        );
        assert_eq!(
            extract_metric_value(
                "test bench_hot ... bench:       1,240 ns/iter (+/- 12)",
                "bench_hot"
            ),
            Some(1240.0)
        );
        assert!(is_metric_better(1.8, 4.2, MetricDirection::Minimize));
        assert!(is_metric_better(950.0, 500.0, MetricDirection::Maximize));
    }
}
