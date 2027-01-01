use crate::{compress_oracle_output, extract_metric_value};
use anyhow::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;
use takt_core::{MetricTarget, PolicyConfig};
use takt_sandbox::{SandboxRunResult, run_oracle_in_dir};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryRunInfo {
    pub bin_name: String,
    pub source_path: String,
    pub is_unittest: bool,
    pub saw_test_result: bool,
    pub reported_tests: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureLineBudget {
    pub max_whole: usize,
    pub head: usize,
    pub tail: usize,
}

impl FailureLineBudget {
    pub const DEFAULT: Self = Self {
        max_whole: 200,
        head: 60,
        tail: 120,
    };

    pub fn halved(self) -> Self {
        Self {
            max_whole: (self.max_whole / 2).max(12),
            head: (self.head / 2).max(4),
            tail: (self.tail / 2).max(6),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FormattedFailures {
    pub text: String,
    pub shown_tests: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedOracleVerdict {
    pub cannot_start: Option<String>,
    pub timed_out: bool,
    pub built: bool,
    pub exit_code: Option<i32>,
    pub compile_errors: usize,
    pub passed_tests: BTreeSet<String>,
    pub failed_tests: BTreeSet<String>,
    pub ignored_tests: BTreeSet<String>,
    pub failure_sections: BTreeMap<String, String>,
    #[serde(default)]
    pub binaries: Vec<BinaryRunInfo>,
    #[serde(default)]
    pub binary_sources: BTreeMap<String, String>,
    #[serde(default)]
    pub abnormal_binaries: Vec<String>,
    pub metric_passed: Option<usize>,
    pub metric_total: Option<usize>,
    pub metric_value: Option<f64>,
    pub duration_ms: u128,
    pub warning_count: usize,
    pub raw_output: String,
    #[serde(default)]
    pub raw_stdout: String,
    #[serde(default)]
    pub raw_stderr: String,
    pub compressed_output: String,
}

impl ParsedOracleVerdict {
    pub fn passed_count(&self) -> usize {
        if !self.passed_tests.is_empty() || !self.failed_tests.is_empty() {
            self.passed_tests.len()
        } else {
            self.metric_passed.unwrap_or_default()
        }
    }

    pub fn failed_count(&self) -> usize {
        if !self.failed_tests.is_empty() {
            self.failed_tests.len()
        } else if !self.abnormal_binaries.is_empty()
            || self.timed_out
            || !self.built
            || self.exit_code != Some(0)
        {
            1
        } else if !self.passed_tests.is_empty() {
            0
        } else if let (Some(p), Some(t)) = (self.metric_passed, self.metric_total) {
            t.saturating_sub(p)
        } else {
            0
        }
    }

    /// True iff the oracle ran cleanly, built, exited 0, did not time out, had no abnormally ended
    /// test binary, and had 0 failing tests.
    pub fn is_green(&self) -> bool {
        self.cannot_start.is_none()
            && !self.timed_out
            && self.built
            && self.exit_code == Some(0)
            && self.abnormal_binaries.is_empty()
            && self.failed_tests.is_empty()
            && self.failed_count() == 0
    }

    /// Draft comparison tuple `(built, passed_count, -(compile_errors))` per WO-001 §5.
    pub fn draft_score(&self) -> (bool, usize, isize) {
        (
            self.built && !self.timed_out,
            self.passed_count(),
            -(self.compile_errors as isize),
        )
    }
}

/// Runs an oracle command in `workdir` (using persistent `cargo_target_dir`) and parses
/// per-test libtest + `TAKT_METRIC` + compiler diagnostics per WO-001 §6.4.
pub async fn run_parsed_oracle(
    workdir: &Path,
    cargo_target_dir: &Path,
    cmd_str: &str,
    metric_target: Option<&MetricTarget>,
    policy: &PolicyConfig,
) -> Result<ParsedOracleVerdict> {
    let run = run_oracle_in_dir(workdir, cargo_target_dir, cmd_str, policy).await?;
    Ok(parse_oracle_run(&run, metric_target))
}

pub fn parse_oracle_run(
    run: &SandboxRunResult,
    metric_target: Option<&MetricTarget>,
) -> ParsedOracleVerdict {
    if let Some(ref prog) = run.cannot_start {
        return ParsedOracleVerdict {
            cannot_start: Some(prog.clone()),
            timed_out: false,
            built: false,
            exit_code: None,
            compile_errors: 0,
            passed_tests: BTreeSet::new(),
            failed_tests: BTreeSet::new(),
            ignored_tests: BTreeSet::new(),
            failure_sections: BTreeMap::new(),
            binaries: Vec::new(),
            binary_sources: BTreeMap::new(),
            abnormal_binaries: Vec::new(),
            metric_passed: None,
            metric_total: None,
            metric_value: None,
            duration_ms: run.duration_ms,
            warning_count: 0,
            raw_output: run.combined.clone(),
            raw_stdout: run.stdout.clone(),
            raw_stderr: run.stderr.clone(),
            compressed_output: run.combined.clone(),
        };
    }

    if run.timed_out {
        let mut failed = BTreeSet::new();
        failed.insert("oracle::timeout".into());
        let mut secs = BTreeMap::new();
        secs.insert("oracle::timeout".into(), run.combined.clone());
        return ParsedOracleVerdict {
            cannot_start: None,
            timed_out: true,
            built: false,
            exit_code: None,
            compile_errors: 0,
            passed_tests: BTreeSet::new(),
            failed_tests: failed,
            ignored_tests: BTreeSet::new(),
            failure_sections: secs,
            binaries: Vec::new(),
            binary_sources: BTreeMap::new(),
            abnormal_binaries: Vec::new(),
            metric_passed: None,
            metric_total: None,
            metric_value: None,
            duration_ms: run.duration_ms,
            warning_count: 0,
            raw_output: run.combined.clone(),
            raw_stdout: run.stdout.clone(),
            raw_stderr: run.stderr.clone(),
            compressed_output: run.combined.clone(),
        };
    }

    let interleaved = interleave_cargo_streams(&run.stdout, &run.stderr);
    let mut v = parse_oracle_output(&interleaved, run.exit_code, run.duration_ms, metric_target);
    v.raw_output = run.combined.clone();
    v.raw_stdout = run.stdout.clone();
    v.raw_stderr = run.stderr.clone();
    v
}

/// Pairs `cargo test` `Running ... (deps/...)` header lines (emitted on stderr) with their
/// corresponding `running N tests` sections (emitted on stdout), so binary identity and
/// per-binary `test result:` completion are attributed accurately even when stdout and stderr
/// were captured separately.
fn interleave_cargo_streams(stdout: &str, stderr: &str) -> String {
    static RUNNING_HDR_RE: OnceLock<Regex> = OnceLock::new();
    let running_re = RUNNING_HDR_RE.get_or_init(|| {
        Regex::new(r"^\s*(?:Running\s+(?:unittests\s+)?.+?\(.*?(?:deps|out)[/\\][^/\\)]+\)|Doc-tests\s+\S+)")
            .unwrap()
    });
    static SECTION_START_RE: OnceLock<Regex> = OnceLock::new();
    let sec_re = SECTION_START_RE.get_or_init(|| Regex::new(r"^running \d+ tests?$").unwrap());

    let mut running_headers: Vec<&str> = Vec::new();
    let mut other_stderr: Vec<&str> = Vec::new();
    for line in stderr.lines() {
        if running_re.is_match(line) {
            running_headers.push(line);
        } else {
            other_stderr.push(line);
        }
    }

    if running_headers.is_empty() {
        let mut combined = stdout.to_string();
        if !stderr.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(stderr);
        }
        return combined;
    }

    // Split stdout into preamble + `running N tests` sections.
    let mut preamble: Vec<&str> = Vec::new();
    let mut sections: Vec<Vec<&str>> = Vec::new();
    for line in stdout.lines() {
        if sec_re.is_match(line.trim()) {
            sections.push(vec![line]);
        } else if let Some(cur) = sections.last_mut() {
            cur.push(line);
        } else {
            preamble.push(line);
        }
    }

    let mut out = String::with_capacity(stdout.len() + stderr.len() + 64);
    if !preamble.is_empty() {
        out.push_str(&preamble.join("\n"));
        out.push('\n');
    }

    let pair_count = running_headers.len().max(sections.len());
    for i in 0..pair_count {
        if let Some(hdr) = running_headers.get(i) {
            out.push_str(hdr);
            out.push('\n');
        }
        if let Some(sec) = sections.get(i) {
            out.push_str(&sec.join("\n"));
            out.push('\n');
        }
    }

    if !other_stderr.is_empty() {
        out.push_str(&other_stderr.join("\n"));
        out.push('\n');
    }
    out
}

pub fn parse_oracle_output(
    raw: &str,
    exit_code: Option<i32>,
    duration_ms: u128,
    metric_target: Option<&MetricTarget>,
) -> ParsedOracleVerdict {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let ansi_re = ANSI_RE.get_or_init(|| Regex::new(r"\x1b\[[0-9;]*[A-Za-z]").unwrap());
    let clean = ansi_re.replace_all(raw, "");

    static RUNNING_RE: OnceLock<Regex> = OnceLock::new();
    let running_re = RUNNING_RE.get_or_init(|| {
        Regex::new(r"^Running\s+(unittests\s+)?(.+?)\s+\(.*?(?:deps|out)[/\\]([^/\\)]+?)(?:-[0-9a-f]{8,})?(?:\.exe)?\)").unwrap()
    });
    static TEST_LINE_RE: OnceLock<Regex> = OnceLock::new();
    let test_re = TEST_LINE_RE.get_or_init(|| {
        Regex::new(r"^test\s+(\S+)(?:\s+-\s+should panic)?\s+\.\.\.\s+(ok|FAILED|ignored)\b")
            .unwrap()
    });
    static SECTION_RE: OnceLock<Regex> = OnceLock::new();
    let section_re =
        SECTION_RE.get_or_init(|| Regex::new(r"^----\s+(\S+?)(?:\s+stdout)?\s+----$").unwrap());
    static TAKT_METRIC_RE: OnceLock<Regex> = OnceLock::new();
    let metric_re = TAKT_METRIC_RE
        .get_or_init(|| Regex::new(r"TAKT_METRIC\s+passed=(\d+)\s+total=(\d+)").unwrap());
    static COMPILE_ERR_RE: OnceLock<Regex> = OnceLock::new();
    let compile_err_re =
        COMPILE_ERR_RE.get_or_init(|| Regex::new(r"^error(?:\[E\d+\])?:").unwrap());

    let mut current_bin = String::new();
    let mut in_doctests = false;
    let mut binaries: Vec<BinaryRunInfo> = Vec::new();
    let mut binary_sources: BTreeMap<String, String> = BTreeMap::new();
    let mut passed_tests = BTreeSet::new();
    let mut failed_tests = BTreeSet::new();
    let mut ignored_tests = BTreeSet::new();
    let mut failure_sections: BTreeMap<String, String> = BTreeMap::new();
    let mut metric_passed: Option<usize> = None;
    let mut metric_total: Option<usize> = None;
    let mut compile_errors = 0usize;
    let mut could_not_compile = false;
    let mut warning_count = 0usize;

    let mut active_section_key: Option<String> = None;
    let mut active_section_lines: Vec<String> = Vec::new();
    let mut in_backtrace = false;

    const MAX_RAW_SECTION_LINES: usize = 20_000;

    let flush_section = |key_opt: &mut Option<String>,
                         lines: &mut Vec<String>,
                         map: &mut BTreeMap<String, String>| {
        if let Some(k) = key_opt.take() {
            while lines.first().map(|l| l.trim().is_empty()).unwrap_or(false) {
                lines.remove(0);
            }
            while lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
                lines.pop();
            }
            if !lines.is_empty() {
                map.insert(k, lines.join("\n"));
            }
            lines.clear();
        } else {
            lines.clear();
        }
    };

    for line in clean.lines() {
        let trimmed = line.trim();

        if trimmed.starts_with("Doc-tests ") {
            flush_section(
                &mut active_section_key,
                &mut active_section_lines,
                &mut failure_sections,
            );
            in_backtrace = false;
            in_doctests = true;
            current_bin.clear();
            continue;
        }

        if let Some(caps) = running_re.captures(trimmed) {
            flush_section(
                &mut active_section_key,
                &mut active_section_lines,
                &mut failure_sections,
            );
            in_backtrace = false;
            in_doctests = false;
            let is_unittest = caps.get(1).is_some();
            let src_path = caps[2].trim().replace('\\', "/");
            let bin_name = caps[3].to_string();
            current_bin = bin_name.clone();
            binary_sources.insert(bin_name.clone(), src_path.clone());
            binaries.push(BinaryRunInfo {
                bin_name,
                source_path: src_path,
                is_unittest,
                saw_test_result: false,
                reported_tests: BTreeSet::new(),
            });
            continue;
        }

        if let Some(caps) = section_re.captures(trimmed) {
            flush_section(
                &mut active_section_key,
                &mut active_section_lines,
                &mut failure_sections,
            );
            in_backtrace = false;
            let raw_name = caps[1].to_string();
            let id = qualify_test(&current_bin, &raw_name);
            active_section_key = Some(id);
            continue;
        }

        if trimmed == "failures:"
            || trimmed.starts_with("test result:")
            || trimmed.starts_with("TAKT_METRIC ")
        {
            flush_section(
                &mut active_section_key,
                &mut active_section_lines,
                &mut failure_sections,
            );
            in_backtrace = false;
            if trimmed.starts_with("test result:")
                && !in_doctests
                && let Some(b) = binaries.last_mut()
            {
                b.saw_test_result = true;
            }
        }

        if let Some(caps) = metric_re.captures(trimmed) {
            metric_passed = caps[1].parse::<usize>().ok();
            metric_total = caps[2].parse::<usize>().ok();
            continue;
        }

        if let Some(caps) = test_re.captures(trimmed) {
            flush_section(
                &mut active_section_key,
                &mut active_section_lines,
                &mut failure_sections,
            );
            in_backtrace = false;
            let raw_name = caps[1].to_string();
            if !in_doctests && let Some(b) = binaries.last_mut() {
                b.reported_tests.insert(raw_name.clone());
            }
            let name = qualify_test(&current_bin, &raw_name);
            match &caps[2] {
                "ok" => {
                    passed_tests.insert(name);
                }
                "FAILED" => {
                    failed_tests.insert(name);
                }
                "ignored" => {
                    ignored_tests.insert(name);
                }
                _ => {}
            }
            continue;
        }

        if active_section_key.is_some() {
            if trimmed.starts_with("stack backtrace:")
                || trimmed.starts_with("note: run with `RUST_BACKTRACE")
            {
                in_backtrace = true;
                continue;
            }
            if in_backtrace {
                continue;
            }
            if active_section_lines.len() < MAX_RAW_SECTION_LINES {
                active_section_lines.push(line.to_string());
            }
            continue;
        }

        if compile_err_re.is_match(trimmed) {
            if trimmed.starts_with("error: could not compile")
                || trimmed.starts_with("error: aborting due to")
            {
                could_not_compile = true;
            } else if trimmed.contains("target") && trimmed.contains("failed:") {
                // skip cargo summary lines like "error: 2 targets failed:" / "error: 1 target failed:"
            } else if trimmed.starts_with("error: test failed")
                || trimmed.starts_with("error: process didn't exit successfully")
            {
                // skip test failure / abnormal exit summary messages from cargo
            } else {
                compile_errors += 1;
            }
        }
        if trimmed.starts_with("warning:") || trimmed.starts_with("warning[") {
            warning_count += 1;
        }
    }
    flush_section(
        &mut active_section_key,
        &mut active_section_lines,
        &mut failure_sections,
    );

    let abnormal_binaries: Vec<String> = binaries
        .iter()
        .filter(|b| !b.saw_test_result)
        .map(|b| b.bin_name.clone())
        .collect();

    let mut saw_any_test = !passed_tests.is_empty()
        || !failed_tests.is_empty()
        || !ignored_tests.is_empty()
        || metric_total.is_some()
        || !binaries.is_empty()
        || clean.contains("test result:");

    // TAKT v2 Phase 3: If Rust libtest / TAKT_METRIC did not match, run multi-language
    // oracle parsers (`takt uat`, `pytest`, `go test`, `playwright`, `vitest`/`jest`, `tsc`).
    if !saw_any_test && !could_not_compile && compile_errors == 0 {
        let poly = crate::polyglot::parse_polyglot_output(&clean);
        if poly.matched {
            passed_tests.extend(poly.passed_tests);
            failed_tests.extend(poly.failed_tests);
            ignored_tests.extend(poly.ignored_tests);
            failure_sections.extend(poly.failure_sections);
            compile_errors += poly.compile_errors;
            if poly.could_not_compile {
                could_not_compile = true;
            }
            saw_any_test =
                !passed_tests.is_empty() || !failed_tests.is_empty() || !ignored_tests.is_empty();
        }
    }

    let built = !could_not_compile && (saw_any_test || compile_errors == 0);

    // Pseudo-test fallback when an oracle emits neither libtest lines nor TAKT_METRIC (§6.4)
    if built && !saw_any_test {
        if exit_code == Some(0) {
            passed_tests.insert("oracle::exit".into());
        } else {
            failed_tests.insert("oracle::exit".into());
            let snippet = tail_lines_plain(&clean, 60);
            if !snippet.is_empty() {
                failure_sections.insert("oracle::exit".into(), snippet);
            }
        }
    }

    let metric_value = metric_target.and_then(|mt| extract_metric_value(&clean, &mt.name));
    let compressed_output = compress_oracle_output(&clean);

    ParsedOracleVerdict {
        cannot_start: None,
        timed_out: false,
        built,
        exit_code,
        compile_errors,
        passed_tests,
        failed_tests,
        ignored_tests,
        failure_sections,
        binaries,
        binary_sources,
        abnormal_binaries,
        metric_passed,
        metric_total,
        metric_value,
        duration_ms,
        warning_count,
        raw_output: raw.to_string(),
        raw_stdout: String::new(),
        raw_stderr: String::new(),
        compressed_output,
    }
}

/// Returns the last `max_lines` lines of `text` (with ANSI codes stripped).
fn tail_lines_plain(text: &str, max_lines: usize) -> String {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let ansi_re = ANSI_RE.get_or_init(|| Regex::new(r"\x1b\[[0-9;]*[A-Za-z]").unwrap());
    let clean = ansi_re.replace_all(text, "");
    let mut lines: Vec<&str> = clean.lines().collect();
    while lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        lines.pop();
    }
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

/// SPEC-4 §1.3: When the oracle process ends abnormally and no test reported a failure,
/// returns the last `max_lines` (default 60) written across either stream.
pub fn tail_abnormal_output(verdict: &ParsedOracleVerdict, max_lines: usize) -> String {
    let combined_tail = tail_lines_plain(&verdict.raw_output, max_lines);
    if verdict.raw_stdout.trim().is_empty() || verdict.raw_stderr.trim().is_empty() {
        return combined_tail;
    }
    // Check whether stderr alone exceeded `max_lines` and pushed stdout out of `combined_tail`.
    let stderr_lines = verdict.raw_stderr.lines().count();
    if stderr_lines >= max_lines {
        let out_n = (max_lines / 3).max(10);
        let err_n = max_lines.saturating_sub(out_n);
        let out_part = tail_lines_plain(&verdict.raw_stdout, out_n);
        let err_part = tail_lines_plain(&verdict.raw_stderr, err_n);
        if !out_part.is_empty() && !err_part.is_empty() {
            return format!("{}\n{}", out_part, err_part);
        }
    }
    combined_tail
}

/// SPEC-4 §1.2: Keeps up to `max_whole` lines intact; longer sections keep `head` + `tail` lines
/// separated by one line stating how many lines were left out (contains `left out`).
pub fn shorten_failure_section(detail: &str, budget: FailureLineBudget) -> String {
    let lines: Vec<&str> = detail.lines().collect();
    if lines.len() <= budget.max_whole {
        return detail.to_string();
    }
    let head = budget.head.min(lines.len());
    let tail = budget.tail.min(lines.len().saturating_sub(head));
    let omitted = lines.len().saturating_sub(head + tail);
    if omitted == 0 {
        return detail.to_string();
    }
    let mut out = String::new();
    out.push_str(&lines[..head].join("\n"));
    out.push_str(&format!("\n... ({} lines left out) ...\n", omitted));
    out.push_str(&lines[lines.len() - tail..].join("\n"));
    out
}

fn qualify_test(bin: &str, name: &str) -> String {
    if bin.is_empty() {
        name.to_string()
    } else {
        format!("{}::{}", bin, name)
    }
}

/// Formats oracle failures for the capsule per WO-001 §6.4 and SPEC-4 §1.2–§1.3,
/// returning both the formatted text and the ordered list of failing test IDs shown in detail.
pub fn format_failures_detailed(
    verdict: &ParsedOracleVerdict,
    rotation_offset: usize,
    detail_limit: usize,
    line_budget: FailureLineBudget,
) -> FormattedFailures {
    if verdict.timed_out {
        return FormattedFailures {
            text: format!(
                "Oracle timed out after {} ms (killed process tree).",
                verdict.duration_ms
            ),
            shown_tests: Vec::new(),
        };
    }

    if !verdict.built {
        let mut out = format!(
            "BUILD FAILED ({} compiler error(s)):\n",
            verdict.compile_errors
        );
        // WO-002 B02: Reuse errors-before-warnings compression (<= 40 lines, warnings dropped
        // when compiler errors are present).
        let body = compress_oracle_output(&verdict.raw_output);
        if !body.is_empty() {
            out.push_str(&body);
        } else {
            let lines: Vec<&str> = verdict
                .raw_output
                .lines()
                .filter(|l| {
                    let t = l.trim();
                    !t.is_empty()
                        && !t.starts_with("Compiling ")
                        && !t.starts_with("Downloading ")
                        && !t.starts_with("Fresh ")
                        && !t.starts_with("Finished ")
                        && !t.starts_with("Checking ")
                        && !t.starts_with("note: run with `RUST_BACKTRACE")
                })
                .take(40)
                .collect();
            out.push_str(&lines.join("\n"));
        }
        return FormattedFailures {
            text: out,
            shown_tests: Vec::new(),
        };
    }

    let failed: Vec<&String> = verdict.failed_tests.iter().collect();
    if failed.is_empty() {
        // SPEC-4 §1.3: Oracle process ended abnormally and no test reported a failure ->
        // show the last 60 lines written on either stream.
        let tail_limit = line_budget.max_whole.min(60);
        let tail = tail_abnormal_output(verdict, tail_limit);
        let text = if !tail.is_empty() {
            format!(
                "Oracle process ended abnormally (exit={:?}) with no failing test reported (last {} lines):\n{}",
                verdict.exit_code, tail_limit, tail
            )
        } else {
            format!("Oracle exited with {:?}.", verdict.exit_code)
        };
        return FormattedFailures {
            text,
            shown_tests: Vec::new(),
        };
    }

    if failed.len() == 1 && failed[0] == "oracle::exit" {
        let tail_limit = line_budget.max_whole.min(60);
        let tail = tail_abnormal_output(verdict, tail_limit);
        let text = if !tail.is_empty() {
            format!(
                "Oracle process ended abnormally (exit={:?}) with no test failure reported (last {} lines):\n{}",
                verdict.exit_code, tail_limit, tail
            )
        } else {
            format!("Oracle exited with {:?}.", verdict.exit_code)
        };
        return FormattedFailures {
            text,
            shown_tests: Vec::new(),
        };
    }

    let total_failed = failed.len();
    let passed = verdict.passed_count();

    // Prioritize failing tests that have captured stdout/assertion detail so rotation always
    // shows actionable diagnostics rather than empty placeholders.
    let mut with_detail: Vec<(&String, &String)> = Vec::new();
    let mut without_detail: Vec<&String> = Vec::new();
    for test_id in &failed {
        if let Some(detail) = verdict.failure_sections.get(*test_id) {
            with_detail.push((test_id, detail));
        } else {
            let short = test_id.split_once("::").map(|(_, r)| r).unwrap_or(test_id);
            if let Some((_, detail)) = verdict
                .failure_sections
                .iter()
                .find(|(k, _)| k.ends_with(short))
            {
                with_detail.push((test_id, detail));
            } else {
                without_detail.push(*test_id);
            }
        }
    }

    let mut out = format!(
        "Tests: {} passed, {} failed (showing up to {} detailed failures):\n",
        passed, total_failed, detail_limit
    );
    let mut shown_tests: Vec<String> = Vec::new();

    let shown = if !with_detail.is_empty() {
        let count = with_detail.len().min(detail_limit);
        let step = (detail_limit / 2).max(1);
        let start = (rotation_offset * step) % with_detail.len();
        for i in 0..count {
            let (test_id, detail) = with_detail[(start + i) % with_detail.len()];
            let bounded = shorten_failure_section(detail, line_budget);
            out.push_str(&format!("\n---- {} ----\n{}\n", test_id, bounded));
            shown_tests.push((*test_id).clone());
        }
        count
    } else {
        let count = without_detail.len().min(detail_limit);
        let start = (rotation_offset * detail_limit) % without_detail.len();
        for i in 0..count {
            let test_id = without_detail[(start + i) % without_detail.len()];
            out.push_str(&format!(
                "\n---- {} ----\n(failed without stdout detail)\n",
                test_id
            ));
            shown_tests.push((*test_id).clone());
        }
        count
    };

    if total_failed > shown {
        out.push_str(&format!(
            "\n... and {} more failing test(s) not detailed here.\n",
            total_failed - shown
        ));
        if !without_detail.is_empty() {
            let sample: Vec<&str> = without_detail.iter().take(12).map(|s| s.as_str()).collect();
            out.push_str(&format!(
                "Other failing tests include: {}\n",
                sample.join(", ")
            ));
        }
    }

    FormattedFailures {
        text: out,
        shown_tests,
    }
}

pub fn format_failures_for_capsule(
    verdict: &ParsedOracleVerdict,
    rotation_offset: usize,
    detail_limit: usize,
) -> String {
    format_failures_detailed(
        verdict,
        rotation_offset,
        detail_limit,
        FailureLineBudget::DEFAULT,
    )
    .text
}

/// Formats ONLY guard regressions (WO-002 E2 & SPEC-4 §1.2), returning both text and shown test IDs.
pub fn format_guard_regressions_detailed(
    guard_verdict: &ParsedOracleVerdict,
    guard_baseline_built: bool,
    guard_baseline_passed: &std::collections::HashSet<String>,
    guard_baseline_failed: &std::collections::HashSet<String>,
    rotation_offset: usize,
    detail_limit: usize,
    line_budget: FailureLineBudget,
) -> FormattedFailures {
    if guard_verdict.timed_out {
        return FormattedFailures {
            text: format!(
                "Guard regression — the following guard checks passed before your edit, and timed out now after {} ms.",
                guard_verdict.duration_ms
            ),
            shown_tests: Vec::new(),
        };
    }

    if guard_baseline_built && !guard_verdict.built {
        let mut out = String::from(
            "Guard regression — the guard suite compiled before your edit, and failed to build now:\n",
        );
        let inner =
            format_failures_detailed(guard_verdict, rotation_offset, detail_limit, line_budget);
        out.push_str(&inner.text);
        return FormattedFailures {
            text: out,
            shown_tests: inner.shown_tests,
        };
    }

    let newly_failed: Vec<&String> = guard_verdict
        .failed_tests
        .iter()
        .filter(|t| !guard_baseline_failed.contains(*t))
        .collect();
    let mut missing_passed: Vec<&String> = guard_baseline_passed
        .iter()
        .filter(|t| {
            !guard_verdict.passed_tests.contains(*t) && !guard_verdict.failed_tests.contains(*t)
        })
        .collect();
    missing_passed.sort();

    if newly_failed.is_empty() && missing_passed.is_empty() {
        if !guard_verdict.abnormal_binaries.is_empty() {
            let tail_limit = line_budget.max_whole.min(60);
            let tail = tail_abnormal_output(guard_verdict, tail_limit);
            return FormattedFailures {
                text: format!(
                    "Guard regression — guard test process ended abnormally after your edit (last {} lines):\n{}",
                    tail_limit, tail
                ),
                shown_tests: Vec::new(),
            };
        }
        return FormattedFailures {
            text: String::new(),
            shown_tests: Vec::new(),
        };
    }

    let mut out = String::from(
        "Guard regression — the following test(s) passed before your edit and fail now:\n",
    );
    let mut shown_tests: Vec<String> = Vec::new();

    let mut with_detail: Vec<(&String, String)> = Vec::new();
    let mut without_detail: Vec<&String> = Vec::new();

    for test_id in &newly_failed {
        if let Some(detail) = guard_verdict.failure_sections.get(*test_id) {
            with_detail.push((test_id, detail.clone()));
        } else {
            let short = test_id.split_once("::").map(|(_, r)| r).unwrap_or(test_id);
            let suffix = format!("::{}", short);
            if let Some((_, detail)) = guard_verdict.failure_sections.iter().find(|(k, _)| {
                !guard_baseline_failed.contains(*k) && (k.as_str() == short || k.ends_with(&suffix))
            }) {
                with_detail.push((test_id, detail.clone()));
            } else {
                without_detail.push(*test_id);
            }
        }
    }

    let shown = if !with_detail.is_empty() {
        let count = with_detail.len().min(detail_limit);
        let step = (detail_limit / 2).max(1);
        let start = (rotation_offset * step) % with_detail.len();
        for i in 0..count {
            let (test_id, detail) = &with_detail[(start + i) % with_detail.len()];
            let bounded = shorten_failure_section(detail, line_budget);
            out.push_str(&format!("\n---- {} ----\n{}\n", test_id, bounded));
            shown_tests.push((*test_id).clone());
        }
        count
    } else if !without_detail.is_empty() {
        let count = without_detail.len().min(detail_limit);
        let start = (rotation_offset * detail_limit) % without_detail.len();
        for i in 0..count {
            let test_id = without_detail[(start + i) % without_detail.len()];
            out.push_str(&format!(
                "\n---- {} ----\n(failed without stdout detail)\n",
                test_id
            ));
            shown_tests.push((*test_id).clone());
        }
        count
    } else {
        0
    };

    if newly_failed.len() > shown {
        out.push_str(&format!(
            "\n... and {} more newly failing guard test(s).\n",
            newly_failed.len() - shown
        ));
    }

    if !missing_passed.is_empty() {
        out.push_str("\nGuard test(s) that passed before your edit and no longer ran:\n");
        for test_id in missing_passed.iter().take(detail_limit) {
            out.push_str(&format!("- {}\n", test_id));
        }
    }

    FormattedFailures {
        text: out,
        shown_tests,
    }
}

pub fn format_guard_regressions_for_capsule(
    guard_verdict: &ParsedOracleVerdict,
    guard_baseline_built: bool,
    guard_baseline_passed: &std::collections::HashSet<String>,
    guard_baseline_failed: &std::collections::HashSet<String>,
    rotation_offset: usize,
    detail_limit: usize,
) -> String {
    format_guard_regressions_detailed(
        guard_verdict,
        guard_baseline_built,
        guard_baseline_passed,
        guard_baseline_failed,
        rotation_offset,
        detail_limit,
        FailureLineBudget::DEFAULT,
    )
    .text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_libtest_binary_identities_and_strips_backtraces() {
        let sample = r#"
     Running tests\numbers.rs (target\debug\deps\numbers-a1b2c3d4.exe)

running 3 tests
test one_is_one ... ok
test two_is_two ... FAILED
test three_is_three ... FAILED

failures:

---- two_is_two stdout ----
thread 'two_is_two' panicked at src\lib.rs:6:5:
not yet implemented
stack backtrace:
   0: std::panicking::begin_panic
   1: wo001_numbers::two
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

---- three_is_three stdout ----
assertion `left == right` failed
  left: 4
 right: 3

failures:
    three_is_three
    two_is_two

test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out
"#;
        let v = parse_oracle_output(sample, Some(101), 420, None);
        assert!(v.built);
        assert!(!v.is_green());
        assert_eq!(v.passed_count(), 1);
        assert_eq!(v.failed_count(), 2);
        assert!(v.passed_tests.contains("numbers::one_is_one"));
        assert!(v.failed_tests.contains("numbers::two_is_two"));
        let detail = v.failure_sections.get("numbers::two_is_two").unwrap();
        assert!(detail.contains("not yet implemented"));
        assert!(!detail.contains("begin_panic"));

        let fmt = format_failures_for_capsule(&v, 0, 8);
        assert!(fmt.contains("numbers::two_is_two"));
        assert!(fmt.contains("left: 4"));
    }

    #[test]
    fn parses_takt_metric_and_build_failure() {
        let sample =
            "test a ... ok\ntest b ... FAILED\nTAKT_METRIC passed=1 total=2 split=visible\n";
        let v = parse_oracle_output(sample, Some(101), 100, None);
        assert_eq!(v.passed_count(), 1);
        assert_eq!(v.failed_count(), 1);
        assert_eq!(v.metric_passed, Some(1));
        assert_eq!(v.metric_total, Some(2));

        let build_err = "error[E0425]: cannot find function `foo`\nerror: could not compile `demo` due to 1 previous error\n";
        let vb = parse_oracle_output(build_err, Some(101), 200, None);
        assert!(!vb.built);
        assert_eq!(vb.compile_errors, 1);
    }

    #[test]
    fn guard_regression_formatter_hides_baseline_failures_and_shows_new_ones() {
        let sample = r#"
     Running tests\keep.rs (target\debug\deps\keep-a1b2c3d4.exe)

running 1 test
test shipping_bands ... FAILED

failures:

---- shipping_bands stdout ----
shipping for 11 kg was 7008

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out

     Running tests\legacy.rs (target\debug\deps\legacy-a1b2c3d4.exe)

running 1 test
test legacy_is_known_red ... FAILED

failures:

---- legacy_is_known_red stdout ----
legacy value was 1337

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out
"#;
        let gv = parse_oracle_output(sample, Some(101), 50, None);
        let mut base_passed = std::collections::HashSet::new();
        base_passed.insert("keep::shipping_bands".to_string());
        let mut base_failed = std::collections::HashSet::new();
        base_failed.insert("legacy::legacy_is_known_red".to_string());

        let text =
            format_guard_regressions_for_capsule(&gv, true, &base_passed, &base_failed, 0, 8);
        assert!(text.contains("passed before your edit"), "{text}");
        assert!(text.contains("shipping for 11 kg was 7008"), "{text}");
        assert!(!text.contains("legacy value was 1337"), "{text}");
        assert!(!text.contains("legacy_is_known_red"), "{text}");
    }

    #[test]
    fn build_failed_capsule_drops_warnings_and_keeps_compiler_errors_under_40_lines() {
        let mut raw = String::from("   Compiling noisy v0.1.0\n");
        for i in 1..=15 {
            raw.push_str(&format!(
                "warning: unused variable: `v{i}`\n --> src/util.rs:{line}:9\n  |\n{line} |     let v{i} = {i};\n  |         ^^\n\n",
                line = 10 + i
            ));
        }
        raw.push_str("error[E0308]: mismatched types\n --> src/lib.rs:4:5\n  |\n4 |     \"x\"\n  |     ^^^ expected `i32`, found `&str`\n\n");
        raw.push_str("error[E0425]: cannot find value `total` in this scope\n --> src/lib.rs:9:5\n  |\n9 |     total\n  |     ^^^^^\n\n");
        raw.push_str("error: could not compile `app` (lib) due to 2 previous errors\n");

        let v = parse_oracle_output(&raw, Some(101), 150, None);
        assert!(!v.built);
        let fmt = format_failures_for_capsule(&v, 0, 8);
        assert!(fmt.starts_with("BUILD FAILED"), "{fmt}");
        assert!(
            fmt.contains("E0308") && fmt.contains("src/lib.rs:4:5"),
            "{fmt}"
        );
        assert!(
            fmt.contains("E0425") && fmt.contains("src/lib.rs:9:5"),
            "{fmt}"
        );
        assert!(
            !fmt.contains("unused variable"),
            "warnings must be dropped when errors exist:\n{fmt}"
        );
        assert!(
            fmt.lines().count() <= 41,
            "expected header + <=40 lines, got {}:\n{fmt}",
            fmt.lines().count()
        );
    }
}
