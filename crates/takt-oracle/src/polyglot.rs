//! Multi-language oracle output parsers (TAKT v2 Phase 3).
//!
//! Extends `takt-oracle` beyond Rust `cargo test` so TAKT's inner loop (*See*, *Look*,
//! *WENT BACK*, *Ratchet*, *Green twice*) works identically across:
//! - `pytest` (Python)
//! - `vitest` / `jest` / `node --test` (TypeScript / JavaScript)
//! - `playwright` (Browser E2E)
//! - `go test` (Go)
//! - `tsc` (TypeScript compiler errors)
//! - `takt uat run` (`PASS`/`FAIL` human output from `takt-uat/1` and `takt-uat/2`)

use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

#[derive(Debug, Default)]
pub struct PolyglotParseResult {
    pub matched: bool,
    pub compile_errors: usize,
    pub could_not_compile: bool,
    pub passed_tests: BTreeSet<String>,
    pub failed_tests: BTreeSet<String>,
    pub ignored_tests: BTreeSet<String>,
    pub failure_sections: BTreeMap<String, String>,
}

/// Attempts to parse non-Rust test runner or compiler output.
/// Returns `matched = true` if any recognized framework emitted structured test or compiler lines.
pub fn parse_polyglot_output(clean: &str) -> PolyglotParseResult {
    if let Some(r) = try_parse_takt_uat(clean) {
        return r;
    }
    if let Some(r) = try_parse_pytest(clean) {
        return r;
    }
    if let Some(r) = try_parse_go_test(clean) {
        return r;
    }
    if let Some(r) = try_parse_playwright(clean) {
        return r;
    }
    if let Some(r) = try_parse_vitest_jest(clean) {
        return r;
    }
    if let Some(r) = try_parse_tsc(clean) {
        return r;
    }
    PolyglotParseResult::default()
}

fn try_parse_takt_uat(clean: &str) -> Option<PolyglotParseResult> {
    static UAT_LINE_RE: OnceLock<Regex> = OnceLock::new();
    let re = UAT_LINE_RE
        .get_or_init(|| Regex::new(r"^(PASS|FAIL)\s+(\S+)(?:\s+\(([^)]+)\))?(.*)$").unwrap());

    let mut res = PolyglotParseResult::default();
    let mut active_fail: Option<String> = None;
    let mut active_lines: Vec<String> = Vec::new();

    let flush =
        |key: &mut Option<String>, lines: &mut Vec<String>, map: &mut BTreeMap<String, String>| {
            if let Some(k) = key.take() {
                let body = lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    map.insert(k, body);
                }
                lines.clear();
            }
        };

    for line in clean.lines() {
        let trimmed = line.trim();
        if let Some(caps) = re.captures(trimmed) {
            flush(
                &mut active_fail,
                &mut active_lines,
                &mut res.failure_sections,
            );
            let status = &caps[1];
            let id = caps[2].to_string();
            res.matched = true;
            if status == "PASS" {
                res.passed_tests.insert(id);
            } else {
                res.failed_tests.insert(id.clone());
                let rest = caps.get(4).map(|m| m.as_str().trim()).unwrap_or("");
                if !rest.is_empty() {
                    active_lines.push(rest.to_string());
                }
                active_fail = Some(id);
            }
            continue;
        }
        if active_fail.is_some() {
            if trimmed.starts_with("Summary:") || trimmed.starts_with("TAKT_METRIC ") {
                flush(
                    &mut active_fail,
                    &mut active_lines,
                    &mut res.failure_sections,
                );
            } else if line.starts_with(' ') || line.starts_with('\t') {
                active_lines.push(trimmed.to_string());
            } else if trimmed.is_empty() {
                flush(
                    &mut active_fail,
                    &mut active_lines,
                    &mut res.failure_sections,
                );
            }
        }
    }
    flush(
        &mut active_fail,
        &mut active_lines,
        &mut res.failure_sections,
    );
    res.matched.then_some(res)
}

fn try_parse_pytest(clean: &str) -> Option<PolyglotParseResult> {
    static VERBOSE_RE: OnceLock<Regex> = OnceLock::new();
    let verbose_re = VERBOSE_RE.get_or_init(|| {
        Regex::new(r"^(\S+\.py::\S+)\s+(PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)\b").unwrap()
    });
    static SUMMARY_RE: OnceLock<Regex> = OnceLock::new();
    let summary_re = SUMMARY_RE
        .get_or_init(|| Regex::new(r"^(FAILED|ERROR)\s+(\S+\.py::\S+)(?:\s+-\s+(.*))?$").unwrap());
    static SEC_HDR_RE: OnceLock<Regex> = OnceLock::new();
    let sec_hdr_re = SEC_HDR_RE.get_or_init(|| Regex::new(r"^_{3,}\s+(\S+)\s+_{3,}$").unwrap());

    let mut res = PolyglotParseResult::default();
    let mut in_failures = false;
    let mut active_sec: Option<String> = None;
    let mut active_lines: Vec<String> = Vec::new();
    let mut short_sections: BTreeMap<String, String> = BTreeMap::new();

    let flush =
        |key: &mut Option<String>, lines: &mut Vec<String>, map: &mut BTreeMap<String, String>| {
            if let Some(k) = key.take() {
                let body = lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    map.insert(k, body);
                }
                lines.clear();
            }
        };

    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.contains("==== FAILURES ====") {
            in_failures = true;
            continue;
        }
        if trimmed.starts_with("====")
            && (trimmed.contains("short test summary") || trimmed.contains(" in "))
        {
            flush(&mut active_sec, &mut active_lines, &mut short_sections);
            in_failures = false;
        }

        if in_failures {
            if let Some(caps) = sec_hdr_re.captures(trimmed) {
                flush(&mut active_sec, &mut active_lines, &mut short_sections);
                active_sec = Some(caps[1].to_string());
                continue;
            }
            if active_sec.is_some() {
                active_lines.push(line.to_string());
            }
            continue;
        }

        if let Some(caps) = verbose_re.captures(trimmed) {
            res.matched = true;
            let name = caps[1].to_string();
            match &caps[2] {
                "PASSED" | "XPASS" => {
                    res.passed_tests.insert(name);
                }
                "FAILED" | "ERROR" => {
                    res.failed_tests.insert(name);
                }
                "SKIPPED" | "XFAIL" => {
                    res.ignored_tests.insert(name);
                }
                _ => {}
            }
            continue;
        }

        if let Some(caps) = summary_re.captures(trimmed) {
            res.matched = true;
            let name = caps[2].to_string();
            res.failed_tests.insert(name.clone());
            if let Some(msg) = caps.get(3) {
                res.failure_sections
                    .entry(name)
                    .or_insert_with(|| msg.as_str().trim().to_string());
            }
        }
    }
    flush(&mut active_sec, &mut active_lines, &mut short_sections);

    // Map pytest short section headers (`test_foo`) onto full failed node IDs (`tests/a.py::test_foo`)
    for (short_name, body) in short_sections {
        if let Some(full) = res
            .failed_tests
            .iter()
            .find(|id| id.ends_with(&format!("::{short_name}")) || *id == &short_name)
            .cloned()
        {
            res.failure_sections.insert(full, body);
        } else {
            res.failure_sections.insert(short_name, body);
        }
    }

    res.matched.then_some(res)
}

fn try_parse_go_test(clean: &str) -> Option<PolyglotParseResult> {
    static RUN_RE: OnceLock<Regex> = OnceLock::new();
    let run_re = RUN_RE.get_or_init(|| Regex::new(r"^=== RUN\s+(\S+)").unwrap());
    static RES_RE: OnceLock<Regex> = OnceLock::new();
    let res_re =
        RES_RE.get_or_init(|| Regex::new(r"^---\s+(PASS|FAIL|SKIP):\s+(\S+)\s+\([^)]+\)").unwrap());

    let mut res = PolyglotParseResult::default();
    let mut current_run: Option<String> = None;
    let mut buffers: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for line in clean.lines() {
        let trimmed = line.trim();
        if let Some(caps) = run_re.captures(trimmed) {
            let name = caps[1].to_string();
            current_run = Some(name.clone());
            buffers.entry(name).or_default();
            continue;
        }
        if let Some(caps) = res_re.captures(trimmed) {
            res.matched = true;
            let status = &caps[1];
            let name = caps[2].to_string();
            match status {
                "PASS" => {
                    res.passed_tests.insert(name.clone());
                }
                "FAIL" => {
                    res.failed_tests.insert(name.clone());
                    if let Some(lines) = buffers.remove(&name) {
                        let body = lines.join("\n").trim().to_string();
                        if !body.is_empty() {
                            res.failure_sections.insert(name, body);
                        }
                    }
                }
                "SKIP" => {
                    res.ignored_tests.insert(name);
                }
                _ => {}
            }
            current_run = None;
            continue;
        }
        if let Some(ref cur) = current_run
            && !trimmed.is_empty()
            && !trimmed.starts_with("PASS")
            && !trimmed.starts_with("FAIL")
        {
            buffers
                .entry(cur.clone())
                .or_default()
                .push(line.to_string());
        }
    }

    res.matched.then_some(res)
}

fn try_parse_playwright(clean: &str) -> Option<PolyglotParseResult> {
    static PW_PASS_RE: OnceLock<Regex> = OnceLock::new();
    let pass_re = PW_PASS_RE.get_or_init(|| {
        Regex::new(r"^(?:✓|✔|ok)\s+\d+\s+\[[^\]]+\]\s+[›>]\s+(.+?)(?:\s+\(\d+(?:\.\d+)?m?s\))?$")
            .unwrap()
    });
    static PW_FAIL_RE: OnceLock<Regex> = OnceLock::new();
    let fail_re = PW_FAIL_RE.get_or_init(|| {
        Regex::new(r"^(?:✘|×|✕|x|\d+\))\s+(?:\d+\s+)?\[[^\]]+\]\s+[›>]\s+(.+?)(?:\s+\(\d+(?:\.\d+)?m?s\))?$")
            .unwrap()
    });

    let mut res = PolyglotParseResult::default();
    let mut active_fail: Option<String> = None;
    let mut active_lines: Vec<String> = Vec::new();

    let flush =
        |key: &mut Option<String>, lines: &mut Vec<String>, map: &mut BTreeMap<String, String>| {
            if let Some(k) = key.take() {
                let body = lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    map.insert(k, body);
                }
                lines.clear();
            }
        };

    for line in clean.lines() {
        let trimmed = line.trim();
        if let Some(caps) = pass_re.captures(trimmed) {
            flush(
                &mut active_fail,
                &mut active_lines,
                &mut res.failure_sections,
            );
            res.matched = true;
            res.passed_tests.insert(caps[1].trim().to_string());
            continue;
        }
        if let Some(caps) = fail_re.captures(trimmed) {
            flush(
                &mut active_fail,
                &mut active_lines,
                &mut res.failure_sections,
            );
            res.matched = true;
            let name = caps[1].trim().to_string();
            res.failed_tests.insert(name.clone());
            active_fail = Some(name);
            continue;
        }
        if active_fail.is_some() {
            if trimmed.is_empty() && active_lines.len() > 20 {
                flush(
                    &mut active_fail,
                    &mut active_lines,
                    &mut res.failure_sections,
                );
            } else {
                active_lines.push(line.to_string());
            }
        }
    }
    flush(
        &mut active_fail,
        &mut active_lines,
        &mut res.failure_sections,
    );
    res.matched.then_some(res)
}

fn try_parse_vitest_jest(clean: &str) -> Option<PolyglotParseResult> {
    static SYMBOL_PASS_RE: OnceLock<Regex> = OnceLock::new();
    let pass_re = SYMBOL_PASS_RE
        .get_or_init(|| Regex::new(r"^(?:✓|✔)\s+(.+?)(?:\s+\(\d+(?:\.\d+)?\s*m?s\))?$").unwrap());
    static SYMBOL_FAIL_RE: OnceLock<Regex> = OnceLock::new();
    let fail_re = SYMBOL_FAIL_RE.get_or_init(|| {
        Regex::new(r"^(?:×|✕|✖|FAIL|●)\s+(.+?)(?:\s+\(\d+(?:\.\d+)?\s*m?s\))?$").unwrap()
    });
    static TAP_OK_RE: OnceLock<Regex> = OnceLock::new();
    let tap_ok = TAP_OK_RE.get_or_init(|| Regex::new(r"^ok\s+\d+\s+-\s+(.+)$").unwrap());
    static TAP_NOT_OK_RE: OnceLock<Regex> = OnceLock::new();
    let tap_fail = TAP_NOT_OK_RE.get_or_init(|| Regex::new(r"^not ok\s+\d+\s+-\s+(.+)$").unwrap());

    let mut res = PolyglotParseResult::default();
    let mut active_fail: Option<String> = None;
    let mut active_lines: Vec<String> = Vec::new();

    let flush =
        |key: &mut Option<String>, lines: &mut Vec<String>, map: &mut BTreeMap<String, String>| {
            if let Some(k) = key.take() {
                let body = lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    map.insert(k, body);
                }
                lines.clear();
            }
        };

    for line in clean.lines() {
        let trimmed = line.trim();
        if let Some(caps) = pass_re
            .captures(trimmed)
            .or_else(|| tap_ok.captures(trimmed))
        {
            flush(
                &mut active_fail,
                &mut active_lines,
                &mut res.failure_sections,
            );
            res.matched = true;
            res.passed_tests.insert(caps[1].trim().to_string());
            continue;
        }
        if let Some(caps) = fail_re
            .captures(trimmed)
            .or_else(|| tap_fail.captures(trimmed))
        {
            flush(
                &mut active_fail,
                &mut active_lines,
                &mut res.failure_sections,
            );
            let name = caps[1].trim().to_string();
            // Skip file-level Jest header if it ends with `.ts`/`.js` and only has a path when individual ● blocks follow
            res.matched = true;
            res.failed_tests.insert(name.clone());
            active_fail = Some(name);
            continue;
        }
        if active_fail.is_some() {
            if trimmed.starts_with("Test Files") || trimmed.starts_with("Test Suites:") {
                flush(
                    &mut active_fail,
                    &mut active_lines,
                    &mut res.failure_sections,
                );
            } else if !trimmed.is_empty() {
                active_lines.push(line.to_string());
            }
        }
    }
    flush(
        &mut active_fail,
        &mut active_lines,
        &mut res.failure_sections,
    );
    res.matched.then_some(res)
}

fn try_parse_tsc(clean: &str) -> Option<PolyglotParseResult> {
    static TSC_ERR_RE: OnceLock<Regex> = OnceLock::new();
    let re = TSC_ERR_RE.get_or_init(|| {
        Regex::new(r"^\S+(?:\(\d+,\d+\)|:\d+:\d+)\s*(?::|-)\s*error\s+TS\d+:").unwrap()
    });
    let count = clean.lines().filter(|l| re.is_match(l.trim())).count();
    if count == 0 {
        return None;
    }
    Some(PolyglotParseResult {
        matched: true,
        compile_errors: count,
        could_not_compile: true,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pytest_verbose_and_failure_section() {
        let out = "\
tests/test_api.py::test_create_issue PASSED
tests/test_api.py::test_auth_guard FAILED
=================================== FAILURES ===================================
_______________________________ test_auth_guard ________________________________
def test_auth_guard():
>   assert resp.status_code == 401
E   assert 200 == 401
=========================== short test summary info ============================
FAILED tests/test_api.py::test_auth_guard - assert 200 == 401
";
        let r = parse_polyglot_output(out);
        assert!(r.matched);
        assert!(
            r.passed_tests
                .contains("tests/test_api.py::test_create_issue")
        );
        assert!(
            r.failed_tests
                .contains("tests/test_api.py::test_auth_guard")
        );
        let sec = r
            .failure_sections
            .get("tests/test_api.py::test_auth_guard")
            .unwrap();
        assert!(sec.contains("assert 200 == 401"));
    }

    #[test]
    fn parses_vitest_playwright_go_tsc_and_takt_uat() {
        let vitest = "✓ creates issue (12ms)\n× rejects empty title (4ms)\n  AssertionError: expected 400 got 500\nTest Files 1 failed\n";
        let rv = parse_polyglot_output(vitest);
        assert_eq!(rv.passed_tests.len(), 1);
        assert_eq!(rv.failed_tests.len(), 1);
        assert!(rv.failure_sections["rejects empty title"].contains("expected 400"));

        let go = "=== RUN   TestPersist\n--- PASS: TestPersist (0.01s)\n=== RUN   TestSearch\n    search_test.go:19: expected 2 items, got 0\n--- FAIL: TestSearch (0.01s)\nFAIL\n";
        let rg = parse_polyglot_output(go);
        assert!(rg.passed_tests.contains("TestPersist"));
        assert!(rg.failed_tests.contains("TestSearch"));
        assert!(rg.failure_sections["TestSearch"].contains("expected 2 items"));

        let pw = "  ✓  1 [chromium] › e2e/board.spec.ts:12:5 › drag card persists (420ms)\n  ✘  2 [chromium] › e2e/board.spec.ts:28:5 › search filters list (120ms)\n    Error: expect(locator).toBeVisible()\n";
        let rp = parse_polyglot_output(pw);
        assert_eq!(rp.passed_tests.len(), 1);
        assert_eq!(rp.failed_tests.len(), 1);

        let tsc = "src/server.ts(14,7): error TS2345: Argument of type 'number' is not assignable to parameter of type 'string'.\n";
        let rt = parse_polyglot_output(tsc);
        assert!(rt.could_not_compile);
        assert_eq!(rt.compile_errors, 1);

        let uat = "PASS AC-1.v1 (AC-1)\nFAIL AC-1.v2 (AC-1) step 2 status\n  POST /api/issues: expected status 201, got 500\nSummary: 1 passed, 1 failed\n";
        let ru = parse_polyglot_output(uat);
        assert!(ru.passed_tests.contains("AC-1.v1"));
        assert!(ru.failed_tests.contains("AC-1.v2"));
        assert!(ru.failure_sections["AC-1.v2"].contains("expected status 201"));
    }
}
