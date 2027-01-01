//! Acceptance-test format `takt-uat/1`: parsing, validation, execution, and reporting.

pub mod browser;
pub mod probe;
pub mod v2;

pub use browser::{
    BrowserActionV2, BrowserAudit, BrowserFillV2, BrowserPressV2, CdpSession,
    discover_browser_binary, has_local_browser,
};

pub use probe::{
    PROBE_BUDGET_SECS, PROBE_CALL_TIMEOUT_SECS, PROBE_ENOUGH_DIED, PROBE_FORMAT_ID,
    PlannedProbeCall, ProbeDiedCall, ProbeReport, format_dies_command, format_probe_calls_detail,
    format_probe_human, format_probe_json, hostile_args, hostile_inputs, plan_probe_calls,
    run_probe, run_probe_with_workers,
};
pub use v2::{
    FORMAT_V2_ID, HttpRequestV2, HttpResponseRaw, JsonPathMatcher, ProbeStreamEvent, StatusSpec,
    StepExpectV2, TargetV2, UatCaseV2, UatDocV2, UatStepV2, UiSmokeAuditReport, detect_format,
    evaluate_html_structure, format_quiet_v2, format_show_v2, json_contains, load_and_validate_v2,
    resolve_json_path, run_case_v2, run_http_probe, run_http_probe_with_events, run_selected_v2,
    run_ui_smoke_audit, run_ui_smoke_audit_if_html, validate_v2_value,
};

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub const FORMAT_ID: &str = "takt-uat/1";
pub const RESULT_FORMAT_ID: &str = "takt-uat-result/1";
pub const OUTPUT_LIMIT: usize = 1_000_000;
pub const SHOWN_CHARS: usize = 2_000;

const MATCH_KEYS: [&str; 5] = [
    "equals",
    "equals_trimmed",
    "contains",
    "not_contains",
    "matches",
];

const EXPECT_KEYS: [&str; 4] = ["exit", "stdout", "stderr", "files"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UatDoc {
    pub format: String,
    pub program: String,
    pub criteria: Vec<UatCriterion>,
    pub cases: Vec<UatCase>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UatCriterion {
    pub id: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UatCase {
    pub id: String,
    pub criterion: String,
    pub sealed: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, String>,
    pub steps: Vec<UatStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UatStep {
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stdin: String,
    #[serde(default = "default_timeout_s")]
    pub timeout_s: u64,
    pub expect: UatExpect,
}

fn default_timeout_s() -> u64 {
    10
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UatExpect {
    pub exit: ExitSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<TextMatcher>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<TextMatcher>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, Option<TextMatcher>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExitSpec {
    Code(i32),
    NonZero(String),
}

impl ExitSpec {
    pub fn display_str(&self) -> String {
        match self {
            Self::Code(c) => c.to_string(),
            Self::NonZero(s) => s.clone(),
        }
    }

    pub fn matches(&self, got: i32) -> bool {
        match self {
            Self::Code(c) => got == *c,
            Self::NonZero(_) => got != 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TextMatcher {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals_trimmed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_contains: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matches: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetFilter {
    All,
    Visible,
    Sealed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepActual {
    pub exit: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_content: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, Option<String>>,
    pub timed_out: bool,
    pub output_exceeded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseOutcome {
    pub id: String,
    pub criterion: String,
    pub sealed: bool,
    pub passed: bool,
    pub failed_step: Option<usize>,
    pub reason: Option<String>,
    #[serde(skip)]
    pub explanation: Option<String>,
    #[serde(skip)]
    pub actual: Option<StepActual>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummary {
    pub passed: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UatRunReport {
    pub format: String,
    pub cases: Vec<CaseOutcome>,
    pub summary: RunSummary,
}

#[derive(Debug, Clone)]
pub struct CargoBuildError {
    pub message: String,
}

pub fn norm(text: &str) -> String {
    text.replace("\r\n", "\n")
}

pub fn trimmed(text: &str) -> String {
    let n = norm(text);
    let mut lines: Vec<&str> = n.split('\n').map(str::trim_end).collect();
    while lines.first().is_some_and(|l| l.is_empty()) {
        lines.remove(0);
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn safe_path(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.contains('\\')
        && !p.contains(':')
        && !p.split('/').any(|seg| seg == "..")
}

fn forbidden_regex_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"\(\?<?[=!]|\(\?P=|\\[1-9]").unwrap())
}

/// Validates a raw JSON value against the `takt-uat/1` specification.
/// Returns a list of human-readable problems; empty means valid.
pub fn validate_value(doc: &Value, lenient: bool) -> Vec<String> {
    let mut out = Vec::new();
    let Some(obj) = doc.as_object() else {
        return vec!["format must be takt-uat/1".into()];
    };
    if obj.get("format").and_then(Value::as_str) != Some(FORMAT_ID) {
        return vec!["format must be takt-uat/1".into()];
    }
    if obj
        .get("program")
        .and_then(Value::as_str)
        .is_none_or(|s| s.is_empty())
    {
        out.push("program is missing".into());
    }

    let mut crit_ids: Vec<String> = Vec::new();
    let mut crit_bad = false;
    match obj.get("criteria").and_then(Value::as_array) {
        Some(arr) if !arr.is_empty() => {
            for item in arr {
                let Some(co) = item.as_object() else {
                    crit_bad = true;
                    continue;
                };
                match co.get("id").and_then(Value::as_str) {
                    Some(id) => crit_ids.push(id.to_string()),
                    None => crit_bad = true,
                }
                if co
                    .get("text")
                    .and_then(Value::as_str)
                    .is_none_or(|t| t.trim().is_empty())
                {
                    crit_bad = true;
                }
            }
            let uniq: HashSet<&str> = crit_ids.iter().map(String::as_str).collect();
            if uniq.len() != crit_ids.len() {
                crit_bad = true;
            }
        }
        _ => crit_bad = true,
    }
    if crit_bad {
        out.push("criteria: at least one, unique ids, each with a text".into());
    }
    let crit_set: HashSet<&str> = crit_ids.iter().map(String::as_str).collect();

    let mut case_ids: Vec<String> = Vec::new();
    let cases_slice: &[Value] = match obj.get("cases") {
        Some(Value::Array(arr)) => arr.as_slice(),
        None => &[],
        Some(_) => {
            out.push("cases must be a list".into());
            &[]
        }
    };
    let mut bad_case_id_type = false;
    for c in cases_slice {
        if let Some(id) = c
            .as_object()
            .and_then(|o| o.get("id"))
            .and_then(Value::as_str)
        {
            case_ids.push(id.to_string());
        } else {
            bad_case_id_type = true;
        }
    }
    let uniq_cases: HashSet<&str> = case_ids.iter().map(String::as_str).collect();
    if uniq_cases.len() != case_ids.len() {
        out.push("cases: ids must be unique".into());
    }
    if bad_case_id_type
        || crit_ids
            .iter()
            .chain(case_ids.iter())
            .any(|id| !valid_id(id))
    {
        out.push("ids: 1 to 64 of letters, digits, '.', '_' and '-'".into());
    }

    for c in cases_slice {
        let Some(co) = c.as_object() else {
            out.push("case must be an object".into());
            continue;
        };
        let cid_label = co.get("id").and_then(Value::as_str).unwrap_or("?");
        let w = format!("case {cid_label}");

        if co
            .get("criterion")
            .and_then(Value::as_str)
            .is_none_or(|cr| !crit_set.contains(cr))
        {
            out.push(format!("{w}: unknown criterion"));
        }
        if !co.get("sealed").is_some_and(Value::is_boolean) {
            out.push(format!("{w}: sealed must be true or false"));
        }
        if let Some(files_val) = co.get("files") {
            match files_val.as_object() {
                Some(fmap) => {
                    if fmap.iter().any(|(p, v)| !safe_path(p) || !v.is_string()) {
                        out.push(format!("{w}: files must map safe relative paths to text"));
                    }
                }
                None => out.push(format!("{w}: files must map safe relative paths to text")),
            }
        }

        let Some(steps) = co.get("steps").and_then(Value::as_array) else {
            out.push(format!("{w}: steps must be a non-empty list"));
            continue;
        };
        if steps.is_empty() {
            out.push(format!("{w}: steps must be a non-empty list"));
            continue;
        }

        for (idx, s) in steps.iter().enumerate() {
            let n = idx + 1;
            let ws = format!("{w} step {n}");
            let Some(so) = s.as_object() else {
                out.push(format!("{ws}: step must be an object"));
                continue;
            };
            match so.get("args").and_then(Value::as_array) {
                Some(arr) if arr.iter().all(Value::is_string) => {}
                _ => out.push(format!("{ws}: args must be a list of strings")),
            }
            if let Some(stdin_v) = so.get("stdin")
                && !stdin_v.is_string()
            {
                out.push(format!("{ws}: stdin must be text"));
            }
            if let Some(t_v) = so.get("timeout_s") {
                match t_v.as_i64() {
                    Some(t) if (1..=60).contains(&t) => {}
                    _ => out.push(format!(
                        "{ws}: timeout_s must be a whole number from 1 to 60"
                    )),
                }
            }
            let Some(eo) = so.get("expect").and_then(Value::as_object) else {
                out.push(format!(
                    "{ws}: expect needs exit and may have stdout, stderr, files"
                ));
                continue;
            };
            if eo.keys().any(|k| !EXPECT_KEYS.contains(&k.as_str())) {
                out.push(format!(
                    "{ws}: expect needs exit and may have stdout, stderr, files"
                ));
                continue;
            }
            let exit_ok = match eo.get("exit") {
                Some(Value::String(s)) => s == "nonzero",
                Some(v) => v.as_i64().is_some_and(|n| i32::try_from(n).is_ok()),
                None => false,
            };
            if !exit_ok {
                out.push(format!(
                    "{ws}: expect.exit must be a whole number or \"nonzero\""
                ));
            }
            for k in ["stdout", "stderr"] {
                if let Some(mv) = eo.get(k) {
                    validate_matcher(mv, &format!("{ws} {k}"), &mut out);
                }
            }
            if let Some(ef_v) = eo.get("files") {
                match ef_v.as_object() {
                    Some(fmap) => {
                        for (p, m) in fmap {
                            if !safe_path(p) {
                                out.push(format!("{ws}: unsafe path {p:?}"));
                            } else if !m.is_null() {
                                validate_matcher(m, &format!("{ws} file {p}"), &mut out);
                            }
                        }
                    }
                    None => out.push(format!("{ws}: expect.files must be an object")),
                }
            }
        }
    }

    if !lenient {
        for cid in &crit_ids {
            let mut vis = 0usize;
            let mut sea = 0usize;
            for c in cases_slice {
                let Some(co) = c.as_object() else {
                    continue;
                };
                if co.get("criterion").and_then(Value::as_str) == Some(cid.as_str()) {
                    match co.get("sealed").and_then(Value::as_bool) {
                        Some(false) => vis += 1,
                        Some(true) => sea += 1,
                        None => {}
                    }
                }
            }
            if vis < 1 || sea < 2 {
                out.push(format!(
                    "criterion {cid} needs at least 1 visible and 2 sealed cases (has {vis} and {sea})"
                ));
            }
        }
    }

    out
}

fn validate_matcher(v: &Value, where_lbl: &str, out: &mut Vec<String>) {
    let Some(m) = v.as_object() else {
        out.push(format!(
            "{where_lbl}: a matcher needs one or more of {MATCH_KEYS:?} and nothing else"
        ));
        return;
    };
    if m.is_empty() || m.keys().any(|k| !MATCH_KEYS.contains(&k.as_str())) {
        out.push(format!(
            "{where_lbl}: a matcher needs one or more of {MATCH_KEYS:?} and nothing else"
        ));
        return;
    }
    for k in ["equals", "equals_trimmed", "matches"] {
        if let Some(val) = m.get(k)
            && !val.is_string()
        {
            out.push(format!("{where_lbl}.{k} must be a string"));
        }
    }
    for k in ["contains", "not_contains"] {
        if let Some(val) = m.get(k) {
            let ok = val.as_array().is_some_and(|arr| {
                arr.iter()
                    .all(|s| s.as_str().is_some_and(|t| !t.is_empty()))
            });
            if !ok {
                out.push(format!(
                    "{where_lbl}.{k} must be a list of non-empty strings"
                ));
            }
        }
    }
    if let Some(pat) = m.get("matches").and_then(Value::as_str) {
        if forbidden_regex_re().is_match(pat) {
            out.push(format!(
                "{where_lbl}.matches: look-around and back-references are not part of the format"
            ));
        } else if RegexBuilder::new(pat).multi_line(true).build().is_err() {
            out.push(format!("{where_lbl}.matches is not a valid pattern"));
        }
    }
}

/// Parses JSON text and validates it against `takt-uat/1`.
pub fn parse_and_validate(raw: &str, lenient: bool) -> Result<UatDoc, Vec<String>> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| vec![format!("not readable as JSON: {e}")])?;
    let probs = validate_value(&val, lenient);
    if !probs.is_empty() {
        return Err(probs);
    }
    serde_json::from_value(val).map_err(|e| vec![format!("invalid takt-uat/1 structure: {e}")])
}

/// Loads and validates a UAT JSON file from disk.
pub fn load_and_validate(path: &Path, lenient: bool) -> Result<UatDoc, Vec<String>> {
    let raw =
        std::fs::read_to_string(path).map_err(|e| vec![format!("not readable as JSON: {e}")])?;
    parse_and_validate(&raw, lenient)
}

pub fn split_visible_and_sealed(doc: &UatDoc) -> (UatDoc, UatDoc) {
    let visible = UatDoc {
        format: doc.format.clone(),
        program: doc.program.clone(),
        criteria: doc.criteria.clone(),
        cases: doc.cases.iter().filter(|c| !c.sealed).cloned().collect(),
    };
    let sealed = UatDoc {
        format: doc.format.clone(),
        program: doc.program.clone(),
        criteria: doc.criteria.clone(),
        cases: doc.cases.iter().filter(|c| c.sealed).cloned().collect(),
    };
    (visible, sealed)
}

pub fn matcher_holds(m: &TextMatcher, actual_raw: &str) -> bool {
    let actual = norm(actual_raw);
    if let Some(ref eq) = m.equals
        && actual != norm(eq)
    {
        return false;
    }
    if let Some(ref eqt) = m.equals_trimmed
        && trimmed(&actual) != trimmed(eqt)
    {
        return false;
    }
    if let Some(ref subs) = m.contains
        && subs.iter().any(|s| !actual.contains(&norm(s)))
    {
        return false;
    }
    if let Some(ref subs) = m.not_contains
        && subs.iter().any(|s| actual.contains(&norm(s)))
    {
        return false;
    }
    if let Some(ref pat) = m.matches {
        let Ok(re) = RegexBuilder::new(pat).multi_line(true).build() else {
            return false;
        };
        if !re.is_match(&actual) {
            return false;
        }
    }
    true
}

fn cut(text: &str) -> String {
    let count = text.chars().count();
    if count <= SHOWN_CHARS {
        text.to_string()
    } else {
        let prefix: String = text.chars().take(SHOWN_CHARS).collect();
        format!("{prefix}\n... ({} more characters)", count - SHOWN_CHARS)
    }
}

#[allow(clippy::too_many_arguments)]
fn explain(
    step: &UatStep,
    n: usize,
    total: usize,
    reason: &str,
    out: &str,
    err: &str,
    code: Option<i32>,
    actual: Option<&str>,
) -> String {
    let args_json = serde_json::to_string(&step.args).unwrap_or_else(|_| "[]".into());
    let mut lines = vec![format!("step {n} of {total}: args {args_json}")];
    if !step.stdin.is_empty() {
        let stdin_json = serde_json::to_string(&cut(&step.stdin)).unwrap_or_default();
        lines.push(format!("stdin: {stdin_json}"));
    }
    lines.push(format!("failed on: {reason}"));
    match reason {
        "exit" => {
            lines.push(format!("expected exit: {}", step.expect.exit.display_str()));
            let got = code.map(|c| c.to_string()).unwrap_or_else(|| "none".into());
            lines.push(format!("got exit: {got}"));
            lines.push("stderr:".into());
            lines.push(cut(err));
        }
        "stdout" => {
            let exp = step
                .expect
                .stdout
                .as_ref()
                .and_then(|m| serde_json::to_string(m).ok())
                .unwrap_or_default();
            lines.push(format!("expected stdout: {exp}"));
            lines.push("got:".into());
            lines.push(cut(out));
        }
        "stderr" => {
            let exp = step
                .expect
                .stderr
                .as_ref()
                .and_then(|m| serde_json::to_string(m).ok())
                .unwrap_or_default();
            lines.push(format!("expected stderr: {exp}"));
            lines.push("got:".into());
            lines.push(cut(err));
        }
        r if r.starts_with("file:") => {
            let rel = &r[5..];
            let exp_str = match step.expect.files.get(rel) {
                Some(None) => "no such file".to_string(),
                Some(Some(m)) => serde_json::to_string(m).unwrap_or_default(),
                None => String::new(),
            };
            lines.push(format!("expected: {exp_str}"));
            lines.push("got:".into());
            match actual {
                Some(txt) => lines.push(cut(txt)),
                None => lines.push("(no such file)".into()),
            }
        }
        "timeout" => {
            lines.push(format!("no end within {} s", step.timeout_s));
        }
        "output" => {
            lines.push(format!("more than {OUTPUT_LIMIT} bytes of output"));
        }
        "spawn" => {
            lines.push("the program could not be started".into());
        }
        _ => {}
    }
    lines.join("\n")
}

fn read_capped<R: Read>(mut reader: R, limit: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut exceeded = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if !exceeded {
                    if buf.len() + n > limit {
                        exceeded = true;
                        let take = limit.saturating_sub(buf.len());
                        buf.extend_from_slice(&chunk[..take]);
                    } else {
                        buf.extend_from_slice(&chunk[..n]);
                    }
                }
            }
        }
    }
    (buf, exceeded)
}

fn join_rel(base: &Path, rel: &str) -> PathBuf {
    let mut p = base.to_path_buf();
    for seg in rel.split('/') {
        if !seg.is_empty() {
            p.push(seg);
        }
    }
    p
}

pub fn run_case(case: &UatCase, program: &Path) -> CaseOutcome {
    let Ok(tmp) = tempfile::Builder::new().prefix("uat-").tempdir() else {
        return CaseOutcome {
            id: case.id.clone(),
            criterion: case.criterion.clone(),
            sealed: case.sealed,
            passed: false,
            failed_step: Some(1),
            reason: Some("spawn".into()),
            explanation: Some("could not create temporary directory".into()),
            actual: None,
        };
    };
    let cwd = tmp.path();

    for (rel, text) in &case.files {
        let full = join_rel(cwd, rel);
        if let Some(parent) = full.parent()
            && std::fs::create_dir_all(parent).is_err()
        {
            return CaseOutcome {
                id: case.id.clone(),
                criterion: case.criterion.clone(),
                sealed: case.sealed,
                passed: false,
                failed_step: Some(1),
                reason: Some("spawn".into()),
                explanation: Some(format!("could not create directory for {rel}")),
                actual: None,
            };
        }
        if std::fs::write(&full, text.as_bytes()).is_err() {
            return CaseOutcome {
                id: case.id.clone(),
                criterion: case.criterion.clone(),
                sealed: case.sealed,
                passed: false,
                failed_step: Some(1),
                reason: Some("spawn".into()),
                explanation: Some(format!("could not write input file {rel}")),
                actual: None,
            };
        }
    }

    let clean_env: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            let up = k.to_string_lossy().to_ascii_uppercase();
            !up.starts_with("TAKT_") && !up.starts_with("G3_")
        })
        .collect();

    let total = case.steps.len();
    for (idx, step) in case.steps.iter().enumerate() {
        let n = idx + 1;
        let fail = |reason: &str, out: &str, err: &str, code: Option<i32>, actual: Option<&str>| {
            let file_path = reason.strip_prefix("file:").map(str::to_string);
            let mut files = BTreeMap::new();
            if !matches!(reason, "spawn" | "timeout" | "output") {
                for rel in step.expect.files.keys() {
                    let full = join_rel(cwd, rel);
                    let entry = if full.is_file() {
                        std::fs::read(&full)
                            .ok()
                            .map(|raw| cut(&norm(&String::from_utf8_lossy(&raw))))
                    } else if full.exists() {
                        Some("(exists)".into())
                    } else {
                        None
                    };
                    files.insert(rel.clone(), entry);
                }
            }
            let step_actual = StepActual {
                exit: code,
                stdout: cut(out),
                stderr: cut(err),
                file_path,
                file_content: actual.map(cut),
                files,
                timed_out: reason == "timeout",
                output_exceeded: reason == "output",
            };
            CaseOutcome {
                id: case.id.clone(),
                criterion: case.criterion.clone(),
                sealed: case.sealed,
                passed: false,
                failed_step: Some(n),
                reason: Some(reason.to_string()),
                explanation: Some(explain(step, n, total, reason, out, err, code, actual)),
                actual: Some(step_actual),
            }
        };

        let mut cmd = match takt_sandbox::build_sandboxed_program_command(
            program,
            &step.args,
            cwd,
            None,
            &[],
            false,
        ) {
            Ok(c) => c,
            Err(e) => return fail("spawn", "", &e.to_string(), None, None),
        };
        cmd.env_clear()
            .envs(clean_env.iter().map(|(k, v)| (k, v)))
            .env("NO_COLOR", "1")
            .env("RUST_BACKTRACE", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => return fail("spawn", "", "", None, None),
        };

        let stdin_bytes = step.stdin.as_bytes().to_vec();
        let stdin_handle = child.stdin.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let _ = pipe.write_all(&stdin_bytes);
                let _ = pipe.flush();
            })
        });
        let stdout_pipe = child.stdout.take().unwrap();
        let stderr_pipe = child.stderr.take().unwrap();
        let out_handle = std::thread::spawn(move || read_capped(stdout_pipe, OUTPUT_LIMIT));
        let err_handle = std::thread::spawn(move || read_capped(stderr_pipe, OUTPUT_LIMIT));

        let deadline = Instant::now() + Duration::from_secs(step.timeout_s);
        let mut timed_out = false;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        takt_sandbox::kill_std_child_tree(&mut child);
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    takt_sandbox::kill_std_child_tree(&mut child);
                    break None;
                }
            }
        };

        if let Some(h) = stdin_handle {
            let _ = h.join();
        }
        let (out_bytes, out_exceeded) = out_handle.join().unwrap_or_default();
        let (err_bytes, err_exceeded) = err_handle.join().unwrap_or_default();

        if timed_out {
            return fail("timeout", "", "", None, None);
        }
        if out_exceeded || err_exceeded {
            return fail("output", "", "", None, None);
        }

        let out_str = norm(&String::from_utf8_lossy(&out_bytes));
        let err_str = norm(&String::from_utf8_lossy(&err_bytes));
        let code = exit_status.and_then(|s| s.code()).unwrap_or(-1);

        if !step.expect.exit.matches(code) {
            return fail("exit", &out_str, &err_str, Some(code), None);
        }
        if let Some(ref m) = step.expect.stdout
            && !matcher_holds(m, &out_str)
        {
            return fail("stdout", &out_str, &err_str, Some(code), None);
        }
        if let Some(ref m) = step.expect.stderr
            && !matcher_holds(m, &err_str)
        {
            return fail("stderr", &out_str, &err_str, Some(code), None);
        }

        // BTreeMap guarantees sorted path order!
        for (rel, expected_opt) in &step.expect.files {
            let full = join_rel(cwd, rel);
            let reason_key = format!("file:{rel}");
            match expected_opt {
                None => {
                    if full.exists() {
                        return fail(
                            &reason_key,
                            &out_str,
                            &err_str,
                            Some(code),
                            Some("(the file exists)"),
                        );
                    }
                }
                Some(m) => {
                    if !full.is_file() {
                        return fail(&reason_key, &out_str, &err_str, Some(code), None);
                    }
                    let Ok(raw) = std::fs::read(&full) else {
                        return fail(&reason_key, &out_str, &err_str, Some(code), None);
                    };
                    let text = norm(&String::from_utf8_lossy(&raw));
                    if !matcher_holds(m, &text) {
                        return fail(&reason_key, &out_str, &err_str, Some(code), Some(&text));
                    }
                }
            }
        }
    }

    CaseOutcome {
        id: case.id.clone(),
        criterion: case.criterion.clone(),
        sealed: case.sealed,
        passed: true,
        failed_step: None,
        reason: None,
        explanation: None,
        actual: None,
    }
}

pub fn run_selected(
    doc: &UatDoc,
    program: &Path,
    set: SetFilter,
    only: Option<&[String]>,
) -> Result<UatRunReport, String> {
    let chosen: Vec<&UatCase> = doc
        .cases
        .iter()
        .filter(|c| {
            let set_ok = match set {
                SetFilter::All => true,
                SetFilter::Visible => !c.sealed,
                SetFilter::Sealed => c.sealed,
            };
            let crit_ok = only.is_none_or(|list| list.iter().any(|x| x == &c.criterion));
            set_ok && crit_ok
        })
        .collect();

    if chosen.is_empty() {
        return Err("no case selected".into());
    }

    let abs_prog = if program.is_absolute() {
        program.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(program))
            .unwrap_or_else(|_| program.to_path_buf())
    };

    let mut cases = Vec::with_capacity(chosen.len());
    for c in chosen {
        cases.push(run_case(c, &abs_prog));
    }
    let failed = cases.iter().filter(|r| !r.passed).count();
    let passed = cases.len() - failed;
    Ok(UatRunReport {
        format: RESULT_FORMAT_ID.into(),
        cases,
        summary: RunSummary { passed, failed },
    })
}

pub fn format_json(report: &UatRunReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into())
}

/// Returns `(stdout, stderr)` for `--quiet` mode.
pub fn format_quiet(doc: &UatDoc, report: &UatRunReport) -> (String, String) {
    let mut out_lines = Vec::new();
    for crit in &doc.criteria {
        let mine: Vec<&CaseOutcome> = report
            .cases
            .iter()
            .filter(|r| r.criterion == crit.id)
            .collect();
        if !mine.is_empty() {
            let ok = mine.iter().filter(|r| r.passed).count();
            out_lines.push(format!("{}: {ok}/{}", crit.id, mine.len()));
        }
    }
    let stdout = if out_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", out_lines.join("\n"))
    };
    let stderr = format!(
        "TAKT_METRIC passed={} total={}\n",
        report.summary.passed,
        report.cases.len()
    );
    (stdout, stderr)
}

pub fn format_human(report: &UatRunReport) -> String {
    let mut out = String::new();
    for c in &report.cases {
        let st = if c.passed { "ok" } else { "FAILED" };
        out.push_str(&format!("test {} ... {st}\n", c.id));
    }
    if report.summary.failed > 0 {
        out.push_str("\nfailures:\n");
        for c in &report.cases {
            if !c.passed {
                let detail = c.explanation.as_deref().unwrap_or("");
                out.push_str(&format!("\n---- {} stdout ----\n{detail}\n", c.id));
            }
        }
    }
    let overall = if report.summary.failed > 0 {
        "FAILED"
    } else {
        "ok"
    };
    out.push_str(&format!(
        "\ntest result: {overall}. {} passed; {} failed\n",
        report.summary.passed, report.summary.failed
    ));
    out
}

/// Formats one CLI argument as a person would type it in a shell.
pub fn format_cli_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".into();
    }
    let needs_quote = arg.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '\\' | '$' | '`' | '|' | '&' | ';' | '<' | '>'
            )
    });
    if !needs_quote {
        arg.to_string()
    } else {
        let escaped = arg
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t");
        format!("\"{escaped}\"")
    }
}

fn format_inline_text(raw: &str) -> String {
    let n = norm(raw);
    let body = n.strip_suffix('\n').unwrap_or(&n);
    let escaped = body
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    if escaped.chars().count() > 160 {
        let short: String = escaped.chars().take(157).collect();
        format!("\"{short}...\"")
    } else {
        format!("\"{escaped}\"")
    }
}

fn format_matcher_plain(label: &str, m: &TextMatcher) -> String {
    let mut clauses = Vec::new();
    if let Some(ref eq) = m.equals {
        if eq.is_empty() {
            clauses.push(format!("{label} is empty"));
        } else {
            clauses.push(format!("{label} is {}", format_inline_text(eq)));
        }
    }
    if let Some(ref eqt) = m.equals_trimmed {
        if eqt.trim().is_empty() {
            clauses.push(format!("{label} is empty (trimmed)"));
        } else {
            clauses.push(format!("{label} is {} (trimmed)", format_inline_text(eqt)));
        }
    }
    if let Some(ref subs) = m.contains {
        let items: Vec<String> = subs.iter().map(|s| format_inline_text(s)).collect();
        clauses.push(format!("{label} contains {}", items.join(", ")));
    }
    if let Some(ref subs) = m.not_contains {
        let items: Vec<String> = subs.iter().map(|s| format_inline_text(s)).collect();
        clauses.push(format!("{label} does not contain {}", items.join(", ")));
    }
    if let Some(ref pat) = m.matches {
        clauses.push(format!("{label} matches /{pat}/"));
    }
    clauses.join(" and ")
}

/// Formats what a step's `expect` clause asks for, in plain words with no JSON syntax (SPEC-3 §2).
pub fn format_step_expected_plain(step: &UatStep) -> String {
    let mut expects = vec![match &step.expect.exit {
        ExitSpec::Code(c) => format!("exits {c}"),
        ExitSpec::NonZero(_) => "exits nonzero".into(),
    }];
    if let Some(ref m) = step.expect.stdout {
        expects.push(format_matcher_plain("stdout", m));
    }
    if let Some(ref m) = step.expect.stderr {
        expects.push(format_matcher_plain("stderr", m));
    }
    for (rel, opt) in &step.expect.files {
        match opt {
            None => expects.push(format!("file {rel} does not exist")),
            Some(m) => expects.push(format_matcher_plain(&format!("file {rel}"), m)),
        }
    }
    expects.join(", ")
}

/// Formats what a program actually gave at a failed step, in plain words with no JSON syntax (SPEC-3 §2).
pub fn format_step_actual_plain(step: &UatStep, actual: Option<&StepActual>) -> String {
    let Some(act) = actual else {
        return "did not run (program failed to build)".into();
    };
    if act.timed_out {
        return format!("timed out after {} s", step.timeout_s);
    }
    if act.output_exceeded {
        return format!("exceeded {OUTPUT_LIMIT} bytes of output");
    }
    let mut parts = vec![match act.exit {
        Some(c) => format!("exits {c}"),
        None => "exits none".into(),
    }];
    if step.expect.stdout.is_some()
        || (!act.stdout.is_empty() && step.expect.stderr.is_none() && step.expect.files.is_empty())
    {
        if act.stdout.is_empty() {
            parts.push("stdout is empty".into());
        } else {
            parts.push(format!("stdout is {}", format_inline_text(&act.stdout)));
        }
    }
    if step.expect.stderr.is_some() || !act.stderr.is_empty() {
        if act.stderr.is_empty() {
            parts.push("stderr is empty".into());
        } else {
            parts.push(format!("stderr is {}", format_inline_text(&act.stderr)));
        }
    }
    for rel in step.expect.files.keys() {
        let got = act.files.get(rel).and_then(|o| o.as_deref()).or_else(|| {
            if act.file_path.as_deref() == Some(rel.as_str()) {
                act.file_content.as_deref()
            } else {
                None
            }
        });
        match got {
            None => parts.push(format!("file {rel} does not exist")),
            Some("") => parts.push(format!("file {rel} is empty")),
            Some(txt) => parts.push(format!("file {rel} is {}", format_inline_text(txt))),
        }
    }
    parts.join(", ")
}

/// Formats one acceptance case as a single plain-English line with no JSON syntax (SPEC-2 §3).
pub fn format_case_sentence(program: &str, case: &UatCase) -> String {
    let mut prefix = format!("{}: ", case.id);
    if !case.files.is_empty() {
        let files_desc: Vec<String> = case
            .files
            .iter()
            .map(|(p, text)| format!("{p} ({})", format_inline_text(text)))
            .collect();
        if files_desc.len() == 1 {
            prefix.push_str(&format!("with file {}: ", files_desc[0]));
        } else {
            prefix.push_str(&format!("with files {}: ", files_desc.join(", ")));
        }
    }

    let step_strs: Vec<String> = case
        .steps
        .iter()
        .map(|step| {
            let mut s = if step.args.is_empty() {
                format!("run {program}")
            } else {
                let args: Vec<String> = step.args.iter().map(|a| format_cli_arg(a)).collect();
                format!("run {program} {}", args.join(" "))
            };
            if !step.stdin.is_empty() {
                s.push_str(&format!(" with input {}", format_inline_text(&step.stdin)));
            }
            let mut expects = vec![match &step.expect.exit {
                ExitSpec::Code(c) => format!("exits {c}"),
                ExitSpec::NonZero(_) => "exits nonzero".into(),
            }];
            if let Some(ref m) = step.expect.stdout {
                expects.push(format_matcher_plain("stdout", m));
            }
            if let Some(ref m) = step.expect.stderr {
                expects.push(format_matcher_plain("stderr", m));
            }
            for (rel, opt) in &step.expect.files {
                match opt {
                    None => expects.push(format!("file {rel} does not exist")),
                    Some(m) => expects.push(format_matcher_plain(&format!("file {rel}"), m)),
                }
            }
            format!("{s} -> {}", expects.join(", "))
        })
        .collect();

    format!("{prefix}{}", step_strs.join("; then "))
}

/// Formats selected cases in `doc` as one plain-English line per case (`takt uat show`).
pub fn format_show(doc: &UatDoc, set: SetFilter) -> String {
    let mut lines = Vec::new();
    for c in &doc.cases {
        let keep = match set {
            SetFilter::All => true,
            SetFilter::Visible => !c.sealed,
            SetFilter::Sealed => c.sealed,
        };
        if keep {
            lines.push(format_case_sentence(&doc.program, c));
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

/// Extracts up to `max_count` directly runnable `try:` commands from visible cases
/// that expect exit code 0 and need neither stdin nor initial files (SPEC-2 §3).
pub fn extract_try_commands(doc: &UatDoc, max_count: usize) -> Vec<String> {
    let mut out = Vec::new();
    for c in &doc.cases {
        if out.len() >= max_count {
            break;
        }
        if c.sealed || !c.files.is_empty() || c.steps.len() != 1 {
            continue;
        }
        let step = &c.steps[0];
        if step.expect.exit != ExitSpec::Code(0) || !step.stdin.is_empty() {
            continue;
        }
        let cmd = if step.args.is_empty() {
            doc.program.clone()
        } else {
            let args: Vec<String> = step.args.iter().map(|a| format_cli_arg(a)).collect();
            format!("{} {}", doc.program, args.join(" "))
        };
        if !out.contains(&cmd) {
            out.push(cmd);
        }
    }
    out
}

/// Builds the Cargo package in `dir` and returns the path to its binary executable.
/// On failure, returns the compiler's diagnostic output so the caller can print it even with `--quiet`.
pub fn build_cargo_binary(
    dir: &Path,
    preferred_program: Option<&str>,
    cargo_target_dir: Option<&Path>,
    release: bool,
) -> Result<PathBuf, CargoBuildError> {
    let mut cargo_args = vec![
        "build".to_string(),
        "--message-format=json-render-diagnostics".to_string(),
    ];
    if release {
        cargo_args.push("--release".to_string());
    }
    let effective_target = cargo_target_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.join("target"));
    let safe_target =
        takt_sandbox::validate_safe_extra_write_dir(dir, &effective_target).map_err(|e| {
            CargoBuildError {
                message: format!("error: unsafe cargo target directory: {e}"),
            }
        })?;

    let mut cmd = takt_sandbox::build_sandboxed_program_command(
        Path::new("cargo"),
        &cargo_args,
        dir,
        Some(&safe_target),
        &[],
        false,
    )
    .map_err(|e| CargoBuildError {
        message: format!("error: sandbox refused cargo build: {e}"),
    })?;
    cmd.env("CARGO_TERM_COLOR", "never")
        .env("NO_COLOR", "1")
        .env("CARGO_TARGET_DIR", &safe_target)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = cmd.output().map_err(|e| CargoBuildError {
        message: format!("error: could not start cargo: {e}"),
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let msg = if stderr.trim().is_empty() {
            String::from_utf8_lossy(&output.stdout).to_string()
        } else {
            stderr
        };
        return Err(CargoBuildError { message: msg });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut matched: Option<PathBuf> = None;
    let mut last_bin: Option<PathBuf> = None;
    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if val.get("reason").and_then(Value::as_str) != Some("compiler-artifact") {
            continue;
        }
        let Some(exe) = val.get("executable").and_then(Value::as_str) else {
            continue;
        };
        let is_bin = val
            .pointer("/target/kind")
            .and_then(Value::as_array)
            .is_some_and(|kinds| kinds.iter().any(|k| k.as_str() == Some("bin")));
        if !is_bin {
            continue;
        }
        let path = PathBuf::from(exe);
        let name = val.pointer("/target/name").and_then(Value::as_str);
        if preferred_program.is_some() && name == preferred_program {
            matched = Some(path.clone());
        }
        last_bin = Some(path);
    }

    matched.or(last_bin).ok_or_else(|| CargoBuildError {
        message: "error: cargo build produced no binary executable".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trimmed_matches_reference_semantics() {
        assert_eq!(trimmed("  two   words  \n\n"), "  two   words");
        assert_eq!(trimmed("\n\n  a  \r\n  b  \n\n"), "  a\n  b");
        assert_eq!(trimmed("\n   \n"), "");
    }

    #[test]
    fn safe_path_rejects_escapes_and_drives() {
        assert!(safe_path("in/data.txt"));
        assert!(safe_path("out.txt"));
        assert!(!safe_path(""));
        assert!(!safe_path("/etc/passwd"));
        assert!(!safe_path("../x.txt"));
        assert!(!safe_path("a/../b"));
        assert!(!safe_path("a\\b.txt"));
        assert!(!safe_path("C:a.txt"));
    }

    #[test]
    fn rejects_lookaround_and_backreferences() {
        let doc = serde_json::json!({
            "format": "takt-uat/1",
            "program": "p",
            "criteria": [{"id": "AC-1", "text": "t"}],
            "cases": [{
                "id": "c1", "criterion": "AC-1", "sealed": false,
                "steps": [{"args": [], "expect": {"exit": 0, "stdout": {"matches": "a(?=b)"}}}]
            }]
        });
        assert!(!validate_value(&doc, true).is_empty());

        let doc2 = serde_json::json!({
            "format": "takt-uat/1",
            "program": "p",
            "criteria": [{"id": "AC-1", "text": "t"}],
            "cases": [{
                "id": "c1", "criterion": "AC-1", "sealed": false,
                "steps": [{"args": [], "expect": {"exit": 0, "stdout": {"matches": "(a)\\1"}}}]
            }]
        });
        assert!(!validate_value(&doc2, true).is_empty());
    }

    #[test]
    fn format_show_and_try_commands_are_plain_sentences() {
        let raw = r#"{
            "format": "takt-uat/1",
            "program": "greet",
            "criteria": [{"id": "AC-1", "text": "greets"}, {"id": "AC-2", "text": "usage"}],
            "cases": [
                {"id": "AC-1.v1", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["Ana"], "expect": {"exit": 0, "stdout": {"equals": "Hello, Ana!\n"}}}]},
                {"id": "AC-2.v1", "criterion": "AC-2", "sealed": false, "steps": [{"args": [], "expect": {"exit": 2, "stderr": {"contains": ["usage"]}}}]},
                {"id": "AC-1.s1", "criterion": "AC-1", "sealed": true, "files": {"in.txt": "hi\n"}, "steps": [{"args": ["in.txt"], "stdin": "ok", "expect": {"exit": 0, "files": {"out.txt": null}}}]}
            ]
        }"#;
        let doc = parse_and_validate(raw, true).unwrap();
        let shown = format_show(&doc, SetFilter::All);
        assert!(shown.contains("AC-1.v1"));
        assert!(shown.contains("greet Ana"));
        assert!(shown.contains("Hello, Ana!"));
        assert!(shown.contains("AC-2.v1"));
        assert!(shown.contains("usage"));
        assert!(shown.contains("file out.txt does not exist"));
        assert!(!shown.contains('{'));
        assert!(!shown.contains("\"equals\""));
        assert!(!shown.contains("\"steps\""));

        let vis_only = format_show(&doc, SetFilter::Visible);
        assert!(vis_only.contains("AC-1.v1"));
        assert!(!vis_only.contains("AC-1.s1"));

        let tries = extract_try_commands(&doc, 3);
        assert_eq!(tries, vec!["greet Ana".to_string()]);
    }
}
