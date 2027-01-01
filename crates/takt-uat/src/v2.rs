//! Multi-target acceptance-test format `takt-uat/2`: HTTP/service workflows,
//! persistence-across-restart verification, arbitrary command oracles, and
//! HTTP hostile-input probing (TAKT v2 Phase 1).
//!
//! Zero external runtime dependencies beyond `std`, `serde`, `serde_json`,
//! `regex`, and `tempfile` — loopback HTTP/1.1 runs directly over
//! `std::net::TcpStream` so `takt uat` stays synchronous, fast, immune to
//! proxy env variables, and capable of sending arbitrary malformed/non-UTF-8
//! payloads during hostile probing.

use crate::browser::{BrowserActionV2, CdpSession, resolve_browser_url};
use crate::{
    CaseOutcome, ExitSpec, OUTPUT_LIMIT, PROBE_BUDGET_SECS, PROBE_CALL_TIMEOUT_SECS,
    PROBE_ENOUGH_DIED, PROBE_FORMAT_ID, ProbeDiedCall, ProbeReport, RESULT_FORMAT_ID, RunSummary,
    SHOWN_CHARS, SetFilter, TextMatcher, UatCriterion, UatRunReport, join_rel, matcher_holds, norm,
    read_capped, safe_path, valid_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use takt_sandbox::SupervisedProcess;

pub const FORMAT_V2_ID: &str = "takt-uat/2";
const HTTP_BODY_CAP: usize = 2 * 1024 * 1024;
const PROBE_SAID_CAP: usize = 300;

/// Detects whether a JSON UAT file declares `"format": "takt-uat/2"` or `"takt-uat/1"`.
pub fn detect_format(path: &Path) -> Result<String, Vec<String>> {
    let raw = std::fs::read_to_string(path).map_err(|e| vec![format!("cannot read file: {e}")])?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| vec![format!("not valid JSON: {e}")])?;
    match val.get("format").and_then(Value::as_str) {
        Some(f) => Ok(f.to_string()),
        None => Err(vec!["format must be takt-uat/1 or takt-uat/2".into()]),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UatDocV2 {
    pub format: String,
    pub project: String,
    pub target: TargetV2,
    pub criteria: Vec<UatCriterion>,
    pub cases: Vec<UatCaseV2>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetV2 {
    /// `"http"`, `"command"`, or `"browser"`.
    pub kind: String,
    /// Required for `"http"` (and optional for `"browser"` when `base_url` is set):
    /// command + args to launch the service. Supports `${PORT}` and `${WORKDIR}` substitution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub start_cmd: Vec<String>,
    /// Optional base URL for `"browser"` targets without `start_cmd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Health endpoint polled until HTTP 2xx before running steps (default `"/health"`).
    #[serde(default = "default_health_path")]
    pub health_path: String,
    /// Seconds to wait for the server to pass its health check (default `15`).
    #[serde(default = "default_ready_timeout_s")]
    pub ready_timeout_s: u64,
    /// Extra environment variables injected into spawned commands/servers.
    /// Values support `${PORT}` and `${WORKDIR}` substitution.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

fn default_health_path() -> String {
    "/health".to_string()
}

fn default_ready_timeout_s() -> u64 {
    15
}

fn default_step_timeout_s() -> u64 {
    15
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UatCaseV2 {
    pub id: String,
    pub criterion: String,
    pub sealed: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, String>,
    pub steps: Vec<UatStepV2>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UatStepV2 {
    /// For `target.kind == "http"` or `"browser"`: send an HTTP request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpRequestV2>,
    /// For `target.kind == "browser"`: execute a real headless browser action over CDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<BrowserActionV2>,
    /// For `target.kind == "http"` or `"browser"`: stop and restart the managed server in the same
    /// workdir to verify state persistence across restarts.
    #[serde(default, skip_serializing_if = "is_false")]
    pub restart: bool,
    /// For `target.kind == "command"` (or auxiliary step): execute an arbitrary command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stdin: String,
    #[serde(default = "default_step_timeout_s")]
    pub timeout_s: u64,
    /// Extract values from an HTTP response into variables (`{{name}}`) for later steps.
    /// Sources: JSON path (`$.id`, `$.items[0].key`) or response header (`header:x-token`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extract: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<StepExpectV2>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRequestV2 {
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StepExpectV2 {
    /// Expected HTTP status: exact integer (`200`), list (`[200, 201]`), or class (`"2xx"`, `"4xx"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_equals: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_contains: Option<Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub json_paths: BTreeMap<String, JsonPathMatcher>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<TextMatcher>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, TextMatcher>,
    /// Command-step expectations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<ExitSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<TextMatcher>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<TextMatcher>,
    /// Workspace file expectations after the step completes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, Option<TextMatcher>>,
    /// Browser DOM & runtime audit expectations (for `browser` steps).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_not_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector_visible: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub selector_count: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_contains: Option<String>,
    /// When false (default), any `console.error`, uncaught JS `pageerror`, or HTTP 5xx fails the step.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_console_errors: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StatusSpec {
    Exact(u16),
    OneOf(Vec<u16>),
    Class(String),
}

impl StatusSpec {
    pub fn matches(&self, got: u16) -> bool {
        match self {
            Self::Exact(code) => got == *code,
            Self::OneOf(codes) => codes.contains(&got),
            Self::Class(cls) => match cls.to_ascii_lowercase().as_str() {
                "2xx" => (200..300).contains(&got),
                "3xx" => (300..400).contains(&got),
                "4xx" => (400..500).contains(&got),
                "5xx" => (500..600).contains(&got),
                "non-5xx" => got < 500,
                _ => false,
            },
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Exact(c) => (100..600).contains(c),
            Self::OneOf(v) => !v.is_empty() && v.iter().all(|c| (100..600).contains(c)),
            Self::Class(s) => matches!(
                s.to_ascii_lowercase().as_str(),
                "2xx" | "3xx" | "4xx" | "5xx" | "non-5xx"
            ),
        }
    }

    pub fn display_str(&self) -> String {
        match self {
            Self::Exact(c) => c.to_string(),
            Self::OneOf(v) => format!("{v:?}"),
            Self::Class(s) => s.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JsonPathMatcher {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exists: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_empty: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub len: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_len: Option<usize>,
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

pub fn load_and_validate_v2(path: &Path, lenient: bool) -> Result<UatDocV2, Vec<String>> {
    let raw = std::fs::read_to_string(path).map_err(|e| vec![format!("cannot read file: {e}")])?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| vec![format!("not valid JSON: {e}")])?;
    let probs = validate_v2_value(&val, lenient);
    if !probs.is_empty() {
        return Err(probs);
    }
    serde_json::from_value::<UatDocV2>(val).map_err(|e| vec![format!("schema decode error: {e}")])
}

pub fn validate_v2_value(doc: &Value, lenient: bool) -> Vec<String> {
    let mut out = Vec::new();
    let Some(obj) = doc.as_object() else {
        return vec!["format must be takt-uat/2".into()];
    };
    if obj.get("format").and_then(Value::as_str) != Some(FORMAT_V2_ID) {
        return vec!["format must be takt-uat/2".into()];
    }
    if obj
        .get("project")
        .and_then(Value::as_str)
        .is_none_or(|s| s.trim().is_empty())
    {
        out.push("project is missing".into());
    }

    let parsed: UatDocV2 = match serde_json::from_value(doc.clone()) {
        Ok(d) => d,
        Err(e) => {
            out.push(format!("invalid takt-uat/2 structure: {e}"));
            return out;
        }
    };

    // Target validation
    match parsed.target.kind.as_str() {
        "http" => {
            if parsed.target.start_cmd.is_empty() || parsed.target.start_cmd[0].trim().is_empty() {
                out.push("target.start_cmd must be non-empty for http target".into());
            }
            if !parsed.target.health_path.starts_with('/') {
                out.push("target.health_path must start with '/'".into());
            }
            if parsed.target.ready_timeout_s == 0 || parsed.target.ready_timeout_s > 120 {
                out.push("target.ready_timeout_s must be in 1..=120".into());
            }
        }
        "browser" => {
            if parsed.target.start_cmd.is_empty() && parsed.target.base_url.is_none() {
                out.push(
                    "browser target requires either target.start_cmd or target.base_url".into(),
                );
            }
            if !parsed.target.start_cmd.is_empty() && parsed.target.start_cmd[0].trim().is_empty() {
                out.push("target.start_cmd[0] cannot be empty".into());
            }
            if !parsed.target.health_path.starts_with('/') {
                out.push("target.health_path must start with '/'".into());
            }
            if parsed.target.ready_timeout_s == 0 || parsed.target.ready_timeout_s > 120 {
                out.push("target.ready_timeout_s must be in 1..=120".into());
            }
        }
        "command" => {}
        other => {
            out.push(format!(
                "target.kind `{other}` is unsupported (use `http`, `browser`, or `command`)"
            ));
        }
    }

    // Criteria validation
    if parsed.criteria.is_empty() {
        out.push("criteria: at least one criterion is required".into());
    }
    let mut crit_ids = HashSet::new();
    for c in &parsed.criteria {
        if !valid_id(&c.id) || c.text.trim().is_empty() || !crit_ids.insert(c.id.as_str()) {
            out.push(format!(
                "criterion `{}` must have unique valid id and text",
                c.id
            ));
        }
    }

    // Cases validation
    let mut seen_case_ids = HashSet::new();
    let mut vis_count: BTreeMap<&str, usize> = BTreeMap::new();
    let mut seal_count: BTreeMap<&str, usize> = BTreeMap::new();

    for case in &parsed.cases {
        if !valid_id(&case.id) {
            out.push(format!("case `{}` has invalid id", case.id));
        }
        if !seen_case_ids.insert(case.id.as_str()) {
            out.push(format!("duplicate case id `{}`", case.id));
        }
        if !crit_ids.contains(case.criterion.as_str()) {
            out.push(format!(
                "{}: unknown criterion `{}`",
                case.id, case.criterion
            ));
        } else if case.sealed {
            *seal_count.entry(case.criterion.as_str()).or_insert(0) += 1;
        } else {
            *vis_count.entry(case.criterion.as_str()).or_insert(0) += 1;
        }

        for rel in case.files.keys() {
            if !safe_path(rel) {
                out.push(format!("{}: unsafe file path `{rel}`", case.id));
            }
        }
        if case.steps.is_empty() {
            out.push(format!("{}: at least one step is required", case.id));
        }

        for (i, step) in case.steps.iter().enumerate() {
            let snum = i + 1;
            let actions = usize::from(step.http.is_some())
                + usize::from(step.browser.is_some())
                + usize::from(step.restart)
                + usize::from(step.cmd.is_some());
            if actions != 1 {
                out.push(format!(
                    "{} step {snum}: specify exactly one of `http`, `browser`, `restart: true`, or `cmd`",
                    case.id
                ));
            }
            if step.timeout_s == 0 || step.timeout_s > 120 {
                out.push(format!(
                    "{} step {snum}: timeout_s must be in 1..=120",
                    case.id
                ));
            }
            if let Some(ref br) = step.browser {
                if parsed.target.kind != "browser" {
                    out.push(format!(
                        "{} step {snum}: `browser` step requires target.kind == \"browser\"",
                        case.id
                    ));
                }
                if br.action_count() != 1 {
                    out.push(format!(
                        "{} step {snum}: browser action must specify exactly one of goto/fill/select/click/press/reload/wait_for/eval",
                        case.id
                    ));
                }
            }
            if let Some(ref req) = step.http {
                if parsed.target.kind != "http" && parsed.target.kind != "browser" {
                    out.push(format!(
                        "{} step {snum}: `http` step requires target.kind == \"http\" or \"browser\"",
                        case.id
                    ));
                }
                let m = req.method.to_ascii_uppercase();
                if !matches!(
                    m.as_str(),
                    "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
                ) {
                    out.push(format!(
                        "{} step {snum}: unsupported HTTP method `{}`",
                        case.id, req.method
                    ));
                }
                if !req.path.starts_with('/') {
                    out.push(format!(
                        "{} step {snum}: http.path must start with '/'",
                        case.id
                    ));
                }
                if req.json.is_some() && req.body.is_some() {
                    out.push(format!(
                        "{} step {snum}: specify either http.json or http.body, not both",
                        case.id
                    ));
                }
            }
            if step.restart && parsed.target.kind != "http" && parsed.target.kind != "browser" {
                out.push(format!(
                    "{} step {snum}: `restart` requires target.kind == \"http\" or \"browser\"",
                    case.id
                ));
            }
            if let Some(ref cmd) = step.cmd
                && (cmd.is_empty() || cmd[0].trim().is_empty())
            {
                out.push(format!("{} step {snum}: cmd must be non-empty", case.id));
            }
            for (var, src) in &step.extract {
                if var.trim().is_empty() {
                    out.push(format!(
                        "{} step {snum}: empty extract variable name",
                        case.id
                    ));
                }
                if !src.starts_with("$.") && !src.starts_with("header:") {
                    out.push(format!(
                        "{} step {snum}: extract source `{src}` must start with `$.` or `header:`",
                        case.id
                    ));
                }
            }
            if let Some(ref exp) = step.expect {
                if let Some(ref st) = exp.status
                    && !st.is_valid()
                {
                    out.push(format!(
                        "{} step {snum}: invalid expect.status `{}`",
                        case.id,
                        st.display_str()
                    ));
                }
                for path_key in exp.json_paths.keys() {
                    if !path_key.starts_with("$.") && path_key != "$" {
                        out.push(format!(
                            "{} step {snum}: json_paths key `{path_key}` must start with `$`",
                            case.id
                        ));
                    }
                }
                for rel in exp.files.keys() {
                    if !safe_path(rel) {
                        out.push(format!(
                            "{} step {snum}: unsafe expect.files path `{rel}`",
                            case.id
                        ));
                    }
                }
            }
        }
    }

    // Catch common schema slip where `$` or `$.*` assertions are placed directly under `expect`
    // instead of `expect.json_paths` (which serde would otherwise silently ignore).
    if let Some(raw_cases) = doc.get("cases").and_then(|v| v.as_array()) {
        for rc in raw_cases {
            let cid = rc.get("id").and_then(|v| v.as_str()).unwrap_or("case");
            if let Some(steps) = rc.get("steps").and_then(|v| v.as_array()) {
                for (idx, st) in steps.iter().enumerate() {
                    if let Some(exp_obj) = st.get("expect").and_then(|v| v.as_object()) {
                        for k in exp_obj.keys() {
                            if k == "$" || k.starts_with("$.") {
                                out.push(format!(
                                    "{cid} step {}: put JSON path `{k}` inside `expect.json_paths`, not directly under `expect`",
                                    idx + 1
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    if !lenient {
        for c in &parsed.criteria {
            let v = vis_count.get(c.id.as_str()).copied().unwrap_or(0);
            let s = seal_count.get(c.id.as_str()).copied().unwrap_or(0);
            if v < 1 || s < 2 {
                out.push(format!(
                    "{}: need at least 1 visible and 2 sealed cases (found {v} visible, {s} sealed)",
                    c.id
                ));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Variable interpolation & JSON path resolution
// ---------------------------------------------------------------------------

fn interpolate_str(s: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = s.to_string();
    for (k, v) in vars {
        let pat_curly = format!("{{{{{k}}}}}");
        if out.contains(&pat_curly) {
            out = out.replace(&pat_curly, v);
        }
        let pat_dollar = format!("${{{k}}}");
        if out.contains(&pat_dollar) {
            out = out.replace(&pat_dollar, v);
        }
    }
    out
}

fn interpolate_value(
    val: &Value,
    vars: &BTreeMap<String, String>,
    var_json: &BTreeMap<String, Value>,
) -> Value {
    match val {
        Value::String(s) => {
            for (k, jv) in var_json {
                if s == &format!("{{{{{k}}}}}") || s == &format!("${{{k}}}") {
                    return jv.clone();
                }
            }
            Value::String(interpolate_str(s, vars))
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| interpolate_value(v, vars, var_json))
                .collect(),
        ),
        Value::Object(map) => {
            let mut m = Map::new();
            for (k, v) in map {
                m.insert(
                    interpolate_str(k, vars),
                    interpolate_value(v, vars, var_json),
                );
            }
            Value::Object(m)
        }
        other => other.clone(),
    }
}

/// Resolves simple JSON paths like `$`, `$.id`, `$.data.items[0].title`, or `$.items.length`.
pub fn resolve_json_path(root: &Value, path: &str) -> Option<Value> {
    if path == "$" {
        return Some(root.clone());
    }
    let rest = path.strip_prefix("$.")?;
    let mut cur = root;
    let segments: Vec<&str> = rest.split('.').collect();
    for (idx, seg) in segments.iter().enumerate() {
        // Support trailing `.length` on arrays/strings/objects
        if *seg == "length" && idx + 1 == segments.len() {
            match cur {
                Value::Array(a) => return Some(Value::from(a.len() as u64)),
                Value::String(s) => return Some(Value::from(s.chars().count() as u64)),
                Value::Object(o) => return Some(Value::from(o.len() as u64)),
                _ => {}
            }
        }
        // Parse optional bracket indices: `items[0][1]` or `[0]`
        let mut remain = *seg;
        if let Some(bracket_pos) = remain.find('[') {
            let key = &remain[..bracket_pos];
            if !key.is_empty() {
                cur = cur.get(key)?;
            }
            remain = &remain[bracket_pos..];
            while let Some(after_open) = remain.strip_prefix('[') {
                let close = after_open.find(']')?;
                let index: usize = after_open[..close].parse().ok()?;
                cur = cur.as_array()?.get(index)?;
                remain = &after_open[close + 1..];
            }
            if !remain.is_empty() {
                return None;
            }
        } else {
            cur = cur.get(remain)?;
        }
    }
    Some(cur.clone())
}

fn value_to_var_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Recursive structural subset check: every key in `needle` exists in `haystack`
/// and matches recursively; every element in a `needle` array matches at least
/// one element in the `haystack` array.
pub fn json_contains(haystack: &Value, needle: &Value) -> bool {
    match (haystack, needle) {
        (Value::Object(h), Value::Object(n)) => n
            .iter()
            .all(|(k, nv)| h.get(k).is_some_and(|hv| json_contains(hv, nv))),
        (Value::Array(h), Value::Array(n)) => {
            n.iter().all(|nv| h.iter().any(|hv| json_contains(hv, nv)))
        }
        _ => haystack == needle,
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency loopback HTTP/1.1 client (no proxy interference!)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct HttpResponseRaw {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub(crate) enum HttpError {
    Timeout,
    Connection(String),
    Malformed(String),
}

pub(crate) fn http_roundtrip_raw(
    port: u16,
    method: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponseRaw, HttpError> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| HttpError::Connection(e.to_string()))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut req = Vec::with_capacity(256 + body.len());
    let _ = write!(req, "{method} {path} HTTP/1.1\r\n");
    let mut has_host = false;
    let mut has_conn = false;
    let mut has_cl = false;
    for (k, v) in headers {
        let lk = k.to_ascii_lowercase();
        if lk == "host" {
            has_host = true;
        } else if lk == "connection" {
            has_conn = true;
        } else if lk == "content-length" {
            has_cl = true;
        }
        let _ = write!(req, "{k}: {v}\r\n");
    }
    if !has_host {
        let _ = write!(req, "Host: 127.0.0.1:{port}\r\n");
    }
    if !has_conn {
        let _ = write!(req, "Connection: close\r\n");
    }
    if !has_cl && (!body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH")) {
        let _ = write!(req, "Content-Length: {}\r\n", body.len());
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(body);

    stream.write_all(&req).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock {
            HttpError::Timeout
        } else {
            HttpError::Connection(e.to_string())
        }
    })?;
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    match reader.read_line(&mut status_line) {
        Ok(0) => {
            return Err(HttpError::Connection(
                "server closed connection without response".into(),
            ));
        }
        Ok(_) => {}
        Err(e)
            if e.kind() == std::io::ErrorKind::TimedOut
                || e.kind() == std::io::ErrorKind::WouldBlock =>
        {
            return Err(HttpError::Timeout);
        }
        Err(e) => return Err(HttpError::Connection(e.to_string())),
    }

    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            HttpError::Malformed(format!("bad HTTP status line: {}", status_line.trim()))
        })?;

    let mut resp_headers = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;

    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let lk = k.trim().to_ascii_lowercase();
                    let val = v.trim().to_string();
                    if lk == "content-length" {
                        content_length = val.parse::<usize>().ok();
                    } else if lk == "transfer-encoding"
                        && val.to_ascii_lowercase().contains("chunked")
                    {
                        chunked = true;
                    }
                    resp_headers.insert(lk, val);
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                return Err(HttpError::Timeout);
            }
            Err(e) => return Err(HttpError::Connection(e.to_string())),
        }
    }

    let mut resp_body = Vec::new();
    if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        // No response body
    } else if chunked {
        loop {
            let mut sz_line = String::new();
            match reader.read_line(&mut sz_line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    return Err(HttpError::Timeout);
                }
                Err(e) => return Err(HttpError::Connection(e.to_string())),
            }
            let hex = sz_line.trim().split(';').next().unwrap_or("").trim();
            let Ok(chunk_len) = usize::from_str_radix(hex, 16) else {
                break;
            };
            if chunk_len == 0 {
                break;
            }
            let take = chunk_len.min(HTTP_BODY_CAP.saturating_sub(resp_body.len()));
            let mut buf = vec![0u8; chunk_len];
            if let Err(e) = reader.read_exact(&mut buf) {
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                {
                    return Err(HttpError::Timeout);
                }
                return Err(HttpError::Connection(e.to_string()));
            }
            resp_body.extend_from_slice(&buf[..take]);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
    } else if let Some(cl) = content_length {
        let to_read = cl.min(HTTP_BODY_CAP);
        let mut buf = vec![0u8; to_read];
        if let Err(e) = reader.read_exact(&mut buf) {
            if e.kind() == std::io::ErrorKind::TimedOut
                || e.kind() == std::io::ErrorKind::WouldBlock
            {
                return Err(HttpError::Timeout);
            }
            return Err(HttpError::Connection(e.to_string()));
        }
        resp_body = buf;
    } else {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(HTTP_BODY_CAP.saturating_sub(resp_body.len()));
                    resp_body.extend_from_slice(&chunk[..take]);
                    if resp_body.len() >= HTTP_BODY_CAP {
                        break;
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    return Err(HttpError::Timeout);
                }
                Err(_) => break,
            }
        }
    }

    Ok(HttpResponseRaw {
        status,
        headers: resp_headers,
        body: resp_body,
    })
}

// ---------------------------------------------------------------------------
// Managed service lifecycle (start, health-poll, restart, process-tree kill)
// ---------------------------------------------------------------------------

fn reserve_free_port() -> Result<u16, String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("cannot allocate loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("cannot inspect loopback port: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

fn build_isolated_target_command(
    program: &str,
    args: &[String],
    stage_dir: &Path,
    bind_dir: &Path,
    project_dir: &Path,
) -> Result<Command, String> {
    #[cfg(target_os = "linux")]
    {
        if !takt_sandbox::has_os_read_isolation() {
            if !takt_sandbox::allow_unsandboxed_override() {
                return Err(format!(
                    "Linux OS sandbox (`bwrap`) is unavailable; refusing to run untrusted target `{program}` unsandboxed. Install/enable `bwrap` or set `TAKT_ALLOW_UNSANDBOXED=1` to explicitly opt out."
                ));
            }
        } else {
            let mut c = Command::new("bwrap");
            c.args([
                "--die-with-parent",
                "--unshare-pid",
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
            ]);
            // Mask the real project_dir (containing `.takt/`) and TAKT home dirs with empty tmpfs
            let canon_proj =
                std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
            c.args(["--tmpfs", &canon_proj.to_string_lossy()]);
            if let Ok(home) = std::env::var("HOME") {
                for sub in [".takt", ".cache/takt"] {
                    let th = PathBuf::from(&home).join(sub);
                    if th.exists() {
                        c.args(["--tmpfs", &th.to_string_lossy()]);
                    }
                }
            }
            if let Ok(custom_home) = std::env::var("TAKT_HOME")
                && !custom_home.trim().is_empty()
                && Path::new(&custom_home).exists()
            {
                c.args(["--tmpfs", &custom_home]);
            }
            // Expose non-symlink read-only dependency dirs if present (without exposing `.takt/`)
            for dep in ["node_modules", "target", ".venv", "venv", ".next"] {
                let dp = canon_proj.join(dep);
                if dp.is_dir() && !takt_sandbox::is_symlink_or_reparse(&dp) {
                    c.args(["--ro-bind", &dp.to_string_lossy(), &dp.to_string_lossy()]);
                }
            }
            // Bind `bind_dir` (the isolated UAT workdir containing `app_stage/` and ephemeral
            // server state like `${WORKDIR}/db.json`) so persistence survives server restarts!
            let canon_bind =
                std::fs::canonicalize(bind_dir).unwrap_or_else(|_| bind_dir.to_path_buf());
            let canon_stage =
                std::fs::canonicalize(stage_dir).unwrap_or_else(|_| stage_dir.to_path_buf());
            c.args([
                "--bind",
                &canon_bind.to_string_lossy(),
                &canon_bind.to_string_lossy(),
            ]);
            if canon_stage != canon_bind && !canon_stage.starts_with(&canon_bind) {
                c.args([
                    "--bind",
                    &canon_stage.to_string_lossy(),
                    &canon_stage.to_string_lossy(),
                ]);
            }
            c.args(["--chdir", &canon_stage.to_string_lossy(), "--", program]);
            c.args(args);
            return Ok(c);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = bind_dir;
        if !takt_sandbox::has_os_read_isolation() {
            if !takt_sandbox::allow_unsandboxed_override() {
                return Err(format!(
                    "macOS OS sandbox (`sandbox-exec`) is unavailable; refusing to run untrusted target `{program}` unsandboxed. Set `TAKT_ALLOW_UNSANDBOXED=1` to explicitly opt out."
                ));
            }
        } else {
            // Canonicalize paths so `/tmp` -> `/private/tmp` and `/var` -> `/private/var` symlinks
            // cannot bypass macOS Seatbelt `(deny file-read* (subpath ...))` vnode rules!
            let canon_proj =
                std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
            let canon_stage =
                std::fs::canonicalize(stage_dir).unwrap_or_else(|_| stage_dir.to_path_buf());
            let p_str = canon_proj.to_string_lossy().replace('"', "\\\"");
            let s_str = canon_stage.to_string_lossy().replace('"', "\\\"");
            let mut profile = format!(
                "(version 1)\n(allow default)\n(deny file-read* (subpath \"{p_str}/.takt\"))\n(deny file-read* (subpath \"{p_str}/.git\"))\n(deny network-outbound)\n(allow network-outbound (local ip \"localhost:*\"))\n(allow file-read* file-write* (subpath \"{s_str}\"))\n"
            );
            if let Ok(home) = std::env::var("HOME") {
                for sub in [".takt", ".cache/takt"] {
                    let th = PathBuf::from(&home).join(sub);
                    let canon_th = std::fs::canonicalize(&th).unwrap_or(th);
                    let th_s = canon_th.to_string_lossy().replace('"', "\\\"");
                    profile.push_str(&format!("(deny file-read* (subpath \"{th_s}\"))\n"));
                }
            }
            if let Ok(custom_home) = std::env::var("TAKT_HOME")
                && !custom_home.trim().is_empty()
            {
                let ch = PathBuf::from(&custom_home);
                let canon_ch = std::fs::canonicalize(&ch).unwrap_or(ch);
                let ch_s = canon_ch.to_string_lossy().replace('"', "\\\"");
                profile.push_str(&format!("(deny file-read* (subpath \"{ch_s}\"))\n"));
            }
            let mut c = Command::new("sandbox-exec");
            c.args(["-p", &profile, program]);
            c.args(args);
            c.current_dir(&canon_stage);
            return Ok(c);
        }
    }
    let _ = (bind_dir, project_dir);
    let mut c = Command::new(program);
    c.args(args);
    c.current_dir(stage_dir);
    Ok(c)
}

/// Copies project files into an isolated staging directory strictly excluding `.takt/`, `.git/`,
/// `TAKT_PROOF.*`, and heavy build/vendor directories (`target/`, `node_modules/`, `.venv/`,
/// `__pycache__/`). This guarantees target apps and test commands cannot read `.takt/` sealed
/// contracts via their working directory or write side-channel logs back into `project_dir`.
fn stage_isolated_project_copy(project_dir: &Path, stage_dir: &Path) -> Result<(), String> {
    stage_isolated_project_copy_inner(project_dir, stage_dir, true)
}

fn stage_isolated_project_copy_preserve_existing(
    project_dir: &Path,
    stage_dir: &Path,
) -> Result<(), String> {
    stage_isolated_project_copy_inner(project_dir, stage_dir, false)
}

fn stage_isolated_project_copy_inner(
    project_dir: &Path,
    stage_dir: &Path,
    overwrite: bool,
) -> Result<(), String> {
    std::fs::create_dir_all(stage_dir)
        .map_err(|e| format!("cannot create isolated stage dir: {e}"))?;
    fn copy_rec(src: &Path, dst: &Path, overwrite: bool) -> Result<(), String> {
        let entries = std::fs::read_dir(src)
            .map_err(|e| format!("cannot read `{}` for staging: {e}", src.display()))?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            // Strictly exclude TAKT control/sealed metadata, git history, and heavy caches
            if matches!(
                name_s.as_ref(),
                ".takt"
                    | ".git"
                    | "target"
                    | "node_modules"
                    | ".venv"
                    | "venv"
                    | "__pycache__"
                    | ".pytest_cache"
                    | ".mypy_cache"
                    | ".next"
                    | "TAKT_PROOF.json"
                    | "TAKT_PROOF.svg"
                    | "TAKT_ROAST.svg"
            ) {
                continue;
            }
            let src_p = entry.path();
            let dst_p = dst.join(&name);
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                std::fs::create_dir_all(&dst_p)
                    .map_err(|e| format!("cannot create staged dir `{}`: {e}", dst_p.display()))?;
                copy_rec(&src_p, &dst_p, overwrite)?;
            } else if ft.is_file() && (overwrite || !dst_p.exists()) {
                std::fs::copy(&src_p, &dst_p)
                    .map_err(|e| format!("cannot copy `{}` to stage: {e}", src_p.display()))?;
            }
        }
        Ok(())
    }
    copy_rec(project_dir, stage_dir, overwrite)?;
    // Link safe dependency/build directories (`node_modules`, `.next`, `.venv`, `venv`) into the
    // staged directory so ESM frameworks (Vite, Next.js, TanStack Start, Express) and Python venvs
    // resolve dependencies inside the isolated stage without ever exposing `.takt/` or `.git/`.
    for dep in ["node_modules", ".next", ".venv", "venv"] {
        let src_dep = project_dir.join(dep);
        let dst_dep = stage_dir.join(dep);
        if src_dep.is_dir() && !dst_dep.exists() && !takt_sandbox::is_symlink_or_reparse(&src_dep) {
            link_dir_readonly_safe(&src_dep, &dst_dep);
        }
    }
    Ok(())
}

fn link_dir_readonly_safe(src: &Path, dst: &Path) {
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(src, dst);
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(src, dst).is_err() {
            // Unprivileged Windows fallback: NTFS directory junction (Rust remove_dir_all removes
            // the reparse point itself without traversing into `src`).
            let _ = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &dst.to_string_lossy(),
                    &src.to_string_lossy(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

struct ManagedServer {
    target: TargetV2,
    project_dir: PathBuf,
    stage_dir: PathBuf,
    workdir: PathBuf,
    port: u16,
    child: Option<SupervisedProcess>,
}

impl ManagedServer {
    fn start(target: &TargetV2, project_dir: &Path, workdir: &Path) -> Result<Self, String> {
        let port = reserve_free_port()?;
        let stage_dir = workdir.join("app_stage");
        stage_isolated_project_copy(project_dir, &stage_dir)?;
        let mut srv = Self {
            target: target.clone(),
            project_dir: project_dir.to_path_buf(),
            stage_dir,
            workdir: workdir.to_path_buf(),
            port,
            child: None,
        };
        srv.spawn_and_wait()?;
        Ok(srv)
    }

    fn subst(&self, s: &str) -> String {
        s.replace("${PORT}", &self.port.to_string())
            .replace("${WORKDIR}", &self.workdir.to_string_lossy())
            .replace("${PROJECT_DIR}", &self.stage_dir.to_string_lossy())
    }

    fn stderr_log_path(&self) -> PathBuf {
        self.workdir.join("server.stderr.log")
    }

    fn stderr_tail(&self, max_chars: usize) -> String {
        let Ok(bytes) = std::fs::read(self.stderr_log_path()) else {
            return String::new();
        };
        let text = norm(&String::from_utf8_lossy(&bytes));
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let chars: Vec<char> = trimmed.chars().collect();
        if chars.len() <= max_chars {
            trimmed.to_string()
        } else {
            chars[chars.len() - max_chars..].iter().collect()
        }
    }

    fn spawn_and_wait(&mut self) -> Result<(), String> {
        let program = self.subst(&self.target.start_cmd[0]);
        let args: Vec<String> = self.target.start_cmd[1..]
            .iter()
            .map(|a| self.subst(a))
            .collect();

        let stderr_cfg = std::fs::File::create(self.stderr_log_path())
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut cmd = build_isolated_target_command(
            &program,
            &args,
            &self.stage_dir,
            &self.workdir,
            &self.project_dir,
        )?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr_cfg);

        // Minimal allowlisted environment: strip ALL TAKT_*, G3_*, and secret/proxy variables
        // so the target app never learns the real project_dir or host secrets.
        cmd.env_clear();
        for (k, v) in std::env::vars_os() {
            let up = k.to_string_lossy().to_ascii_uppercase();
            let allow = matches!(
                up.as_str(),
                "PATH"
                    | "PATHEXT"
                    | "SYSTEMROOT"
                    | "WINDIR"
                    | "COMSPEC"
                    | "TEMP"
                    | "TMP"
                    | "TMPDIR"
                    | "HOME"
                    | "USERPROFILE"
                    | "APPDATA"
                    | "LOCALAPPDATA"
                    | "CARGO_HOME"
                    | "RUSTUP_HOME"
                    | "LANG"
                    | "LC_ALL"
                    | "TERM"
                    | "SSL_CERT_FILE"
                    | "SSL_CERT_DIR"
            );
            if allow {
                cmd.env(k, v);
            }
        }
        // Provide dependency lookup paths without exposing `.takt/`
        let nm = self.project_dir.join("node_modules");
        if nm.is_dir() {
            cmd.env("NODE_PATH", &nm);
            let nm_bin = nm.join(".bin");
            if nm_bin.is_dir()
                && let Ok(cur_path) = std::env::var("PATH")
            {
                let sep = if cfg!(windows) { ";" } else { ":" };
                cmd.env("PATH", format!("{}{sep}{cur_path}", nm_bin.display()));
            }
        }
        let target_dir = self.project_dir.join("target");
        if self.stage_dir.join("Cargo.toml").is_file() {
            cmd.env("CARGO_TARGET_DIR", &target_dir);
        }
        cmd.env("PORT", self.port.to_string());
        cmd.env("NO_COLOR", "1");
        cmd.env("PYTHONDONTWRITEBYTECODE", "1");
        cmd.env("RUST_BACKTRACE", "0");
        for (k, v) in &self.target.env {
            let up = k.to_ascii_uppercase();
            if up != "TAKT_PROJECT_DIR" {
                cmd.env(k, self.subst(v));
            }
        }

        let mut child = SupervisedProcess::spawn(cmd, true, 0)
            .map_err(|e| format!("could not start server `{program}`: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(self.target.ready_timeout_s);
        let empty_hdrs = BTreeMap::new();
        while Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                let tail = self.stderr_tail(2000);
                let suffix = if tail.is_empty() {
                    String::new()
                } else {
                    format!("\nserver stderr:\n{tail}")
                };
                return Err(format!(
                    "server exited early with {status} before health check `{}` became ready{suffix}",
                    self.target.health_path
                ));
            }
            if let Ok(resp) = http_roundtrip_raw(
                self.port,
                "GET",
                &self.target.health_path,
                &empty_hdrs,
                &[],
                Duration::from_millis(500),
            ) && (200..300).contains(&resp.status)
            {
                self.child = Some(child);
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        child.terminate();
        let tail = self.stderr_tail(2000);
        let suffix = if tail.is_empty() {
            String::new()
        } else {
            format!("\nserver stderr:\n{tail}")
        };
        Err(format!(
            "server `{program}` did not pass health check `GET {}` within {} s{suffix}",
            self.target.health_path, self.target.ready_timeout_s
        ))
    }

    fn is_alive(&mut self) -> bool {
        match self.child.as_mut() {
            Some(c) => c.is_alive(),
            None => false,
        }
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            c.terminate();
        }
    }

    fn restart(&mut self) -> Result<(), String> {
        self.stop();
        // Give OS a brief beat to release the loopback socket, or grab a fresh port if busy
        std::thread::sleep(Duration::from_millis(150));
        if TcpListener::bind(("127.0.0.1", self.port)).is_err() {
            self.port = reserve_free_port()?;
        }
        self.spawn_and_wait()
    }
}

impl Drop for ManagedServer {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------
// Running v2 cases
// ---------------------------------------------------------------------------

fn cut_text(s: &str) -> String {
    let mut out = String::new();
    for (count, ch) in s.chars().enumerate() {
        if count >= SHOWN_CHARS {
            out.push_str("\n...[truncated]");
            break;
        }
        out.push(ch);
    }
    out
}

/// Produces a crisp, exact reason why a `TextMatcher` failed (e.g. exact missing `contains` substrings)
/// so the self-healing builder never guesses blindly on long HTML or text bodies.
fn explain_text_matcher_failure(m: &TextMatcher, actual_raw: &str) -> String {
    let actual = norm(actual_raw);
    let mut reasons = Vec::new();
    if let Some(ref eq) = m.equals
        && actual != norm(eq)
    {
        reasons.push(format!("expected exact {:?}", cut_text(eq)));
    }
    if let Some(ref eqt) = m.equals_trimmed
        && crate::trimmed(&actual) != crate::trimmed(eqt)
    {
        reasons.push(format!("expected trimmed {:?}", cut_text(eqt)));
    }
    if let Some(ref subs) = m.contains {
        let missing: Vec<&String> = subs.iter().filter(|s| !actual.contains(&norm(s))).collect();
        if !missing.is_empty() {
            reasons.push(format!("missing expected substring(s): {missing:?}"));
        }
    }
    if let Some(ref subs) = m.not_contains {
        let present: Vec<&String> = subs.iter().filter(|s| actual.contains(&norm(s))).collect();
        if !present.is_empty() {
            reasons.push(format!("found forbidden substring(s): {present:?}"));
        }
    }
    if let Some(ref pat) = m.matches {
        reasons.push(format!("did not match regex `{pat}`"));
    }
    if reasons.is_empty() {
        "matcher condition not satisfied".into()
    } else {
        reasons.join("; ")
    }
}

fn check_files_expect(
    workdir: &Path,
    files: &BTreeMap<String, Option<TextMatcher>>,
    vars: &BTreeMap<String, String>,
) -> Option<(String, String)> {
    for (rel, exp_opt) in files {
        let rel_i = interpolate_str(rel, vars);
        if !safe_path(&rel_i) {
            return Some((
                format!("file:{rel_i}"),
                format!("unsafe interpolated file path `{rel_i}`"),
            ));
        }
        let full = join_rel(workdir, &rel_i);
        match exp_opt {
            None => {
                if full.exists() {
                    return Some((
                        format!("file:{rel_i}"),
                        format!("expected `{rel_i}` not to exist, but it exists"),
                    ));
                }
            }
            Some(m) => {
                if !full.is_file() {
                    return Some((
                        format!("file:{rel_i}"),
                        format!("expected file `{rel_i}` to exist"),
                    ));
                }
                let Ok(raw) = std::fs::read(&full) else {
                    return Some((
                        format!("file:{rel_i}"),
                        format!("could not read file `{rel_i}`"),
                    ));
                };
                let text = norm(&String::from_utf8_lossy(&raw));
                if !matcher_holds(m, &text) {
                    return Some((
                        format!("file:{rel_i}"),
                        format!("file `{rel_i}` content mismatch; got:\n{}", cut_text(&text)),
                    ));
                }
            }
        }
    }
    None
}

fn check_json_path_matcher(
    path: &str,
    got: Option<&Value>,
    m: &JsonPathMatcher,
    vars: &BTreeMap<String, String>,
    var_json: &BTreeMap<String, Value>,
) -> Option<String> {
    if let Some(want_exists) = m.exists
        && got.is_some() != want_exists
    {
        return Some(format!(
            "json_path `{path}`: expected exists={want_exists}, got {}",
            got.is_some()
        ));
    }
    let Some(val) = got else {
        if m.exists == Some(false) {
            return None;
        }
        return Some(format!("json_path `{path}`: missing in response JSON"));
    };
    if let Some(true) = m.not_empty {
        let empty = match val {
            Value::Null => true,
            Value::String(s) => s.is_empty(),
            Value::Array(a) => a.is_empty(),
            Value::Object(o) => o.is_empty(),
            _ => false,
        };
        if empty {
            return Some(format!("json_path `{path}`: expected non-empty value"));
        }
    }
    if let Some(ref eq) = m.equals {
        let want = interpolate_value(eq, vars, var_json);
        if val != &want {
            return Some(format!("json_path `{path}`: expected {want}, got {val}"));
        }
    }
    if let Some(ref needle) = m.contains {
        let want = interpolate_str(needle, vars);
        let text = value_to_var_string(val);
        if !text.contains(&want) {
            return Some(format!(
                "json_path `{path}`: expected `{text}` to contain `{want}`"
            ));
        }
    }
    if let Some(want_len) = m.len {
        let actual_len = match val {
            Value::Array(a) => Some(a.len()),
            Value::String(s) => Some(s.chars().count()),
            Value::Object(o) => Some(o.len()),
            Value::Number(n) if path.ends_with(".length") => n.as_u64().map(|u| u as usize),
            _ => None,
        };
        if actual_len != Some(want_len) {
            return Some(format!(
                "json_path `{path}`: expected len {want_len}, got {actual_len:?}"
            ));
        }
    }
    if let Some(min_len) = m.min_len {
        let actual_len = match val {
            Value::Array(a) => Some(a.len()),
            Value::String(s) => Some(s.chars().count()),
            Value::Object(o) => Some(o.len()),
            Value::Number(n) if path.ends_with(".length") => n.as_u64().map(|u| u as usize),
            _ => None,
        };
        if actual_len.is_none_or(|l| l < min_len) {
            return Some(format!(
                "json_path `{path}`: expected min_len {min_len}, got {actual_len:?}"
            ));
        }
    }
    None
}

fn run_command_step(
    cmd_parts: &[String],
    stdin_str: &str,
    timeout_s: u64,
    project_dir: &Path,
    workdir: &Path,
    extra_env: &BTreeMap<String, String>,
    vars: &BTreeMap<String, String>,
) -> Result<(i32, String, String), (String, String)> {
    // Stage project files strictly excluding `.takt/` into `workdir` without overwriting
    // seeded `case.files`, so command steps see both project sources and case seed files
    // inside one isolated directory while never having access to `.takt/` sealed contracts.
    stage_isolated_project_copy_preserve_existing(project_dir, workdir)
        .map_err(|e| ("stage-error".to_string(), e))?;
    let subst = |raw: &str| {
        interpolate_str(raw, vars)
            .replace("${WORKDIR}", &workdir.to_string_lossy())
            .replace("${PROJECT_DIR}", &workdir.to_string_lossy())
    };
    let program = subst(&cmd_parts[0]);
    let args: Vec<String> = cmd_parts[1..].iter().map(|a| subst(a)).collect();

    let mut command = build_isolated_target_command(&program, &args, workdir, workdir, project_dir)
        .map_err(|e| ("sandbox-error".to_string(), e))?;
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.env_clear();
    for (k, v) in std::env::vars_os() {
        let up = k.to_string_lossy().to_ascii_uppercase();
        let allow = matches!(
            up.as_str(),
            "PATH"
                | "PATHEXT"
                | "SYSTEMROOT"
                | "WINDIR"
                | "COMSPEC"
                | "TEMP"
                | "TMP"
                | "TMPDIR"
                | "HOME"
                | "USERPROFILE"
                | "APPDATA"
                | "LOCALAPPDATA"
                | "CARGO_HOME"
                | "RUSTUP_HOME"
                | "LANG"
                | "LC_ALL"
                | "TERM"
                | "SSL_CERT_FILE"
                | "SSL_CERT_DIR"
        );
        if allow {
            command.env(k, v);
        }
    }
    let target_dir = project_dir.join("target");
    if workdir.join("Cargo.toml").is_file() {
        command.env("CARGO_TARGET_DIR", &target_dir);
    }
    let nm = project_dir.join("node_modules");
    if nm.is_dir() {
        command.env("NODE_PATH", &nm);
    }
    command.env("TAKT_WORKDIR", workdir);
    command.env("NO_COLOR", "1");
    command.env("PYTHONDONTWRITEBYTECODE", "1");
    for (k, v) in extra_env {
        if !k.eq_ignore_ascii_case("TAKT_PROJECT_DIR") {
            command.env(k, subst(v));
        }
    }

    takt_sandbox::scrub_std_command_env(&mut command);
    takt_sandbox::configure_std_process_group(&mut command);
    let mut child = command.spawn().map_err(|e| {
        (
            "spawn".to_string(),
            format!("cannot spawn `{program}`: {e}"),
        )
    })?;
    let mut tree_guard = takt_sandbox::ProcessTreeGuard::attach(child.id(), 0);

    if let Some(mut sin) = child.stdin.take() {
        let bytes = interpolate_str(stdin_str, vars).into_bytes();
        let _ = sin.write_all(&bytes);
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        stdout_pipe
            .map(|p| read_capped(p, OUTPUT_LIMIT))
            .unwrap_or_default()
    });
    let err_handle = std::thread::spawn(move || {
        stderr_pipe
            .map(|p| read_capped(p, OUTPUT_LIMIT))
            .unwrap_or_default()
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_s);
    let exit_code: i32 = loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                tree_guard.disarm();
                break st.code().unwrap_or(-1);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    tree_guard.terminate();
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err((
                        "timeout".to_string(),
                        format!("command did not finish within {timeout_s} s"),
                    ));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                tree_guard.terminate();
                let _ = child.kill();
                let _ = child.wait();
                return Err(("spawn".to_string(), format!("wait error: {e}")));
            }
        }
    };

    let (out_bytes, out_exc) = out_handle.join().unwrap_or_default();
    let (err_bytes, err_exc) = err_handle.join().unwrap_or_default();
    if out_exc || err_exc {
        return Err((
            "output".to_string(),
            format!("command exceeded {OUTPUT_LIMIT} bytes of output"),
        ));
    }
    Ok((
        exit_code,
        norm(&String::from_utf8_lossy(&out_bytes)),
        norm(&String::from_utf8_lossy(&err_bytes)),
    ))
}

pub fn run_case_v2(doc: &UatDocV2, case: &UatCaseV2, project_dir: &Path) -> CaseOutcome {
    let fail = |step: usize, reason: &str, explanation: String| CaseOutcome {
        id: case.id.clone(),
        criterion: case.criterion.clone(),
        sealed: case.sealed,
        passed: false,
        failed_step: Some(step),
        reason: Some(reason.to_string()),
        explanation: Some(explanation),
        actual: None,
    };

    let Ok(tmp) = tempfile::Builder::new().prefix("uat2-").tempdir() else {
        return fail(1, "spawn", "could not create temporary workdir".into());
    };
    let workdir = tmp.path();

    for (rel, content) in &case.files {
        let full = join_rel(workdir, rel);
        if let Some(parent) = full.parent()
            && std::fs::create_dir_all(parent).is_err()
        {
            return fail(1, "spawn", format!("cannot create parent dir for `{rel}`"));
        }
        if std::fs::write(&full, content.as_bytes()).is_err() {
            return fail(1, "spawn", format!("cannot write seed file `{rel}`"));
        }
    }

    let mut server: Option<ManagedServer> = if doc.target.kind == "http"
        || (doc.target.kind == "browser" && !doc.target.start_cmd.is_empty())
    {
        match ManagedServer::start(&doc.target, project_dir, workdir) {
            Ok(s) => Some(s),
            Err(e) => return fail(1, "server-start", e),
        }
    } else {
        None
    };

    let mut browser_sess: Option<CdpSession> = None;
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut var_json: BTreeMap<String, Value> = BTreeMap::new();

    for (idx, step) in case.steps.iter().enumerate() {
        let snum = idx + 1;

        if step.restart {
            let Some(srv) = server.as_mut() else {
                return fail(
                    snum,
                    "restart",
                    "restart step requires a managed server (`start_cmd`)".into(),
                );
            };
            if let Err(e) = srv.restart() {
                return fail(snum, "restart", e);
            }
            continue;
        }

        if let Some(ref br) = step.browser {
            if browser_sess.is_none() {
                match CdpSession::launch(doc.target.ready_timeout_s) {
                    Ok(s) => browser_sess = Some(s),
                    Err(e) => return fail(snum, "browser-start", e),
                }
            }
            let sess = browser_sess.as_mut().unwrap();
            sess.audit.clear();
            let step_timeout = Duration::from_secs(step.timeout_s);
            let base_url = server
                .as_ref()
                .map(|s| format!("http://127.0.0.1:{}", s.port))
                .or_else(|| doc.target.base_url.clone());

            let eval_out: Option<Value> = if let Some(ref target_url) = br.goto {
                let interp = interpolate_str(target_url, &vars);
                let full_url = match resolve_browser_url(&interp, base_url.as_deref()) {
                    Ok(u) => u,
                    Err(e) => return fail(snum, "browser-goto", e),
                };
                if let Err(e) = sess.navigate(&full_url, step_timeout) {
                    return fail(snum, "browser-goto", e);
                }
                None
            } else if let Some(ref fill) = br.fill {
                let val = interpolate_str(&fill.value, &vars);
                if let Err(e) = sess.fill(&fill.selector, &val, step_timeout) {
                    return fail(snum, "browser-fill", e);
                }
                None
            } else if let Some(ref sel) = br.select {
                let val = interpolate_str(&sel.value, &vars);
                if let Err(e) = sess.select(&sel.selector, &val, step_timeout) {
                    return fail(snum, "browser-select", e);
                }
                None
            } else if let Some(ref click_sel) = br.click {
                if let Err(e) = sess.click(click_sel, step_timeout) {
                    return fail(snum, "browser-click", e);
                }
                None
            } else if let Some(ref press) = br.press {
                if let Err(e) = sess.press(press.selector.as_deref(), &press.key, step_timeout) {
                    return fail(snum, "browser-press", e);
                }
                None
            } else if br.reload {
                if let Err(e) = sess.reload(step_timeout) {
                    return fail(snum, "browser-reload", e);
                }
                None
            } else if let Some(ref wait_sel) = br.wait_for {
                if let Err(e) = sess.wait_for_selector(wait_sel, step_timeout) {
                    return fail(snum, "browser-wait", e);
                }
                None
            } else if let Some(ref js) = br.eval {
                match sess.eval_value(js, step_timeout) {
                    Ok(v) => Some(v),
                    Err(e) => return fail(snum, "browser-eval", e),
                }
            } else {
                None
            };

            if let Some(ref ev) = eval_out {
                for (var_name, src) in &step.extract {
                    if let Some(v) = resolve_json_path(ev, src) {
                        vars.insert(var_name.clone(), value_to_var_string(&v));
                    }
                }
            }

            let allow_errs = step
                .expect
                .as_ref()
                .map(|e| e.allow_console_errors)
                .unwrap_or(false);

            if let Some(ref exp) = step.expect {
                if let Some(ref want_sel) = exp.selector_visible
                    && let Err(e) = sess.wait_for_selector(want_sel, step_timeout)
                {
                    return fail(snum, "selector_visible", e);
                }
                if let Some(ref want_txt) = exp.text_contains {
                    let needle = interpolate_str(want_txt, &vars);
                    let deadline = Instant::now() + step_timeout;
                    let (found, last_body) = loop {
                        let body = sess.body_text().unwrap_or_default();
                        if body.contains(&needle) {
                            break (true, body);
                        }
                        if Instant::now() >= deadline {
                            break (false, body);
                        }
                        sess.drain_events(Duration::from_millis(80));
                    };
                    if !found {
                        return fail(
                            snum,
                            "text_contains",
                            format!(
                                "expected page text to contain `{needle}`, got:\n{}",
                                cut_text(&last_body)
                            ),
                        );
                    }
                }
                if let Some(ref forbid_txt) = exp.text_not_contains {
                    let needle = interpolate_str(forbid_txt, &vars);
                    sess.drain_events(Duration::from_millis(120));
                    let body = sess.body_text().unwrap_or_default();
                    if body.contains(&needle) {
                        return fail(
                            snum,
                            "text_not_contains",
                            format!("expected page text NOT to contain `{needle}`"),
                        );
                    }
                }
                for (sel, &want_cnt) in &exp.selector_count {
                    let deadline = Instant::now() + step_timeout;
                    let (ok, got_cnt) = loop {
                        let cnt = sess.selector_count(sel).unwrap_or(0);
                        if cnt == want_cnt {
                            break (true, cnt);
                        }
                        if Instant::now() >= deadline {
                            break (false, cnt);
                        }
                        sess.drain_events(Duration::from_millis(80));
                    };
                    if !ok {
                        return fail(
                            snum,
                            "selector_count",
                            format!(
                                "selector `{sel}`: expected {want_cnt} match(es), got {got_cnt}"
                            ),
                        );
                    }
                }
                if let Some(ref want_url) = exp.url_contains {
                    let needle = interpolate_str(want_url, &vars);
                    let got_url = sess.current_url().unwrap_or_default();
                    if !got_url.contains(&needle) {
                        return fail(
                            snum,
                            "url_contains",
                            format!("expected URL to contain `{needle}`, got `{got_url}`"),
                        );
                    }
                }
            }

            // Automatic zero-pageerror / zero-console.error / zero-HTTP-5xx audit!
            sess.drain_events(Duration::from_millis(100));
            if !allow_errs && sess.audit.has_errors() {
                return fail(
                    snum,
                    "browser-audit",
                    format!("browser runtime/network error: {}", sess.audit.summary()),
                );
            }
            continue;
        }

        if let Some(ref req) = step.http {
            let Some(srv) = server.as_mut() else {
                return fail(snum, "http", "http step requires an http target".into());
            };
            let method = req.method.to_ascii_uppercase();
            let path = interpolate_str(&req.path, &vars);
            let mut hdrs = BTreeMap::new();
            for (k, v) in &req.headers {
                hdrs.insert(k.clone(), interpolate_str(v, &vars));
            }
            let body_bytes = if let Some(ref j) = req.json {
                let interp = interpolate_value(j, &vars, &var_json);
                if !hdrs.keys().any(|k| k.eq_ignore_ascii_case("content-type")) {
                    hdrs.insert("Content-Type".into(), "application/json".into());
                }
                serde_json::to_vec(&interp).unwrap_or_default()
            } else if let Some(ref b) = req.body {
                interpolate_str(b, &vars).into_bytes()
            } else {
                Vec::new()
            };

            let resp = match http_roundtrip_raw(
                srv.port,
                &method,
                &path,
                &hdrs,
                &body_bytes,
                Duration::from_secs(step.timeout_s),
            ) {
                Ok(r) => r,
                Err(HttpError::Timeout) => {
                    return fail(
                        snum,
                        "timeout",
                        format!("{method} {path} timed out after {} s", step.timeout_s),
                    );
                }
                Err(HttpError::Connection(e)) => {
                    let crashed = !srv.is_alive();
                    let kind = if crashed {
                        "server-crash"
                    } else {
                        "http-error"
                    };
                    let tail = srv.stderr_tail(1500);
                    let suffix = if tail.is_empty() {
                        String::new()
                    } else {
                        format!("\nserver stderr:\n{tail}")
                    };
                    return fail(
                        snum,
                        kind,
                        format!("{method} {path} failed ({kind}): {e}{suffix}"),
                    );
                }
                Err(HttpError::Malformed(e)) => {
                    return fail(snum, "http-malformed", format!("{method} {path}: {e}"));
                }
            };

            let body_str = norm(&String::from_utf8_lossy(&resp.body));
            let parsed_json: Option<Value> = serde_json::from_slice(&resp.body).ok();

            // Extract variables
            for (var_name, src) in &step.extract {
                if let Some(hname) = src.strip_prefix("header:") {
                    let lk = hname.trim().to_ascii_lowercase();
                    let Some(hv) = resp.headers.get(&lk) else {
                        return fail(
                            snum,
                            "extract",
                            format!("extract `{var_name}`: missing response header `{hname}`"),
                        );
                    };
                    vars.insert(var_name.clone(), hv.clone());
                    var_json.insert(var_name.clone(), Value::String(hv.clone()));
                } else {
                    let Some(ref j) = parsed_json else {
                        return fail(
                            snum,
                            "extract",
                            format!(
                                "extract `{var_name}` ({src}): response is not valid JSON:\n{}",
                                cut_text(&body_str)
                            ),
                        );
                    };
                    let Some(v) = resolve_json_path(j, src) else {
                        return fail(
                            snum,
                            "extract",
                            format!(
                                "extract `{var_name}`: path `{src}` not found in JSON:\n{}",
                                cut_text(&body_str)
                            ),
                        );
                    };
                    vars.insert(var_name.clone(), value_to_var_string(&v));
                    var_json.insert(var_name.clone(), v);
                }
            }

            if let Some(ref exp) = step.expect {
                if let Some(ref want_st) = exp.status
                    && !want_st.matches(resp.status)
                {
                    let extra_err = if resp.status >= 500 {
                        let tail = srv.stderr_tail(1500);
                        if tail.is_empty() {
                            String::new()
                        } else {
                            format!("\nserver stderr:\n{tail}")
                        }
                    } else {
                        String::new()
                    };
                    return fail(
                        snum,
                        "status",
                        format!(
                            "{method} {path}: expected status {}, got {}\nbody:\n{}{extra_err}",
                            want_st.display_str(),
                            resp.status,
                            cut_text(&body_str)
                        ),
                    );
                }
                if let Some(ref want_eq) = exp.json_equals {
                    let Some(ref got_j) = parsed_json else {
                        return fail(
                            snum,
                            "json_equals",
                            format!("response is not valid JSON:\n{}", cut_text(&body_str)),
                        );
                    };
                    let want = interpolate_value(want_eq, &vars, &var_json);
                    if got_j != &want {
                        return fail(
                            snum,
                            "json_equals",
                            format!("expected JSON {want}\ngot:\n{}", cut_text(&body_str)),
                        );
                    }
                }
                if let Some(ref want_sub) = exp.json_contains {
                    let Some(ref got_j) = parsed_json else {
                        return fail(
                            snum,
                            "json_contains",
                            format!("response is not valid JSON:\n{}", cut_text(&body_str)),
                        );
                    };
                    let want = interpolate_value(want_sub, &vars, &var_json);
                    if !json_contains(got_j, &want) {
                        return fail(
                            snum,
                            "json_contains",
                            format!(
                                "expected JSON to contain {want}\ngot:\n{}",
                                cut_text(&body_str)
                            ),
                        );
                    }
                }
                for (jp, jm) in &exp.json_paths {
                    let Some(ref got_j) = parsed_json else {
                        return fail(
                            snum,
                            "json_paths",
                            format!(
                                "json_path `{jp}`: response is not valid JSON:\n{}",
                                cut_text(&body_str)
                            ),
                        );
                    };
                    let resolved = resolve_json_path(got_j, jp);
                    if let Some(msg) =
                        check_json_path_matcher(jp, resolved.as_ref(), jm, &vars, &var_json)
                    {
                        return fail(snum, "json_paths", msg);
                    }
                }
                if let Some(ref bm) = exp.body
                    && !matcher_holds(bm, &body_str)
                {
                    let why = explain_text_matcher_failure(bm, &body_str);
                    return fail(
                        snum,
                        "body",
                        format!(
                            "response body mismatch ({why}); got:\n{}",
                            cut_text(&body_str)
                        ),
                    );
                }
                for (hk, hm) in &exp.headers {
                    let lk = hk.to_ascii_lowercase();
                    let got_h = resp.headers.get(&lk).map(String::as_str).unwrap_or("");
                    if !matcher_holds(hm, got_h) {
                        let why = explain_text_matcher_failure(hm, got_h);
                        return fail(
                            snum,
                            &format!("header:{hk}"),
                            format!("header `{hk}` mismatch ({why}); got `{got_h}`"),
                        );
                    }
                }
                if let Some((rk, msg)) = check_files_expect(workdir, &exp.files, &vars) {
                    return fail(snum, &rk, msg);
                }
            }
            continue;
        }

        if let Some(ref cmd_parts) = step.cmd {
            let (code, stdout, stderr) = match run_command_step(
                cmd_parts,
                &step.stdin,
                step.timeout_s,
                project_dir,
                workdir,
                &doc.target.env,
                &vars,
            ) {
                Ok(v) => v,
                Err((rk, msg)) => return fail(snum, &rk, msg),
            };
            if let Some(ref exp) = step.expect {
                if let Some(ref ex) = exp.exit
                    && !ex.matches(code)
                {
                    return fail(
                        snum,
                        "exit",
                        format!(
                            "expected exit {}, got {code}\nstdout:\n{}\nstderr:\n{}",
                            ex.display_str(),
                            cut_text(&stdout),
                            cut_text(&stderr)
                        ),
                    );
                }
                if let Some(ref sm) = exp.stdout
                    && !matcher_holds(sm, &stdout)
                {
                    let why = explain_text_matcher_failure(sm, &stdout);
                    return fail(
                        snum,
                        "stdout",
                        format!("stdout mismatch ({why}); got:\n{}", cut_text(&stdout)),
                    );
                }
                if let Some(ref em) = exp.stderr
                    && !matcher_holds(em, &stderr)
                {
                    let why = explain_text_matcher_failure(em, &stderr);
                    return fail(
                        snum,
                        "stderr",
                        format!("stderr mismatch ({why}); got:\n{}", cut_text(&stderr)),
                    );
                }
                if let Some((rk, msg)) = check_files_expect(workdir, &exp.files, &vars) {
                    return fail(snum, &rk, msg);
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

pub fn run_selected_v2(
    doc: &UatDocV2,
    project_dir: &Path,
    set: SetFilter,
    only: Option<&[String]>,
) -> Result<UatRunReport, String> {
    let chosen: Vec<&UatCaseV2> = doc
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

    let abs_dir = if project_dir.is_absolute() {
        project_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(project_dir))
            .unwrap_or_else(|_| project_dir.to_path_buf())
    };

    let mut cases = Vec::with_capacity(chosen.len());
    let mut fatal_server_start_err: Option<String> = None;
    for c in chosen {
        if let Some(ref err_msg) = fatal_server_start_err {
            cases.push(CaseOutcome {
                id: c.id.clone(),
                criterion: c.criterion.clone(),
                sealed: c.sealed,
                passed: false,
                failed_step: Some(1),
                reason: Some("server-start".to_string()),
                explanation: Some(err_msg.clone()),
                actual: None,
            });
            continue;
        }
        let outcome = run_case_v2(doc, c, &abs_dir);
        if !outcome.passed
            && outcome.reason.as_deref() == Some("server-start")
            && c.files.is_empty()
        {
            fatal_server_start_err = outcome.explanation.clone();
        }
        cases.push(outcome);
    }
    let failed = cases.iter().filter(|r| !r.passed).count();
    let passed = cases.len() - failed;
    Ok(UatRunReport {
        format: RESULT_FORMAT_ID.into(),
        cases,
        summary: RunSummary { passed, failed },
    })
}

// ---------------------------------------------------------------------------
// HTTP Hostile Probe (`takt uat probe` for `takt-uat/2` HTTP targets)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PlannedHttpProbe {
    from: String,
    step: usize,
    label: String,
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

const XSS_CANARY_TAG: &str = "<takt-xss-probe data-id=\"takt-7f3a\">";
const XSS_CANARY_SCRIPT: &str = "<script>alert('takt-xss-7f3a')</script>";
const TRAVERSAL_CANARY_SECRET: &str = "TAKT_TRAVERSAL_CANARY_88421";

fn plan_http_probes(doc: &UatDocV2, set: SetFilter) -> Vec<PlannedHttpProbe> {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, String, String, Vec<u8>)> = HashSet::new();

    let mut push_unique = |p: PlannedHttpProbe| {
        let ct = p
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let key = (p.method.clone(), p.path.clone(), ct, p.body.clone());
        if seen.insert(key) {
            out.push(p);
        }
    };

    let hostile_path_suffixes = [
        ("/99999999999999999999", "overflow-id"),
        ("/-9223372036854775808", "i64min-id"),
        ("/..%2F..%2Fetc%2Fpasswd", "path-traversal"),
        ("?path=..%2F..%2Fetc%2Fpasswd", "path-traversal-query"),
        ("?file=..%2F..%2Fetc%2Fpasswd", "path-traversal-file"),
        (
            "?path=..%2Ftakt_traversal_canary.txt",
            "path-traversal-canary",
        ),
        ("?limit=99999999999999999999&offset=-1", "overflow-query"),
        ("?q=%FF%FE%00", "invalid-utf8-query"),
        (
            "?q=%3Ctakt-xss-probe%20data-id%3D%22takt-7f3a%22%3E",
            "xss-query",
        ),
        ("?q=%27", "sqli-quote"),
        ("?q=%27%20OR%20%271%27%3D%271", "sqli-tautology"),
    ];

    let xss_json_payload = serde_json::json!({
        "title": format!("{XSS_CANARY_TAG}{XSS_CANARY_SCRIPT}"),
        "text": format!("{XSS_CANARY_TAG}{XSS_CANARY_SCRIPT}"),
        "name": format!("{XSS_CANARY_TAG}{XSS_CANARY_SCRIPT}"),
        "body": format!("{XSS_CANARY_TAG}{XSS_CANARY_SCRIPT}"),
        "content": format!("{XSS_CANARY_TAG}{XSS_CANARY_SCRIPT}"),
        "message": format!("{XSS_CANARY_TAG}{XSS_CANARY_SCRIPT}"),
        "comment": format!("{XSS_CANARY_TAG}{XSS_CANARY_SCRIPT}"),
    })
    .to_string()
    .into_bytes();

    let hostile_bodies: [(&str, &str, Vec<u8>); 7] = [
        ("empty-body", "application/json", Vec::new()),
        ("truncated-json", "application/json", b"{\"broken\":".to_vec()),
        ("non-utf8-bytes", "application/json", b"\xff\xfe\x00bad".to_vec()),
        ("wrong-content-type", "text/plain", b"not json at all".to_vec()),
        ("null-json", "application/json", b"null".to_vec()),
        ("xss-store", "application/json", xss_json_payload),
        (
            "huge-nested-overflow",
            "application/json",
            br#"{"id":99999999999999999999,"title":"","sql":"' OR 1=1 --","path":"../../etc/passwd"}"#
                .to_vec(),
        ),
    ];

    for case in &doc.cases {
        let keep = match set {
            SetFilter::All => true,
            SetFilter::Visible => !case.sealed,
            SetFilter::Sealed => case.sealed,
        };
        if !keep {
            continue;
        }
        for (idx, step) in case.steps.iter().enumerate() {
            let Some(ref req) = step.http else {
                continue;
            };
            let snum = idx + 1;
            let method = req.method.to_ascii_uppercase();
            // Keep `{{var}}` intact here; `run_http_probe` resolves harvested session vars
            // (tokens, resource IDs) before sending, falling back to `probe-id-1`.
            let base_path = req.path.clone();

            // 1. Path & query hostile variants
            for (suffix, label) in hostile_path_suffixes {
                let mutated_path = if suffix.starts_with('?') && base_path.contains('?') {
                    format!("{base_path}&{}", &suffix[1..])
                } else {
                    format!("{}{suffix}", base_path.trim_end_matches('/'))
                };
                push_unique(PlannedHttpProbe {
                    from: case.id.clone(),
                    step: snum,
                    label: label.to_string(),
                    method: method.clone(),
                    path: mutated_path,
                    headers: req.headers.clone(),
                    body: Vec::new(),
                });
            }

            // 2. Body hostile variants for write methods or requests with json/body
            if req.json.is_some()
                || req.body.is_some()
                || matches!(method.as_str(), "POST" | "PUT" | "PATCH")
            {
                for (label, ct, payload) in &hostile_bodies {
                    let mut hdrs = req.headers.clone();
                    hdrs.retain(|k, _| !k.eq_ignore_ascii_case("content-type"));
                    hdrs.insert("Content-Type".into(), (*ct).to_string());
                    push_unique(PlannedHttpProbe {
                        from: case.id.clone(),
                        step: snum,
                        label: (*label).to_string(),
                        method: method.clone(),
                        path: base_path.clone(),
                        headers: hdrs,
                        body: payload.clone(),
                    });
                }

                // Field-by-field hostile mutations on JSON object payloads
                if let Some(Value::Object(map)) = &req.json {
                    let field_hostiles: [(&str, Value); 4] = [
                        ("empty-str", Value::String(String::new())),
                        ("huge-int", serde_json::json!(9_223_372_036_854_775_807_i64)),
                        (
                            "neg-i64min",
                            serde_json::json!(-9_223_372_036_854_775_808_i64),
                        ),
                        ("long-str", Value::String("x".repeat(4096))),
                    ];
                    for key in map.keys() {
                        for (flabel, fval) in &field_hostiles {
                            let mut mutated = map.clone();
                            mutated.insert(key.clone(), fval.clone());
                            let mut hdrs = req.headers.clone();
                            hdrs.insert("Content-Type".into(), "application/json".into());
                            push_unique(PlannedHttpProbe {
                                from: case.id.clone(),
                                step: snum,
                                label: format!("field-{key}-{flabel}"),
                                method: method.clone(),
                                path: base_path.clone(),
                                headers: hdrs,
                                body: serde_json::to_vec(&Value::Object(mutated))
                                    .unwrap_or_default(),
                            });
                        }
                    }
                }
            }

            // 3. Auth-header strip / bogus token when Authorization or Cookie is used
            if req.headers.keys().any(|k| {
                k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("cookie")
            }) {
                let mut stripped = req.headers.clone();
                stripped.retain(|k, _| {
                    !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("cookie")
                });
                push_unique(PlannedHttpProbe {
                    from: case.id.clone(),
                    step: snum,
                    label: "missing-auth".into(),
                    method: method.clone(),
                    path: base_path.clone(),
                    headers: stripped,
                    body: Vec::new(),
                });
                let mut forged = req.headers.clone();
                forged.insert("Authorization".into(), "Bearer ___invalid_token___".into());
                push_unique(PlannedHttpProbe {
                    from: case.id.clone(),
                    step: snum,
                    label: "forged-auth".into(),
                    method: method.clone(),
                    path: base_path.clone(),
                    headers: forged,
                    body: Vec::new(),
                });
            }
        }
    }

    out
}

fn trim_said(s: &str) -> String {
    let clean = norm(s).trim().replace('\n', " | ");
    let mut out = String::new();
    for (i, ch) in clean.chars().enumerate() {
        if i >= PROBE_SAID_CAP {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

fn resolve_probe_template(s: &str, vars: &BTreeMap<String, String>) -> String {
    let interpolated = interpolate_str(s, vars);
    interpolated
        .split("{{")
        .enumerate()
        .map(|(i, part)| {
            if i == 0 {
                part.to_string()
            } else if let Some((_, after)) = part.split_once("}}") {
                format!("probe-id-1{after}")
            } else {
                part.to_string()
            }
        })
        .collect::<String>()
}

/// Runs a lightweight best-effort seed pass over selected HTTP cases so extracted
/// session tokens and resource IDs (`{{tok}}`, `{{issue_id}}`, etc.) are populated
/// before hostile mutations run — allowing the probe to penetrate behind auth gates.
fn harvest_probe_vars(doc: &UatDocV2, port: u16, set: SetFilter) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    for case in &doc.cases {
        let keep = match set {
            SetFilter::All => true,
            SetFilter::Visible => !case.sealed,
            SetFilter::Sealed => case.sealed,
        };
        if !keep {
            continue;
        }
        let Some(last_extract_idx) = case.steps.iter().rposition(|s| !s.extract.is_empty()) else {
            continue;
        };
        let mut var_json = BTreeMap::new();
        for step in &case.steps[..=last_extract_idx] {
            let Some(ref req) = step.http else {
                continue;
            };
            let method = req.method.to_ascii_uppercase();
            let path = interpolate_str(&req.path, &vars);
            let mut hdrs = BTreeMap::new();
            for (k, v) in &req.headers {
                hdrs.insert(k.clone(), interpolate_str(v, &vars));
            }
            let body = if let Some(ref j) = req.json {
                if !hdrs.keys().any(|k| k.eq_ignore_ascii_case("content-type")) {
                    hdrs.insert("Content-Type".into(), "application/json".into());
                }
                serde_json::to_vec(&interpolate_value(j, &vars, &var_json)).unwrap_or_default()
            } else if let Some(ref b) = req.body {
                interpolate_str(b, &vars).into_bytes()
            } else {
                Vec::new()
            };
            let Ok(resp) = http_roundtrip_raw(
                port,
                &method,
                &path,
                &hdrs,
                &body,
                Duration::from_secs(PROBE_CALL_TIMEOUT_SECS),
            ) else {
                continue;
            };
            let body_str = String::from_utf8_lossy(&resp.body);
            let parsed_json: Option<Value> = serde_json::from_str(&body_str).ok();
            for (var_name, src) in &step.extract {
                if let Some(hname) = src.strip_prefix("header:") {
                    if let Some(hv) = resp.headers.get(&hname.trim().to_ascii_lowercase()) {
                        vars.insert(var_name.clone(), hv.clone());
                        var_json.insert(var_name.clone(), Value::String(hv.clone()));
                    }
                } else if let Some(ref j) = parsed_json
                    && let Some(v) = resolve_json_path(j, src)
                {
                    vars.insert(var_name.clone(), value_to_var_string(&v));
                    var_json.insert(var_name.clone(), v);
                }
            }
        }
    }
    vars
}

/// Live streaming event emitted for every attack executed during `⚡ Break It` / HTTP hostile probe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeStreamEvent {
    pub index: usize,
    pub total: usize,
    pub method: String,
    pub path: String,
    pub label: String,
    pub survived: bool,
    pub outcome: String,
    pub detail: String,
}

/// Runs the HTTP hostile-input probe against a `takt-uat/2` `"http"` target.
/// Every planned hostile request must finish within 5 s, never crash the server,
/// and never return HTTP `5xx`.
pub fn run_http_probe(
    doc: &UatDocV2,
    project_dir: &Path,
    set: SetFilter,
) -> Result<ProbeReport, String> {
    run_http_probe_with_events(doc, project_dir, set, |_| {})
}

fn is_html_or_sniffable(resp: &HttpResponseRaw, body_str: &str) -> bool {
    let ct = resp
        .headers
        .get("content-type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ct.contains("text/html")
        || ct.contains("image/svg+xml")
        || ct.contains("application/xhtml+xml")
    {
        return true;
    }
    let has_nosniff = resp
        .headers
        .get("x-content-type-options")
        .is_some_and(|v| v.to_ascii_lowercase().contains("nosniff"));
    if !has_nosniff {
        let low = body_str.to_ascii_lowercase();
        if low.contains("<!doctype html") || low.contains("<html") || low.contains("<body") {
            return true;
        }
    }
    false
}

fn contains_unescaped_xss_canary(body_str: &str) -> bool {
    body_str.contains("<takt-xss-probe") || body_str.contains(XSS_CANARY_SCRIPT)
}

fn contains_path_traversal_leak(body_str: &str) -> bool {
    body_str.contains("root:x:0:0:")
        || body_str.contains("root:*:0:0:")
        || body_str.contains(TRAVERSAL_CANARY_SECRET)
}

fn contains_sqli_error_signature(body_str: &str) -> bool {
    let low = body_str.to_ascii_lowercase();
    const SIGS: &[&str] = &[
        "sqlite3.operationalerror",
        "you have an error in your sql syntax",
        "syntax error near",
        "unrecognized token:",
        "unterminated quoted string",
        "pg::syntaxerror",
        "psycopg2.errors.syntaxerror",
        "ora-00933",
        "ora-01756",
        "sqlstate[",
        "mysql_fetch",
        "sqlite_error",
    ];
    SIGS.iter().any(|s| low.contains(s))
}

fn inspect_response_for_security_hole(
    label: &str,
    resp: &HttpResponseRaw,
) -> Option<(&'static str, String)> {
    let body_str = String::from_utf8_lossy(&resp.body);
    if contains_path_traversal_leak(&body_str) {
        return Some((
            "path-traversal",
            format!(
                "HTTP {} leaked sensitive file contents: {}",
                resp.status,
                trim_said(&body_str)
            ),
        ));
    }
    if is_html_or_sniffable(resp, &body_str) && contains_unescaped_xss_canary(&body_str) {
        return Some((
            "xss-unescaped",
            format!(
                "HTTP {} rendered unescaped XSS canary in HTML: {}",
                resp.status,
                trim_said(&body_str)
            ),
        ));
    }
    if (label.starts_with("sqli") || label == "huge-nested-overflow")
        && contains_sqli_error_signature(&body_str)
    {
        return Some((
            "sqli-error",
            format!(
                "HTTP {} leaked raw SQL engine error: {}",
                resp.status,
                trim_said(&body_str)
            ),
        ));
    }
    if matches!(label, "missing-auth" | "forged-auth") && (200..300).contains(&resp.status) {
        return Some((
            "auth-bypass",
            format!(
                "HTTP {} succeeded without valid auth: {}",
                resp.status,
                trim_said(&body_str)
            ),
        ));
    }
    None
}

fn is_probably_login_page(body_str: &str) -> bool {
    let low = body_str.to_ascii_lowercase();
    low.contains("type=\"password\"") || low.contains("type='password'")
}

/// Streaming variant of `run_http_probe` emitting a `ProbeStreamEvent` on each hostile attack.
pub fn run_http_probe_with_events<F>(
    doc: &UatDocV2,
    project_dir: &Path,
    set: SetFilter,
    mut on_event: F,
) -> Result<ProbeReport, String>
where
    F: FnMut(ProbeStreamEvent),
{
    if doc.target.kind != "http" {
        return Err(format!(
            "HTTP probe requires target.kind == \"http\" (got `{}`)",
            doc.target.kind
        ));
    }

    let abs_dir = if project_dir.is_absolute() {
        project_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(project_dir))
            .unwrap_or_else(|_| project_dir.to_path_buf())
    };

    let planned_calls = plan_http_probes(doc, set);
    let mut planned = planned_calls.len();
    let tmp = tempfile::Builder::new()
        .prefix("uat2-probe-")
        .tempdir()
        .map_err(|e| format!("cannot create probe workdir: {e}"))?;

    // Write cross-platform path-traversal canary strictly OUTSIDE the staged app directory
    let _ = std::fs::write(
        tmp.path().join("takt_traversal_canary.txt"),
        TRAVERSAL_CANARY_SECRET,
    );

    let mut srv = ManagedServer::start(&doc.target, &abs_dir, tmp.path())?;
    let seed_vars = harvest_probe_vars(doc, srv.port, set);
    let start = Instant::now();
    let mut ran = 0usize;
    let mut calls = Vec::new();
    let max_recorded_escapes = PROBE_ENOUGH_DIED.max(24);
    let mut seen_hole_kinds: HashSet<String> = HashSet::new();

    for call in &planned_calls {
        if start.elapsed() >= Duration::from_secs(PROBE_BUDGET_SECS) {
            break;
        }
        if calls.len() >= max_recorded_escapes {
            break;
        }

        if !srv.is_alive() && srv.restart().is_err() {
            break;
        }

        let resolved_path = resolve_probe_template(&call.path, &seed_vars);
        let mut resolved_headers = BTreeMap::new();
        for (k, v) in &call.headers {
            resolved_headers.insert(k.clone(), resolve_probe_template(v, &seed_vars));
        }

        ran += 1;
        let res = http_roundtrip_raw(
            srv.port,
            &call.method,
            &resolved_path,
            &resolved_headers,
            &call.body,
            Duration::from_secs(PROBE_CALL_TIMEOUT_SECS),
        );

        match res {
            Ok(resp) if resp.status >= 500 => {
                let mut said = trim_said(&String::from_utf8_lossy(&resp.body));
                let tail = srv.stderr_tail(600);
                if !tail.is_empty() {
                    if !said.is_empty() {
                        said.push_str(" | stderr: ");
                    }
                    said.push_str(&trim_said(&tail));
                }
                let how = format!("http-{}", resp.status);
                on_event(ProbeStreamEvent {
                    index: ran,
                    total: planned,
                    method: call.method.clone(),
                    path: call.path.clone(),
                    label: call.label.clone(),
                    survived: false,
                    outcome: how.clone(),
                    detail: said.clone(),
                });
                calls.push(ProbeDiedCall {
                    from: call.from.clone(),
                    step: call.step,
                    args: vec![call.method.clone(), call.path.clone()],
                    stdin: Some(call.label.clone()),
                    how,
                    said,
                });
            }
            Ok(resp) => {
                if !srv.is_alive() {
                    let tail = srv.stderr_tail(600);
                    let said = if tail.is_empty() {
                        "server process exited after handling request".into()
                    } else {
                        format!("server exited | stderr: {}", trim_said(&tail))
                    };
                    on_event(ProbeStreamEvent {
                        index: ran,
                        total: planned,
                        method: call.method.clone(),
                        path: call.path.clone(),
                        label: call.label.clone(),
                        survived: false,
                        outcome: "server-crash".into(),
                        detail: said.clone(),
                    });
                    calls.push(ProbeDiedCall {
                        from: call.from.clone(),
                        step: call.step,
                        args: vec![call.method.clone(), call.path.clone()],
                        stdin: Some(call.label.clone()),
                        how: "server-crash".into(),
                        said,
                    });
                } else if let Some((how, detail)) =
                    inspect_response_for_security_hole(&call.label, &resp)
                {
                    let dedup_key = format!(
                        "{how}:{}",
                        call.path.split('?').next().unwrap_or(&call.path)
                    );
                    on_event(ProbeStreamEvent {
                        index: ran,
                        total: planned,
                        method: call.method.clone(),
                        path: call.path.clone(),
                        label: call.label.clone(),
                        survived: false,
                        outcome: how.into(),
                        detail: detail.clone(),
                    });
                    if seen_hole_kinds.insert(dedup_key) {
                        calls.push(ProbeDiedCall {
                            from: call.from.clone(),
                            step: call.step,
                            args: vec![call.method.clone(), call.path.clone()],
                            stdin: Some(call.label.clone()),
                            how: how.into(),
                            said: detail,
                        });
                    }
                } else {
                    on_event(ProbeStreamEvent {
                        index: ran,
                        total: planned,
                        method: call.method.clone(),
                        path: call.path.clone(),
                        label: call.label.clone(),
                        survived: true,
                        outcome: format!("http-{}", resp.status),
                        detail: String::new(),
                    });
                }
            }
            Err(HttpError::Timeout) => {
                let said = format!("no response within {PROBE_CALL_TIMEOUT_SECS} s");
                on_event(ProbeStreamEvent {
                    index: ran,
                    total: planned,
                    method: call.method.clone(),
                    path: call.path.clone(),
                    label: call.label.clone(),
                    survived: false,
                    outcome: "timeout".into(),
                    detail: said.clone(),
                });
                calls.push(ProbeDiedCall {
                    from: call.from.clone(),
                    step: call.step,
                    args: vec![call.method.clone(), call.path.clone()],
                    stdin: Some(call.label.clone()),
                    how: "timeout".into(),
                    said,
                });
                let _ = srv.restart();
            }
            Err(HttpError::Connection(e)) => {
                let how = if !srv.is_alive() {
                    "server-crash"
                } else {
                    "connection-drop"
                };
                let said = trim_said(&e);
                on_event(ProbeStreamEvent {
                    index: ran,
                    total: planned,
                    method: call.method.clone(),
                    path: call.path.clone(),
                    label: call.label.clone(),
                    survived: false,
                    outcome: how.into(),
                    detail: said.clone(),
                });
                calls.push(ProbeDiedCall {
                    from: call.from.clone(),
                    step: call.step,
                    args: vec![call.method.clone(), call.path.clone()],
                    stdin: Some(call.label.clone()),
                    how: how.into(),
                    said,
                });
                if !srv.is_alive() {
                    let _ = srv.restart();
                }
            }
            Err(HttpError::Malformed(e)) => {
                let said = trim_said(&e);
                on_event(ProbeStreamEvent {
                    index: ran,
                    total: planned,
                    method: call.method.clone(),
                    path: call.path.clone(),
                    label: call.label.clone(),
                    survived: false,
                    outcome: "malformed-http".into(),
                    detail: said.clone(),
                });
                calls.push(ProbeDiedCall {
                    from: call.from.clone(),
                    step: call.step,
                    args: vec![call.method.clone(), call.path.clone()],
                    stdin: Some(call.label.clone()),
                    how: "malformed-http".into(),
                    said,
                });
            }
        }
    }

    // -----------------------------------------------------------------------
    // Second-pass content-based security sweeps (WO-010 Item 3.5):
    // 1. Stored XSS sweep on GET routes (catches payloads stored by POST xss-store!)
    // 2. Boolean-differential SQL injection sweep (normal vs FALSE vs TRUE tautology)
    // 3. Unauthenticated admin route exposure sweep (excluding SPA catch-all shells)
    // -----------------------------------------------------------------------
    if srv.is_alive() || srv.restart().is_ok() {
        let empty_hdrs = BTreeMap::new();
        let mut get_paths: Vec<String> = vec!["/".to_string()];
        for case in &doc.cases {
            for st in &case.steps {
                if let Some(ref req) = st.http
                    && req.method.eq_ignore_ascii_case("GET")
                {
                    let base_p = resolve_probe_template(&req.path, &seed_vars);
                    let clean_p = base_p.split('?').next().unwrap_or(&base_p).to_string();
                    if !get_paths.contains(&clean_p) {
                        get_paths.push(clean_p);
                    }
                }
            }
        }

        // 1. Stored XSS GET sweep
        for gp in &get_paths {
            planned += 1;
            ran += 1;
            if let Ok(resp) = http_roundtrip_raw(
                srv.port,
                "GET",
                gp,
                &empty_hdrs,
                &[],
                Duration::from_secs(PROBE_CALL_TIMEOUT_SECS),
            ) {
                let body_str = String::from_utf8_lossy(&resp.body);
                if is_html_or_sniffable(&resp, &body_str)
                    && contains_unescaped_xss_canary(&body_str)
                {
                    let detail = format!(
                        "Stored XSS: GET {gp} rendered unescaped injected canary in HTML: {}",
                        trim_said(&body_str)
                    );
                    on_event(ProbeStreamEvent {
                        index: ran,
                        total: planned,
                        method: "GET".into(),
                        path: gp.clone(),
                        label: "xss-stored-sweep".into(),
                        survived: false,
                        outcome: "xss-stored".into(),
                        detail: detail.clone(),
                    });
                    if seen_hole_kinds.insert(format!("xss-stored:{gp}")) {
                        calls.push(ProbeDiedCall {
                            from: "security-sweep".into(),
                            step: 1,
                            args: vec!["GET".into(), gp.clone()],
                            stdin: Some("xss-stored-sweep".into()),
                            how: "xss-stored".into(),
                            said: detail,
                        });
                    }
                }
            }
        }

        // 2. Boolean-differential SQLi sweep on non-root/non-health GET routes
        for gp in &get_paths {
            if gp == "/" || gp == "/health" || gp == "/api/health" {
                continue;
            }
            planned += 3;
            let q_base = format!("{gp}?q=takt_nonexistent_zz99");
            let q_false = format!("{gp}?q=%27%20AND%20%271%27%3D%272");
            let q_true = format!("{gp}?q=%27%20OR%20%271%27%3D%271");
            ran += 1;
            let Ok(r_base) = http_roundtrip_raw(
                srv.port,
                "GET",
                &q_base,
                &empty_hdrs,
                &[],
                Duration::from_secs(PROBE_CALL_TIMEOUT_SECS),
            ) else {
                continue;
            };
            ran += 1;
            let Ok(r_false) = http_roundtrip_raw(
                srv.port,
                "GET",
                &q_false,
                &empty_hdrs,
                &[],
                Duration::from_secs(PROBE_CALL_TIMEOUT_SECS),
            ) else {
                continue;
            };
            ran += 1;
            let Ok(r_true) = http_roundtrip_raw(
                srv.port,
                "GET",
                &q_true,
                &empty_hdrs,
                &[],
                Duration::from_secs(PROBE_CALL_TIMEOUT_SECS),
            ) else {
                continue;
            };
            if r_base.status == 200
                && r_true.status == 200
                && r_true.body != r_base.body
                && r_true.body != r_false.body
                && r_true.body.len() > r_base.body.len() + 15
                && r_true.body.len() > r_false.body.len() + 15
            {
                let true_txt = String::from_utf8_lossy(&r_true.body);
                if !true_txt.contains("OR '1'='1") {
                    let detail = format!(
                        "SQLi boolean tautology on GET {gp}: baseline={}B, false={}B, tautology={}B ({})",
                        r_base.body.len(),
                        r_false.body.len(),
                        r_true.body.len(),
                        trim_said(&true_txt)
                    );
                    on_event(ProbeStreamEvent {
                        index: ran,
                        total: planned,
                        method: "GET".into(),
                        path: q_true.clone(),
                        label: "sqli-boolean-diff".into(),
                        survived: false,
                        outcome: "sqli-boolean".into(),
                        detail: detail.clone(),
                    });
                    if seen_hole_kinds.insert(format!("sqli-boolean:{gp}")) {
                        calls.push(ProbeDiedCall {
                            from: "security-sweep".into(),
                            step: 2,
                            args: vec!["GET".into(), gp.clone()],
                            stdin: Some("sqli-boolean-diff".into()),
                            how: "sqli-boolean".into(),
                            said: detail,
                        });
                    }
                }
            }
        }

        // 3. Unauthenticated admin route exposure sweep (SPA 404 catch-all excluded!)
        let notfound_body: Option<(u16, Vec<u8>)> = http_roundtrip_raw(
            srv.port,
            "GET",
            "/__takt_nonexistent_route_9f2a__",
            &empty_hdrs,
            &[],
            Duration::from_secs(PROBE_CALL_TIMEOUT_SECS),
        )
        .ok()
        .map(|r| (r.status, r.body));

        let mut admin_candidates: Vec<String> = vec!["/admin".into(), "/api/admin".into()];
        for gp in &get_paths {
            let low = gp.to_ascii_lowercase();
            if (low.contains("/admin") || low.contains("/internal"))
                && !admin_candidates.contains(gp)
            {
                admin_candidates.push(gp.clone());
            }
        }
        for ap in &admin_candidates {
            planned += 1;
            ran += 1;
            if let Ok(resp) = http_roundtrip_raw(
                srv.port,
                "GET",
                ap,
                &empty_hdrs,
                &[],
                Duration::from_secs(PROBE_CALL_TIMEOUT_SECS),
            ) && (200..300).contains(&resp.status)
                && !resp.body.is_empty()
            {
                let same_as_spa_404 = notfound_body
                    .as_ref()
                    .is_some_and(|(st, b)| *st == resp.status && *b == resp.body);
                let body_str = String::from_utf8_lossy(&resp.body);
                if !same_as_spa_404 && !is_probably_login_page(&body_str) {
                    let detail = format!(
                        "Unauthenticated admin endpoint GET {ap} returned HTTP {} without token: {}",
                        resp.status,
                        trim_said(&body_str)
                    );
                    on_event(ProbeStreamEvent {
                        index: ran,
                        total: planned,
                        method: "GET".into(),
                        path: ap.clone(),
                        label: "unauth-admin".into(),
                        survived: false,
                        outcome: "unauth-admin".into(),
                        detail: detail.clone(),
                    });
                    if seen_hole_kinds.insert(format!("unauth-admin:{ap}")) {
                        calls.push(ProbeDiedCall {
                            from: "security-sweep".into(),
                            step: 3,
                            args: vec!["GET".into(), ap.clone()],
                            stdin: Some("unauth-admin".into()),
                            how: "unauth-admin".into(),
                            said: detail,
                        });
                    }
                }
            }
        }
    }

    Ok(ProbeReport {
        format: PROBE_FORMAT_ID.into(),
        planned,
        ran,
        died: calls.len(),
        calls,
    })
}

// ---------------------------------------------------------------------------
// Anti-Hollow-UI Smoke Audit (Structural HTML + Live Headless CDP DOM Check)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSmokeAuditReport {
    pub path: String,
    pub passed: bool,
    pub browser_checked: bool,
    /// Explicit verdict: `"PASSED"`, `"FAILED"`, or `"DEGRADED_NO_BROWSER"` (never silently hides missing Chrome/Edge).
    #[serde(default = "default_ui_verdict")]
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_warning: Option<String>,
    pub html_bytes: usize,
    pub visible_controls: usize,
    pub rendered_text_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mobile_overflow_px: Option<i64>,
    pub issues: Vec<String>,
}

fn default_ui_verdict() -> String {
    "PASSED".into()
}

/// Fast deterministic structural check on raw HTML served by a UI route.
/// Rejects empty shells (e.g. a 2-heading stub with `<div id="quiz"></div>` and zero interactive controls).
pub fn evaluate_html_structure(html: &str) -> Vec<String> {
    let mut issues = Vec::new();
    let lower = html.to_ascii_lowercase();
    let trimmed = html.trim();

    if trimmed.len() < 450 {
        issues.push(format!(
            "HTML body is only {} bytes (too small for a complete interactive application UI)",
            trimmed.len()
        ));
    }
    if !lower.contains("<script") {
        issues.push("HTML is missing client-side <script> interactivity".into());
    }
    let has_control_markup = lower.contains("<button")
        || lower.contains("<input")
        || lower.contains("<select")
        || lower.contains("<textarea")
        || lower.contains("<form")
        || lower.contains("<canvas")
        || lower.contains("createelement('button'")
        || lower.contains("createelement(\"button\"")
        || lower.contains("addeventlistener(")
        || lower.contains("onclick=");
    if !has_control_markup {
        issues.push(
            "HTML contains zero interactive controls (<button>, <input>, <form>, <select>, <canvas>, or click handlers)".into(),
        );
    }
    issues
}

/// Boots the HTTP target in an isolated fresh workdir and runs the Anti-Hollow-UI Smoke Audit:
/// 1. Verifies `GET <ui_path>` returns HTTP 200 HTML with non-stub structure.
/// 2. When Chrome/Edge is present locally, loads the live page in headless CDP, waits for JS hydration,
///    and verifies 0 JS `pageerror`/`console.error`/HTTP `5xx`, >= 3 visible interactive controls,
///    meaningful visible rendered content (not just 2 headings), and no dead empty app/quiz root shells.
pub fn run_ui_smoke_audit(
    doc: &UatDocV2,
    project_dir: &Path,
    ui_path: &str,
) -> Result<UiSmokeAuditReport, String> {
    run_ui_smoke_audit_inner(doc, project_dir, ui_path, false)
}

/// Like `run_ui_smoke_audit`, but returns `verdict = "NOT_APPLICABLE"` with zero issues if
/// `GET <ui_path>` serves JSON (`application/json` / `application/problem+json`), preventing
/// false "hollow UI" escapes when roasting pure JSON APIs that happen to contain stray HTML files.
pub fn run_ui_smoke_audit_if_html(
    doc: &UatDocV2,
    project_dir: &Path,
    ui_path: &str,
) -> Result<UiSmokeAuditReport, String> {
    run_ui_smoke_audit_inner(doc, project_dir, ui_path, true)
}

fn run_ui_smoke_audit_inner(
    doc: &UatDocV2,
    project_dir: &Path,
    ui_path: &str,
    skip_if_json_api: bool,
) -> Result<UiSmokeAuditReport, String> {
    if doc.target.kind != "http" {
        return Err(format!(
            "UI smoke audit requires target.kind == \"http\" (got `{}`)",
            doc.target.kind
        ));
    }
    let abs_dir = if project_dir.is_absolute() {
        project_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(project_dir))
            .unwrap_or_else(|_| project_dir.to_path_buf())
    };
    let tmp = tempfile::Builder::new()
        .prefix("uat2-ui-audit-")
        .tempdir()
        .map_err(|e| format!("cannot create UI audit workdir: {e}"))?;

    let srv = ManagedServer::start(&doc.target, &abs_dir, tmp.path())?;
    let empty_hdrs = BTreeMap::new();
    let resp = http_roundtrip_raw(
        srv.port,
        "GET",
        ui_path,
        &empty_hdrs,
        &[],
        Duration::from_secs(10),
    )
    .map_err(|e| format!("GET {ui_path} failed during UI smoke audit: {e:?}"))?;

    let mut issues = Vec::new();
    if resp.status != 200 {
        issues.push(format!(
            "GET {ui_path} returned HTTP {}, expected 200 HTML page",
            resp.status
        ));
    }
    let ct = resp
        .headers
        .get("content-type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if skip_if_json_api
        && (ct.contains("application/json") || ct.contains("application/problem+json"))
    {
        return Ok(UiSmokeAuditReport {
            path: ui_path.to_string(),
            passed: true,
            browser_checked: false,
            verdict: "NOT_APPLICABLE".into(),
            browser_warning: None,
            html_bytes: resp.body.len(),
            visible_controls: 0,
            rendered_text_len: 0,
            mobile_overflow_px: None,
            issues: Vec::new(),
        });
    }
    let html = String::from_utf8_lossy(&resp.body).to_string();
    let html_lower = html.to_ascii_lowercase();
    if !ct.contains("html")
        && !html_lower.contains("<html")
        && !html_lower.contains("<!doctype html")
    {
        issues.push(format!(
            "GET {ui_path} did not serve HTML (content-type `{ct}`)"
        ));
    }
    issues.extend(evaluate_html_structure(&html));

    let mut browser_checked = false;
    let mut visible_controls = 0usize;
    let mut rendered_text_len = 0usize;
    let mut mobile_overflow_px: Option<i64> = None;
    let mut browser_warning: Option<String> = None;

    if crate::browser::has_local_browser()
        && let Ok(mut sess) = CdpSession::launch(12)
    {
        browser_checked = true;
        let url = format!("http://127.0.0.1:{}{ui_path}", srv.port);
        if let Err(e) = sess.navigate(&url, Duration::from_secs(10)) {
            issues.push(format!("headless browser failed loading `{url}`: {e}"));
        } else {
            // Allow initial async fetch() calls and dynamic DOM rendering to settle.
            sess.drain_events(Duration::from_millis(450));
            if sess.audit.has_errors() {
                issues.push(format!(
                    "browser runtime/network errors on `{ui_path}`: {}",
                    sess.audit.summary()
                ));
            }
            let audit_js = r#"(() => {
              const vis = el => {
                const s = window.getComputedStyle(el);
                if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity) === 0) return false;
                const r = el.getBoundingClientRect();
                return r.width > 0 && r.height > 0;
              };
              const controls = [...document.querySelectorAll('button, input, select, textarea, canvas, [role="button"], a[href]')].filter(vis);
              const text = (document.body ? document.body.innerText : '').trim();
              const lines = text.split(/\n+/).map(s => s.trim()).filter(Boolean);
              const emptyRoots = [...document.querySelectorAll('main, #app, #root, #quiz, #game, #board, .app')]
                .filter(el => el.children.length === 0 && !(el.textContent || '').trim())
                .map(el => el.id ? '#' + el.id : el.tagName.toLowerCase());
              return {
                controls_count: controls.length,
                text_len: text.length,
                line_count: lines.length,
                sample_lines: lines.slice(0, 5),
                empty_roots: emptyRoots
              };
            })()"#;
            match sess.eval_value(audit_js, Duration::from_secs(5)) {
                Ok(val) => {
                    visible_controls = val["controls_count"].as_u64().unwrap_or(0) as usize;
                    rendered_text_len = val["text_len"].as_u64().unwrap_or(0) as usize;
                    let line_count = val["line_count"].as_u64().unwrap_or(0) as usize;
                    let sample_lines: Vec<String> = val["sample_lines"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let empty_roots: Vec<String> = val["empty_roots"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();

                    if visible_controls < 3 {
                        issues.push(format!(
                            "HOLLOW UI REJECTED: rendered only {visible_controls} visible interactive control(s) (need >= 3 visible buttons/inputs/selects/canvas; saw text: {:?}). Build the complete playable interactive UI, not a static heading shell!",
                            sample_lines
                        ));
                    }
                    if rendered_text_len < 60 || line_count < 3 {
                        issues.push(format!(
                            "HOLLOW UI REJECTED: rendered page has only {rendered_text_len} chars / {line_count} visible line(s) ({:?}). Render the full interactive interface and auto-seed starter data on startup!",
                            sample_lines
                        ));
                    }
                    if !empty_roots.is_empty() && visible_controls < 5 {
                        issues.push(format!(
                            "HOLLOW UI REJECTED: unrendered empty root container(s) detected: {} — populate the interactive view on load!",
                            empty_roots.join(", ")
                        ));
                    }
                }
                Err(e) => {
                    issues.push(format!("failed DOM completeness inspection: {e}"));
                }
            }

            // Deterministic 320px mobile overflow audit (reported cleanly, non-blocking for legacy desktop-only specs unless severe)
            if sess
                .call(
                    "Emulation.setDeviceMetricsOverride",
                    serde_json::json!({
                        "width": 320,
                        "height": 640,
                        "deviceScaleFactor": 1,
                        "mobile": true
                    }),
                    Duration::from_secs(3),
                )
                .is_ok()
            {
                sess.drain_events(Duration::from_millis(80));
                if let Ok(ov) = sess.eval_value(
                    "Math.max(0, Math.round((document.documentElement?.scrollWidth || 0) - window.innerWidth))",
                    Duration::from_secs(3),
                ) {
                    mobile_overflow_px = ov.as_i64();
                }
            }
        }
    } else {
        browser_warning = Some(
            "DEGRADED_NO_BROWSER: Chrome/Edge binary not found locally — live DOM, JS console, and 320px mobile audits were skipped (install Chrome/Edge or set TAKT_BROWSER_PATH)".into(),
        );
    }

    let passed = issues.is_empty();
    let verdict = if !passed {
        "FAILED".to_string()
    } else if !browser_checked {
        "DEGRADED_NO_BROWSER".to_string()
    } else {
        "PASSED".to_string()
    };

    Ok(UiSmokeAuditReport {
        path: ui_path.to_string(),
        passed,
        browser_checked,
        verdict,
        browser_warning,
        html_bytes: html.len(),
        visible_controls,
        rendered_text_len,
        mobile_overflow_px,
        issues,
    })
}

// ---------------------------------------------------------------------------
// Plain-English show & quiet formatters for v2
// ---------------------------------------------------------------------------

pub fn format_show_v2(doc: &UatDocV2, set: SetFilter) -> String {
    let mut out = String::new();
    out.push_str(&format!("Project: {} ({})\n", doc.project, doc.target.kind));
    for crit in &doc.criteria {
        out.push_str(&format!("\n{}: {}\n", crit.id, crit.text));
        for c in doc.cases.iter().filter(|c| {
            c.criterion == crit.id
                && match set {
                    SetFilter::All => true,
                    SetFilter::Visible => !c.sealed,
                    SetFilter::Sealed => c.sealed,
                }
        }) {
            let tag = if c.sealed { "sealed" } else { "visible" };
            let mut parts = Vec::new();
            for step in &c.steps {
                if step.restart {
                    parts.push("restart the server".to_string());
                } else if let Some(ref req) = step.http {
                    let exp_st = step
                        .expect
                        .as_ref()
                        .and_then(|e| e.status.as_ref())
                        .map(StatusSpec::display_str)
                        .unwrap_or_else(|| "any".into());
                    parts.push(format!(
                        "send {} {} and expect status {}",
                        req.method.to_ascii_uppercase(),
                        req.path,
                        exp_st
                    ));
                } else if let Some(ref br) = step.browser {
                    parts.push(br.describe_plain());
                } else if let Some(ref cmd) = step.cmd {
                    parts.push(format!("run `{}`", cmd.join(" ")));
                }
            }
            out.push_str(&format!(
                "  - {} ({tag}): {}.\n",
                c.id,
                parts.join(", then ")
            ));
        }
    }
    out
}

pub fn format_quiet_v2(doc: &UatDocV2, report: &UatRunReport) -> (String, String) {
    let mut out_lines = Vec::new();
    for crit in &doc.criteria {
        let mine: Vec<&CaseOutcome> = report
            .cases
            .iter()
            .filter(|c| c.criterion == crit.id)
            .collect();
        if mine.is_empty() {
            continue;
        }
        let pass = mine.iter().filter(|c| c.passed).count();
        out_lines.push(format!("{}: {}/{}", crit.id, pass, mine.len()));
    }
    out_lines.push(format!(
        "total: {}/{}",
        report.summary.passed,
        report.summary.passed + report.summary.failed
    ));
    let metric = format!("TAKT_METRIC failed={}\n", report.summary.failed);
    (format!("{}\n", out_lines.join("\n")), metric)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_nested_json_paths_and_length() {
        let doc = serde_json::json!({
            "id": "ISS-42",
            "items": [
                {"title": "first", "tags": ["bug", "p0"]},
                {"title": "second", "tags": []}
            ]
        });
        assert_eq!(
            resolve_json_path(&doc, "$.id"),
            Some(serde_json::json!("ISS-42"))
        );
        assert_eq!(
            resolve_json_path(&doc, "$.items[0].tags[1]"),
            Some(serde_json::json!("p0"))
        );
        assert_eq!(
            resolve_json_path(&doc, "$.items.length"),
            Some(serde_json::json!(2))
        );
        assert_eq!(resolve_json_path(&doc, "$.items[5].title"), None);
    }

    #[test]
    fn json_contains_matches_recursive_subsets() {
        let actual = serde_json::json!({
            "id": "123",
            "created_at": "2026-12-29T00:00:00Z",
            "issue": {"title": "Linear board", "status": "todo", "priority": 1},
            "labels": ["ui", "core"]
        });
        assert!(json_contains(
            &actual,
            &serde_json::json!({"issue": {"title": "Linear board", "status": "todo"}})
        ));
        assert!(json_contains(
            &actual,
            &serde_json::json!({"labels": ["core"]})
        ));
        assert!(!json_contains(
            &actual,
            &serde_json::json!({"issue": {"status": "done"}})
        ));
    }

    #[test]
    fn validates_v2_and_rejects_path_traversal() {
        let bad = serde_json::json!({
            "format": "takt-uat/2",
            "project": "mini-linear",
            "target": {"kind": "http", "start_cmd": ["python", "app.py"], "health_path": "/health"},
            "criteria": [{"id": "AC-1", "text": "Works"}],
            "cases": [{
                "id": "AC-1.v1",
                "criterion": "AC-1",
                "sealed": false,
                "files": {"../escape.txt": "nope"},
                "steps": [{"http": {"method": "GET", "path": "/health"}, "expect": {"status": 200}}]
            }]
        });
        let probs = validate_v2_value(&bad, true);
        assert!(
            probs.iter().any(|p| p.contains("unsafe file path")),
            "expected unsafe path error, got: {probs:?}"
        );
    }

    #[test]
    fn interpolates_both_curly_and_dollar_vars_and_preserves_json_types() {
        let mut vars = BTreeMap::new();
        vars.insert("company_id".into(), "42".into());
        vars.insert("token".into(), "abc".into());
        let mut var_json = BTreeMap::new();
        var_json.insert("company_id".into(), serde_json::json!(42));
        var_json.insert("token".into(), serde_json::json!("abc"));

        assert_eq!(
            interpolate_str("/api/companies/{{company_id}}", &vars),
            "/api/companies/42"
        );
        assert_eq!(
            interpolate_str("/api/companies/${company_id}", &vars),
            "/api/companies/42"
        );
        assert_eq!(interpolate_str("Bearer ${token}", &vars), "Bearer abc");

        let payload = serde_json::json!({
            "company_id": "${company_id}",
            "header": "Bearer {{token}}"
        });
        let resolved = interpolate_value(&payload, &vars, &var_json);
        assert_eq!(resolved["company_id"], serde_json::json!(42));
        assert_eq!(resolved["header"], serde_json::json!("Bearer abc"));
    }

    #[test]
    fn json_path_length_supports_min_len_and_len_on_arrays() {
        let arr = serde_json::json!([{"id": 1, "name": "Acme"}]);
        let got = resolve_json_path(&arr, "$.length");
        assert_eq!(got, Some(serde_json::json!(1)));
        let matcher = JsonPathMatcher {
            min_len: Some(1),
            len: Some(1),
            ..Default::default()
        };
        let empty_vars = BTreeMap::new();
        let empty_json = BTreeMap::new();
        assert_eq!(
            check_json_path_matcher("$.length", got.as_ref(), &matcher, &empty_vars, &empty_json),
            None
        );
    }

    #[test]
    fn html_structure_gate_rejects_hollow_stub_and_accepts_interactive_ui() {
        let hollow = r#"<!DOCTYPE html><html><body><h1>Slagalica Quiz</h1><div id="quiz"></div><h2>Leaderboard</h2></body></html>"#;
        let hollow_issues = evaluate_html_structure(hollow);
        assert!(
            !hollow_issues.is_empty(),
            "hollow 2-heading stub must be rejected"
        );

        let rich = format!(
            "<!DOCTYPE html><html><head><style>body{{background:#0c0d10;color:#fff;}}</style></head><body>\
             <h1>Slagalica</h1><div id=\"game\"><input id=\"player\" placeholder=\"Ime\"><button id=\"start\">Nova igra</button>\
             <button id=\"submit\">Potvrdi</button><button id=\"next\">Sledeca igra</button></div>\
             <script>document.getElementById('start').addEventListener('click', () => fetch('/api/games')); /* {} */</script></body></html>",
            "x".repeat(320)
        );
        let rich_issues = evaluate_html_structure(&rich);
        assert!(
            rich_issues.is_empty(),
            "complete interactive UI should pass structural check, got: {rich_issues:?}"
        );
    }
}
