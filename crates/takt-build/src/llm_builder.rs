//! Built-in AI Milestone Contract Generator & Self-Healing Multi-File Builder (`takt project build` & Admin UI).
//!
//! Turns planned milestones (`M1..MN`) into verified, BLAKE3 guard-locked code using an adaptive
//! self-healing recovery loop that stays in the loop until green (or cleanly cancelled):
//! 1. Generates & validates a `takt-uat/2` contract (visible + sealed cases) if not yet attached
//!    (using WO-009 *Ask again* retry on schema errors).
//! 2. Captures clean workspace source snapshots and enforces a **Monotonic Best-Attempt Ratchet**
//!    so a bad repair attempt can never destroy earlier passing progress.
//! 3. Detects deterministic thrashing (`failure_signature` streak) and runs a multi-tier recovery ladder:
//!    - Tier 0: Focused repair with exact visible failures, server stderr tracebacks, and hostile probe details.
//!    - Tier 1: Clean-context **Root-Cause Analyst** reflection + mandatory anti-loop constraint injection.
//!    - Tier 2: **Automatic Gearbox Escalation** (`gear1_local -> gear2_fast -> gear3_frontier`, strictly
//!      respecting `sovereign = true`) + temperature diversification.
//!    - Tier 3: **Strict Independent Contract Audit** (at most once per run, ONLY on unlocked milestones)
//!      to detect genuine `ARCHITECTURE.md` vs `uat.json` mismatches without ever weakening test coverage
//!      or touching any prior locked guard.
//! 4. Persists resolved lessons in `.takt/project/scars.json` so later milestones (`M2..MN`) never
//!    repeat bugs already cured earlier.
//! 5. Supports continuous autonomous `M1 -> MN` execution (`build_project_all_with_llm`) with live
//!    cancellation (`Arc<AtomicBool>`).

use crate::backend::{format_safe_repair_feedback, strip_sealed_v2};
use crate::capabilities::{
    CapabilitySelection, ResolvedCapabilities, execute_resolved_connector_call_for_config,
    format_connectors_prompt_section, format_skills_prompt_section, parse_connector_calls,
    resolve_capabilities,
};
use crate::model::now_rfc3339_utc;
use crate::project::{
    MilestoneStatus, MilestoneVerificationReport, StackProfile, attach_milestone_uat, load_project,
    next_ready_milestone, project_meta_dir, verify_milestone,
};
use crate::prompts::{append_correction, extract_json_object};
use crate::runner::{gear_name_to_enum, validate_sovereign_and_gears};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use takt_core::{Gear, TaktConfig};
use takt_router::{ChatMessage, GearboxRouter};
use takt_uat::{SetFilter, format_show_v2, load_and_validate_v2, validate_v2_value};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveLogEvent {
    pub ts: String,
    pub stage: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl LiveLogEvent {
    pub fn new(stage: &str, message: impl Into<String>, detail: Option<String>) -> Self {
        Self {
            ts: now_rfc3339_utc(),
            stage: stage.to_string(),
            message: message.into(),
            detail,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MilestoneBuildOptions {
    /// Adaptive self-healing attempt ceiling (default: 10).
    pub max_attempts: usize,
    /// Run HTTP Hostile Probe on HTTP milestones (default: true).
    pub run_probe: bool,
    /// Optional human-in-the-loop hint injected into coding & repair prompts.
    pub user_hint: Option<String>,
    /// Optional explicit gear override (`gear1_local`, `gear2_fast`, `gear3_frontier`).
    pub gear_override: Option<String>,
    /// Automatically escalate gear on thrashing when `sovereign == false` (default: true).
    pub auto_escalate: bool,
    /// Allow contract audit only when explicitly authorized by the owner (default: false — NEVER auto-rewrite contracts).
    pub allow_contract_heal: bool,
    /// Cooperative cancellation flag triggered by the UI Stop button or Ctrl-C.
    pub cancel: Option<Arc<AtomicBool>>,
    /// Inline pinned/muted Skills & Connectors overrides for this run.
    pub capabilities: CapabilitySelection,
}

impl Default for MilestoneBuildOptions {
    fn default() -> Self {
        Self {
            max_attempts: 10,
            run_probe: true,
            user_hint: None,
            gear_override: None,
            auto_escalate: true,
            allow_contract_heal: false,
            cancel: None,
            capabilities: CapabilitySelection::default(),
        }
    }
}

impl MilestoneBuildOptions {
    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmMilestoneBuildReport {
    pub milestone_id: String,
    pub attempts: usize,
    pub files_written: Vec<String>,
    pub verification: Option<MilestoneVerificationReport>,
    pub accepted: bool,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub escalations: usize,
    #[serde(default)]
    pub contract_healed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectBuildAllReport {
    pub completed: Vec<LlmMilestoneBuildReport>,
    pub all_accepted: bool,
    pub cancelled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<String>,
}

// ---------------------------------------------------------------------------
// Project Scar Memory (backed by versioned SQLite WAL `takt-scars::ScarStore`)
// Retires the legacy flat `.takt/project/scars.json` with one-time auto-migration.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectScar {
    pub milestone_id: String,
    pub signature: String,
    pub lesson: String,
    pub source: String,
    pub recorded_at: String,
}

fn legacy_project_scars_path(project_dir: &Path) -> std::path::PathBuf {
    project_meta_dir(project_dir).join("scars.json")
}

fn open_migrated_scar_store(project_dir: &Path) -> Option<takt_scars::ScarStore> {
    let store = takt_scars::ScarStore::open(project_dir).ok()?;
    let legacy = legacy_project_scars_path(project_dir);
    if legacy.is_file() {
        if let Ok(raw) = std::fs::read_to_string(&legacy)
            && let Ok(list) = serde_json::from_str::<Vec<ProjectScar>>(&raw)
        {
            for s in list {
                let _ = store.record_scar(&s.milestone_id, &s.signature, &s.lesson, &s.source);
            }
        }
        let _ = std::fs::remove_file(&legacy);
    }
    Some(store)
}

pub fn load_project_scars(project_dir: &Path) -> Vec<ProjectScar> {
    let Some(store) = open_migrated_scar_store(project_dir) else {
        return Vec::new();
    };
    let Ok(scars) = store.list_all_active(40) else {
        return Vec::new();
    };
    scars
        .into_iter()
        .map(|s| ProjectScar {
            milestone_id: s.symbol_scope,
            signature: s.error_signature,
            lesson: s.lesson,
            source: s.source,
            recorded_at: chrono::DateTime::from_timestamp(s.valid_from, 0)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_default(),
        })
        .collect()
}

pub fn record_project_scar(
    project_dir: &Path,
    milestone_id: &str,
    signature: &str,
    lesson: &str,
    source: &str,
) {
    let clean: String = lesson.trim().chars().take(320).collect();
    if clean.is_empty() {
        return;
    }
    if let Some(store) = open_migrated_scar_store(project_dir) {
        let _ = store.record_scar(milestone_id, signature, &clean, source);
    }
}

fn format_project_scars_section(project_dir: &Path) -> String {
    let scars = load_project_scars(project_dir);
    if scars.is_empty() {
        return String::new();
    }
    let mut out =
        String::from("\n## Project Scar Memory (Lessons Already Learned — DO NOT Repeat)\n");
    for s in scars.iter().rev().take(8) {
        out.push_str(&format!(
            "- [{} / {}] {}\n",
            s.milestone_id, s.source, s.lesson
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// Workspace Snapshot & Monotonic Best-Attempt Ratchet
// ---------------------------------------------------------------------------

fn is_snapshot_excluded(rel_norm: &str) -> bool {
    rel_norm == ".takt"
        || rel_norm.starts_with(".takt/")
        || rel_norm == ".git"
        || rel_norm.starts_with(".git/")
        || rel_norm.starts_with("target/")
        || rel_norm.starts_with("node_modules/")
        || rel_norm.starts_with("__pycache__/")
        || rel_norm.contains("/__pycache__/")
        || rel_norm.starts_with(".venv/")
        || rel_norm.ends_with(".pyc")
        || rel_norm.ends_with(".sqlite")
        || rel_norm.ends_with(".sqlite-wal")
        || rel_norm.ends_with(".sqlite-shm")
        || rel_norm.ends_with(".db")
}

pub fn capture_source_snapshot(project_dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut snap = BTreeMap::new();
    for entry in WalkDir::new(project_dir).min_depth(1).sort_by_file_name() {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(project_dir) else {
            continue;
        };
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if is_snapshot_excluded(&rel_s) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(entry.path())
            && bytes.len() <= 512 * 1024
        {
            snap.insert(rel_s, bytes);
        }
    }
    snap
}

pub fn restore_source_snapshot(project_dir: &Path, snap: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    let current = capture_source_snapshot(project_dir);
    for rel in current.keys() {
        if !snap.contains_key(rel) {
            let _ = std::fs::remove_file(project_dir.join(rel));
        }
    }
    for (rel, bytes) in snap {
        let dst = project_dir.join(rel);
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dst, bytes)?;
    }
    Ok(())
}

/// Strict monotonic verification fitness tuple (higher is strictly better):
/// `(accepted, prior_guards_passed, own_visible_passed, own_sealed_passed, probe_clean, -total_failures)`.
pub fn verification_fitness(
    ver: &MilestoneVerificationReport,
) -> (usize, usize, usize, usize, usize, isize) {
    let acc = usize::from(ver.accepted);
    let guards_ok = ver.prior_guards.iter().filter(|g| g.ok).count();
    let probe_clean = usize::from(ver.probe_died.unwrap_or(0) == 0);
    let total_failed = ver.own_visible_failed
        + ver.own_sealed_failed
        + ver.prior_guards.iter().map(|g| g.failed).sum::<usize>()
        + ver.probe_died.unwrap_or(0);
    (
        acc,
        guards_ok,
        ver.own_visible_passed,
        ver.own_sealed_passed,
        probe_clean,
        -(total_failed as isize),
    )
}

/// Deterministic 16-hex signature of a verification failure used for thrash / stuck-loop detection.
pub fn failure_signature(ver: &MilestoneVerificationReport) -> String {
    let mut material = String::new();
    if let Some(ref why) = ver.refusal_reason {
        material.push_str(why);
        material.push('\n');
    }
    for g in &ver.prior_guards {
        if !g.ok {
            material.push_str(&format!("guard:{}:{}\n", g.milestone_id, g.failed));
        }
    }
    for f in &ver.own_failures {
        if f.starts_with("[visible]") {
            let line = f.lines().next().unwrap_or(f);
            material.push_str(line);
            material.push('\n');
        }
    }
    material.push_str(&format!("sealed_failed={}\n", ver.own_sealed_failed));
    for pf in &ver.probe_failures {
        material.push_str(pf.lines().next().unwrap_or(pf));
        material.push('\n');
    }
    blake3::hash(material.as_bytes()).to_hex().to_string()[..16].to_string()
}

/// Selects the next higher-capability gear when stuck on thrashing.
/// Strictly respects `sovereign = true` (never escalates off `gear1_local` when locked local!).
pub fn next_escalation_gear(cfg: &TaktConfig, current: Gear) -> Option<(Gear, &'static str)> {
    if cfg.general.is_llm_local_only() {
        return None;
    }
    match current {
        Gear::G0Deterministic | Gear::G1Local => {
            if cfg.gearbox.gear2_fast.is_some() {
                Some((Gear::G2FastCloud, "gear2_fast"))
            } else if cfg.gearbox.gear3_frontier.is_some() {
                Some((Gear::G3Frontier, "gear3_frontier"))
            } else {
                None
            }
        }
        Gear::G2FastCloud => {
            if cfg.gearbox.gear3_frontier.is_some() {
                Some((Gear::G3Frontier, "gear3_frontier"))
            } else {
                None
            }
        }
        Gear::G3Frontier => None,
    }
}

fn gear_to_name(gear: Gear) -> &'static str {
    match gear {
        Gear::G0Deterministic | Gear::G1Local => "gear1_local",
        Gear::G2FastCloud => "gear2_fast",
        Gear::G3Frontier => "gear3_frontier",
    }
}

// ---------------------------------------------------------------------------
// Stack Hints & UAT2 Generation / Regeneration
// ---------------------------------------------------------------------------

fn detect_python_bin() -> &'static str {
    for cand in ["python3", "python"] {
        if let Ok(o) = Command::new(cand).arg("--version").output()
            && o.status.success()
            && String::from_utf8_lossy(&o.stdout).starts_with("Python 3")
        {
            return cand;
        }
    }
    "python3"
}

fn default_target_hint(stack: StackProfile) -> String {
    let py = detect_python_bin();
    match stack {
        StackProfile::PythonFastapi => format!(
            "Use target.kind = \"http\" with start_cmd = [\"{py}\", \"-m\", \"uvicorn\", \"app:app\", \"--host\", \"127.0.0.1\", \"--port\", \"${{PORT}}\"], \
             health_path = \"/health\", ready_timeout_s = 25, env = {{ \"DB_PATH\": \"${{WORKDIR}}/app.sqlite\" }}. \
             Implement a genuine FastAPI + Pydantic + SQLite (`sqlite3`) application in `app.py` (with `requirements.txt` listing `fastapi`, `uvicorn`, `pydantic`), \
             persisting state to `DB_PATH` across process restarts and returning clean 4xx JSON on invalid payloads."
        ),
        StackProfile::NodeTsSqlite => {
            "Use target.kind = \"http\" with start_cmd = [\"node\", \"--experimental-strip-types\", \"src/server.ts\", \"${PORT}\"], \
             health_path = \"/health\", ready_timeout_s = 25, env = { \"DB_PATH\": \"${WORKDIR}/app.sqlite\" }. \
             Implement a genuine TypeScript + SQLite HTTP service (`package.json`, `tsconfig.json`, `src/server.ts`) \
             using `node:http` and `node:sqlite` (DatabaseSync) persisting state to `DB_PATH` across restarts."
                .to_string()
        }
        StackProfile::RustAxumSqlite => {
            "Use target.kind = \"http\" with start_cmd = [\"cargo\", \"run\", \"--quiet\", \"--\", \"${PORT}\"], \
             health_path = \"/health\", ready_timeout_s = 90, env = { \"DB_PATH\": \"${WORKDIR}/app.sqlite\" }. \
             Implement a genuine Rust Axum + Tokio + SQLite (`rusqlite`) HTTP service in `Cargo.toml` \
             (with `axum`, `tokio`, `serde`, `serde_json`, `rusqlite` bundled) and `src/main.rs`, \
             persisting state to `DB_PATH` across restarts and returning orderly 4xx JSON on malformed input."
                .to_string()
        }
        StackProfile::RustCli => {
            "Use target.kind = \"command\" with cmd = [\"cargo\", \"test\"] or direct binary invocation."
                .to_string()
        }
        StackProfile::Repo => {
            "This is an existing multi-service or monorepo codebase. Preserve the repository's existing layout, \
             build scripts, migrations, and package manifests. Use target.kind = \"http\" (against the service's \
             real start command) or target.kind = \"command\" (against existing test/verification commands) and \
             make strictly surgical edits guided by the Repo AST Graph Capsule."
                .to_string()
        }
        StackProfile::Custom => format!(
            "Use target.kind = \"http\" with start_cmd = [\"{py}\", \"app.py\", \"${{PORT}}\"], \
             health_path = \"/health\", env = {{ \"DB_PATH\": \"${{WORKDIR}}/app.sqlite\" }} (stdlib/custom zero-dependency server)."
        ),
    }
}

const UAT2_GEN_SYSTEM: &str = "\
TAKT-BUILD-ROLE: milestone_uat2
You write a strict `takt-uat/2` JSON acceptance contract for ONE milestone of a software project.
Return ONLY one valid JSON object matching this EXACT schema:
{
  \"format\": \"takt-uat/2\",
  \"project\": \"<project-name>\",
  \"target\": {
    \"kind\": \"http\",
    \"start_cmd\": [\"python\", \"app.py\", \"${PORT}\"],
    \"health_path\": \"/health\",
    \"ready_timeout_s\": 15,
    \"env\": { \"DB_PATH\": \"${WORKDIR}/app.sqlite\" }
  },
  \"criteria\": [
    { \"id\": \"AC-1\", \"text\": \"Plain sentence describing observable behaviour.\" }
  ],
  \"cases\": [
    {
      \"id\": \"AC-1.v1\",
      \"criterion\": \"AC-1\",
      \"sealed\": false,
      \"steps\": [
        {
          \"http\": { \"method\": \"POST\", \"path\": \"/api/items\", \"json\": { \"title\": \"First\" } },
          \"extract\": { \"item_id\": \"$.id\" },
          \"expect\": { \"status\": 201, \"json_contains\": { \"title\": \"First\" } }
        }
      ]
    },
    {
      \"id\": \"AC-1.s1\",
      \"criterion\": \"AC-1\",
      \"sealed\": true,
      \"steps\": [
        {
          \"http\": { \"method\": \"POST\", \"path\": \"/api/items\", \"json\": { \"title\": \"Survives restart\" } },
          \"expect\": { \"status\": 201 }
        },
        { \"restart\": true },
        {
          \"http\": { \"method\": \"GET\", \"path\": \"/api/items\" },
          \"expect\": { \"status\": 200, \"json_paths\": { \"$.items.length\": { \"equals\": 1 } } }
        }
      ]
    }
  ]
}
RULES:
- Every criterion MUST have at least 1 `sealed: false` (visible) case AND at least 1 `sealed: true` (hidden) case.
- Keep 2-3 criteria and 4-6 total cases (concise, deterministic, fast).
- Each step has EXACTLY ONE of: `http`, `restart: true`, or `cmd`.
- Valid `expect` fields for http: `status` (int or \"2xx\"/\"4xx\"), `json_equals`, `json_contains`, `json_paths` (keys start with `$.` or `$`, matchers: `exists`, `not_empty`, `equals`, `contains`, `len`, `min_len`), `body` (`{\"contains\": [\"substr1\", \"substr2\"]}` or `{\"equals\": \"...\"}`), `headers` (`{\"content-type\": {\"contains\": [\"text/csv\"]}}`).
- NOTE: `body.contains`, `body.not_contains`, and `headers.<name>.contains` MUST be JSON arrays of strings (e.g. `{\"contains\": [\"text/csv\"]}`), never bare strings.
- `extract` values MUST start with `$.` or `header:`. Reference extracted variables in later steps using `{{var_name}}` (or `${var_name}`).
- For array length checks on a top-level array response, use `\"$\": { \"min_len\": 1 }` (or `\"$.length\": { \"min_len\": 1 }`).
- `http.path` MUST start with `/`.
- Align routes, HTTP methods, status codes, and field names strictly with ARCHITECTURE.md.
- NEVER write trivial UI checks like `body: {\"contains\": [\"html\"]}` alone! For any UI/frontend milestone, verify `<script` and `fetch(` plus the main app/domain name on `GET /` (avoid brittle literal HTML tag checks like `<button` when JS renders controls dynamically — TAKT's built-in Headless Browser UI Smoke Audit automatically verifies >= 3 visible interactive DOM controls and zero JS errors in Chrome!) AND verify auto-seeded starter data works on a fresh boot.
- Do NOT include comments or extra wrapper text.";

fn extract_json_lenient(raw: &str) -> Result<serde_json::Value> {
    if let Ok(v) = extract_json_object(raw) {
        return Ok(v);
    }
    if let (Some(s), Some(e)) = (raw.find('{'), raw.rfind('}'))
        && s < e
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw[s..=e])
        && v.is_object()
    {
        return Ok(v);
    }
    extract_json_object(raw).map_err(|e| anyhow::anyhow!("{e}"))
}

fn normalize_text_matcher(v: &mut serde_json::Value) {
    if let Some(s) = v.as_str() {
        *v = serde_json::json!({ "contains": [s] });
        return;
    }
    if let Some(obj) = v.as_object_mut() {
        for key in ["contains", "not_contains"] {
            if let Some(val) = obj.get_mut(key)
                && let Some(s) = val.as_str()
            {
                *val = serde_json::json!([s]);
            }
        }
    }
}

/// Normalizes harmless LLM schema shorthands in generated `takt-uat/2` contracts
/// (e.g. `body: "csv_header"` -> `body: {"contains": ["csv_header"]}`,
/// `contains: "foo"` -> `contains: ["foo"]`, or misplaced `$` keys directly under `expect`)
/// BEFORE strict validation so CSV/HTML/JSON contracts succeed cleanly on Attempt 1.
pub fn normalize_generated_uat2(doc: &mut serde_json::Value) {
    let Some(cases) = doc.get_mut("cases").and_then(|v| v.as_array_mut()) else {
        return;
    };
    for case in cases {
        let Some(steps) = case.get_mut("steps").and_then(|v| v.as_array_mut()) else {
            continue;
        };
        for step in steps {
            let Some(exp) = step.get_mut("expect").and_then(|v| v.as_object_mut()) else {
                continue;
            };
            // Move misplaced `$` / `$.*` keys into `expect.json_paths`
            let misplaced: Vec<String> = exp
                .keys()
                .filter(|k| *k == "$" || k.starts_with("$."))
                .cloned()
                .collect();
            if !misplaced.is_empty() {
                let mut moved = Vec::new();
                for k in misplaced {
                    if let Some(val) = exp.remove(&k) {
                        moved.push((k, val));
                    }
                }
                let jp = exp
                    .entry("json_paths".to_string())
                    .or_insert_with(|| serde_json::json!({}));
                if let Some(jp_obj) = jp.as_object_mut() {
                    for (k, v) in moved {
                        jp_obj.entry(k).or_insert(v);
                    }
                }
            }
            if let Some(jp_obj) = exp.get_mut("json_paths").and_then(|v| v.as_object_mut()) {
                let bare: Vec<String> = jp_obj
                    .keys()
                    .filter(|k| !k.starts_with('$'))
                    .cloned()
                    .collect();
                for k in bare {
                    if let Some(val) = jp_obj.remove(&k) {
                        jp_obj.insert(format!("$.{k}"), val);
                    }
                }
            }
            if let Some(body) = exp.get_mut("body") {
                normalize_text_matcher(body);
            }
            if let Some(stdout) = exp.get_mut("stdout") {
                normalize_text_matcher(stdout);
            }
            if let Some(stderr) = exp.get_mut("stderr") {
                normalize_text_matcher(stderr);
            }
            if let Some(hdrs) = exp.get_mut("headers").and_then(|v| v.as_object_mut()) {
                for (_, hv) in hdrs.iter_mut() {
                    normalize_text_matcher(hv);
                }
            }
        }
    }
}

fn verify_uat_has_visible_and_sealed_coverage(val: &serde_json::Value) -> Result<()> {
    let probs = validate_v2_value(val, true);
    if !probs.is_empty() {
        bail!("takt-uat/2 validation failed: {}", probs.join("; "));
    }
    let criteria = val["criteria"].as_array().cloned().unwrap_or_default();
    let cases = val["cases"].as_array().cloned().unwrap_or_default();
    if criteria.is_empty() || cases.is_empty() {
        bail!("contract must define at least 1 criterion and cases");
    }
    for crit in &criteria {
        let cid = crit["id"].as_str().unwrap_or("");
        let has_vis = cases.iter().any(|c| {
            c["criterion"].as_str() == Some(cid) && !c["sealed"].as_bool().unwrap_or(false)
        });
        let has_sea = cases.iter().any(|c| {
            c["criterion"].as_str() == Some(cid) && c["sealed"].as_bool().unwrap_or(false)
        });
        if !has_vis || !has_sea {
            bail!("criterion `{cid}` must keep at least 1 visible and 1 sealed case");
        }
    }
    Ok(())
}

async fn send_with_transient_retry(
    router: &GearboxRouter,
    gear: Gear,
    messages: &[ChatMessage],
    max_tokens: usize,
    temperature: f32,
    cancel: Option<&Arc<AtomicBool>>,
    on_log: &(dyn Fn(LiveLogEvent) + Send + Sync),
) -> Result<takt_router::ModelResponse> {
    let mut last_err = None;
    for attempt in 0..3u32 {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            bail!("cancelled by user");
        }
        match router
            .send_messages(gear, messages, max_tokens, temperature, None)
            .await
        {
            Ok(resp) => return Ok(resp),
            Err(e) => {
                let msg = e.to_string();
                let transient = msg.contains("Failed connecting")
                    || msg.contains("timed out")
                    || msg.contains("connection reset")
                    || msg.contains("HTTP 429")
                    || msg.contains("HTTP 502")
                    || msg.contains("HTTP 503")
                    || msg.contains("HTTP 504");
                if !transient || attempt == 2 {
                    return Err(e);
                }
                let wait_s = u64::from(attempt + 1);
                on_log(LiveLogEvent::new(
                    "repair",
                    format!(
                        "Transient model endpoint error ({msg}); retrying in {wait_s}s ({}/3)...",
                        attempt + 2
                    ),
                    None,
                ));
                tokio::time::sleep(std::time::Duration::from_secs(wait_s)).await;
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("model request failed")))
}

/// Sends a prompt to the model and transparently executes up to 3 rounds of inline
/// on-demand Connector tool calls (`=== CONNECTOR_CALLS ===`) if the model requests live
/// data from any active MCP / HTTP / CLI connector. Zero overhead when no connector is called.
#[allow(clippy::too_many_arguments)]
pub async fn send_with_inline_connectors(
    router: &GearboxRouter,
    gear: Gear,
    messages: &[ChatMessage],
    max_tokens: usize,
    temperature: f32,
    resolved: &ResolvedCapabilities,
    project_dir: &Path,
    general: &takt_core::GeneralConfig,
    cancel: Option<&Arc<AtomicBool>>,
    on_log: &(dyn Fn(LiveLogEvent) + Send + Sync),
) -> Result<takt_router::ModelResponse> {
    let mut unused_cache = Vec::new();
    send_with_inline_connectors_cached(
        router,
        gear,
        messages,
        max_tokens,
        temperature,
        resolved,
        project_dir,
        general,
        cancel,
        &mut unused_cache,
        on_log,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_with_inline_connectors_cached(
    router: &GearboxRouter,
    gear: Gear,
    messages: &[ChatMessage],
    max_tokens: usize,
    temperature: f32,
    resolved: &ResolvedCapabilities,
    project_dir: &Path,
    general: &takt_core::GeneralConfig,
    cancel: Option<&Arc<AtomicBool>>,
    cache: &mut Vec<(String, String, String)>,
    on_log: &(dyn Fn(LiveLogEvent) + Send + Sync),
) -> Result<takt_router::ModelResponse> {
    if resolved.connectors.is_empty() {
        return send_with_transient_retry(
            router,
            gear,
            messages,
            max_tokens,
            temperature,
            cancel,
            on_log,
        )
        .await;
    }

    let mut conv = messages.to_vec();
    for round in 1..=3usize {
        let resp =
            send_with_transient_retry(router, gear, &conv, max_tokens, temperature, cancel, on_log)
                .await?;
        let Some(calls) = parse_connector_calls(&resp.content) else {
            return Ok(resp);
        };
        if round == 3 {
            return Ok(resp);
        }

        let mut results_block = String::from("## Live Connector Results\n");
        for call in calls {
            on_log(LiveLogEvent::new(
                "connector",
                format!(
                    "Model called @{}.{} (round {round}/2)...",
                    call.connector, call.tool
                ),
                Some(serde_json::to_string(&call.arguments).unwrap_or_default()),
            ));
            let res = execute_resolved_connector_call_for_config(
                resolved,
                &call,
                Some(project_dir),
                general,
            )
            .await;
            let preview: String = res.output.chars().take(400).collect();
            on_log(LiveLogEvent::new(
                "connector",
                format!(
                    "@{}.{} -> {} ({} bytes, {} ms)",
                    res.connector,
                    res.tool,
                    if res.ok { "OK" } else { "ERROR" },
                    res.output.len(),
                    res.latency_ms
                ),
                Some(preview),
            ));
            if res.ok {
                let entry = (res.connector.clone(), res.tool.clone(), res.output.clone());
                if !cache.iter().any(|(c, t, _)| c == &entry.0 && t == &entry.1) {
                    cache.push(entry);
                }
            }
            results_block.push_str(&format!(
                "\n### @{}.{} ({}, {} ms)\n{}\n",
                res.connector,
                res.tool,
                if res.ok { "ok" } else { "error" },
                res.latency_ms,
                res.output
            ));
        }
        results_block.push_str(
            "\nNow use these live connector results to produce your final response in the exact required format (do NOT repeat the same connector call).",
        );
        conv.push(ChatMessage::assistant(resp.content));
        conv.push(ChatMessage::user(results_block));
    }

    send_with_transient_retry(router, gear, &conv, max_tokens, temperature, cancel, on_log).await
}

/// Formats ONLY the visible (`sealed: false`) contracts of previously accepted & guard-locked
/// milestones so both UAT generation and Code Builder stay 100% compatible with locked routes,
/// HTTP status codes, and JSON shapes without EVER leaking sealed cases.
fn format_prior_locked_visible_contracts(
    project_dir: &Path,
    rec: &crate::project::ProjectRecord,
    current_milestone_id: &str,
) -> String {
    let mut out = String::new();
    for m in &rec.milestones {
        if m.id == current_milestone_id || m.status != MilestoneStatus::Accepted {
            continue;
        }
        let guard_path = project_dir.join(crate::project::milestone_guard_rel_path(&m.id));
        let uat_path = m
            .uat_file
            .as_deref()
            .map(|rel| project_dir.join(rel))
            .filter(|p| p.exists())
            .unwrap_or(guard_path);
        let Ok(doc) = load_and_validate_v2(&uat_path, true) else {
            continue;
        };
        let vis = strip_sealed_v2(&doc);
        let Ok(pretty) = serde_json::to_string_pretty(&vis) else {
            continue;
        };
        out.push_str(&format!(
            "\n### Locked Prior Milestone {} ({}) — Visible Contract (IMMUTABLE, DO NOT CONTRADICT)\n{}\n",
            m.id,
            m.title,
            pretty.chars().take(3000).collect::<String>()
        ));
    }
    out
}

/// Uses the configured analyst model to draft and validate a `takt-uat/2` contract for `milestone_id`,
/// attaching it into `.takt/project/milestones/<id>.uat.json`.
pub async fn generate_milestone_uat_with_llm(
    project_dir: &Path,
    milestone_id: &str,
    cfg: &TaktConfig,
    on_log: &(dyn Fn(LiveLogEvent) + Send + Sync),
) -> Result<()> {
    generate_milestone_uat_with_hint(
        project_dir,
        milestone_id,
        cfg,
        None,
        &CapabilitySelection::default(),
        on_log,
    )
    .await
}

/// Regenerates an unlocked milestone's `takt-uat/2` contract with an optional user hint.
/// Refuses if the milestone is already `Accepted` (BLAKE3 guard locked).
pub async fn regenerate_milestone_uat_with_llm(
    project_dir: &Path,
    milestone_id: &str,
    cfg: &TaktConfig,
    user_hint: Option<&str>,
    on_log: &(dyn Fn(LiveLogEvent) + Send + Sync),
) -> Result<()> {
    let rec = load_project(project_dir)?;
    let milestone = rec
        .milestones
        .iter()
        .find(|m| m.id == milestone_id)
        .ok_or_else(|| anyhow::anyhow!("milestone `{milestone_id}` not found"))?;
    if milestone.status == MilestoneStatus::Accepted {
        bail!(
            "cannot regenerate contract for `{milestone_id}`: milestone is already ACCEPTED and BLAKE3 guard locked"
        );
    }
    generate_milestone_uat_with_hint(
        project_dir,
        milestone_id,
        cfg,
        user_hint,
        &CapabilitySelection::default(),
        on_log,
    )
    .await
}

async fn generate_milestone_uat_with_hint(
    project_dir: &Path,
    milestone_id: &str,
    cfg: &TaktConfig,
    user_hint: Option<&str>,
    capabilities: &CapabilitySelection,
    on_log: &(dyn Fn(LiveLogEvent) + Send + Sync),
) -> Result<()> {
    validate_sovereign_and_gears(cfg).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let rec = load_project(project_dir)?;
    let milestone = rec
        .milestones
        .iter()
        .find(|m| m.id == milestone_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("milestone `{milestone_id}` not found"))?;
    let arch_md =
        std::fs::read_to_string(project_dir.join(&rec.architecture_doc)).unwrap_or_default();

    // Check if an earlier accepted milestone already defines target.start_cmd so all bricks share one server!
    let existing_target_hint = rec
        .milestones
        .iter()
        .filter(|m| m.id != milestone_id)
        .filter_map(|m| m.uat_file.as_deref())
        .find_map(|rel| load_and_validate_v2(&project_dir.join(rel), true).ok())
        .map(|doc| {
            format!(
                "IMPORTANT: Reuse the EXACT same target configuration as earlier milestones so all locked guards run against the same server:\n{}",
                serde_json::to_string_pretty(&doc.target).unwrap_or_default()
            )
        })
        .unwrap_or_else(|| default_target_hint(rec.stack));

    let gear = gear_name_to_enum(&cfg.build.analyst).unwrap_or(Gear::G1Local);
    let model_name = cfg
        .gear_endpoint(&cfg.build.analyst)
        .map(|e| e.model.clone())
        .unwrap_or_else(|_| cfg.build.analyst.clone());
    on_log(LiveLogEvent::new(
        "uat_gen",
        format!(
            "Generating visible + hidden acceptance checks for {milestone_id} using {model_name}..."
        ),
        None,
    ));

    let prior_locked_vis = format_prior_locked_visible_contracts(project_dir, &rec, milestone_id);
    let cap_corpus = format!(
        "{}\n{}\n{}\n{}",
        rec.goal,
        milestone.title,
        milestone.goal,
        user_hint.unwrap_or("")
    );
    let resolved_caps = resolve_capabilities(
        Some(project_dir),
        &cap_corpus,
        Some(rec.stack.as_str()),
        capabilities,
    );
    let skills_sec = format_skills_prompt_section(&resolved_caps);
    let conns_sec = format_connectors_prompt_section(&resolved_caps);

    let router = GearboxRouter::new(cfg.clone());
    let mut user_msg = format!(
        "Project: {}\nMilestone {}: {}\nGoal: {}\n\nTarget instructions:\n{}\n\nArchitecture:\n{}\n{}{}",
        rec.name,
        milestone.id,
        milestone.title,
        milestone.goal,
        existing_target_hint,
        arch_md.chars().take(4000).collect::<String>(),
        skills_sec,
        conns_sec
    );
    if !prior_locked_vis.is_empty() {
        user_msg.push_str("\n## Previously Locked Milestone Visible Contracts\nSTRICT RULE: Reuse the EXACT same routes, HTTP status codes (e.g. 204 vs 200 on DELETE), and JSON field names already locked below!\n");
        user_msg.push_str(&prior_locked_vis);
    }
    if let Some(h) = user_hint.map(str::trim).filter(|s| !s.is_empty()) {
        user_msg.push_str(&format!("\nUser guidance for this contract:\n{h}\n"));
    }
    let mut messages = vec![
        ChatMessage::system(UAT2_GEN_SYSTEM),
        ChatMessage::user(user_msg),
    ];

    let mut last_err = String::new();
    for attempt in 0..5 {
        let resp = send_with_inline_connectors(
            &router,
            gear,
            &messages,
            4096,
            0.2,
            &resolved_caps,
            project_dir,
            &cfg.general,
            None,
            on_log,
        )
        .await?;
        match extract_json_lenient(&resp.content) {
            Ok(mut val) => {
                normalize_generated_uat2(&mut val);
                match verify_uat_has_visible_and_sealed_coverage(&val) {
                    Ok(()) => {
                        let tmp = tempfile::Builder::new().prefix("uat2-gen-").tempfile()?;
                        std::fs::write(tmp.path(), serde_json::to_string_pretty(&val)?)?;
                        attach_milestone_uat(project_dir, milestone_id, tmp.path())?;
                        let doc = load_and_validate_v2(tmp.path(), true)
                            .map_err(|p| anyhow::anyhow!("{}", p.join("; ")))?;
                        let vis = doc.cases.iter().filter(|c| !c.sealed).count();
                        let sea = doc.cases.iter().filter(|c| c.sealed).count();
                        on_log(LiveLogEvent::new(
                            "uat_gen",
                            format!(
                                "Contract ready for {milestone_id}: {} criteria ({vis} visible + {sea} hidden checks).",
                                doc.criteria.len()
                            ),
                            None,
                        ));
                        return Ok(());
                    }
                    Err(e) => {
                        last_err = e.to_string();
                    }
                }
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
        on_log(LiveLogEvent::new(
            "uat_gen",
            format!(
                "Retrying contract generation (attempt {}/5): {last_err}",
                attempt + 2
            ),
            None,
        ));
        append_correction(&mut messages, "milestone_uat2", &resp.content, &last_err);
    }

    bail!("could not generate valid takt-uat/2 contract for {milestone_id}: {last_err}")
}

// ---------------------------------------------------------------------------
// Root-Cause Reflection & Independent Contract Audit (Anti-Stuck Engine)
// ---------------------------------------------------------------------------

const ROOT_CAUSE_SYSTEM: &str = "\
You are a senior debugging architect rescuing a coding agent that hit the same verification failure repeatedly.
Analyze the architecture, visible contract, current code, and exact failure diagnostics (including server stderr).
Do NOT write full source files. Return a concise, concrete diagnosis (under 250 words) containing:
1. EXACT ROOT CAUSE (specific file, function, route, SQL/schema, or edge case causing the failure).
2. WHY the previous patch did not fix it (what assumption was wrong).
3. EXACT STEP-BY-STEP FIX PLAN the builder must execute next (different from the failing approach).";

const CONTRACT_AUDIT_SYSTEM: &str = "\
You are an independent QA Contract Auditor. A coding agent failed the exact same milestone contract repeatedly.
Determine strictly whether the failure is:
- \"code_bug\": the contract matches ARCHITECTURE.md and the code is simply wrong (DEFAULT when in doubt!), OR
- \"contract_bug\": the generated `takt-uat/2` JSON contract itself has an objective bug (e.g. broken JSON path syntax, contradictory HTTP method/path/status vs ARCHITECTURE.md, invalid extract path, or impossible expectation).

NEVER weaken test rigor or drop sealed cases. Every criterion MUST still keep at least 1 `sealed: false` AND 1 `sealed: true` case.
Return ONLY valid JSON matching ONE of these exact objects:
{\"verdict\": \"code_bug\", \"diagnosis\": \"<exact explanation of what the code must fix>\"}
OR
{\"verdict\": \"contract_bug\", \"reason\": \"<exact objective defect in the contract>\", \"fixed_uat\": { <complete valid takt-uat/2 JSON> }}";

#[derive(Debug)]
pub enum ContractAuditDecision {
    CodeBug(String),
    ContractBug {
        reason: String,
        fixed_uat: serde_json::Value,
    },
}

pub fn parse_contract_audit_decision(raw: &str) -> Result<ContractAuditDecision> {
    let val = extract_json_lenient(raw)?;
    let verdict = val["verdict"].as_str().unwrap_or("");
    match verdict {
        "code_bug" => {
            let diag = val["diagnosis"]
                .as_str()
                .unwrap_or("Fix the implementation to satisfy the contract.")
                .trim()
                .to_string();
            Ok(ContractAuditDecision::CodeBug(diag))
        }
        "contract_bug" => {
            let reason = val["reason"]
                .as_str()
                .unwrap_or("Objective contract mismatch with ARCHITECTURE.md")
                .trim()
                .to_string();
            let mut fixed = val
                .get("fixed_uat")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("contract_bug missing fixed_uat object"))?;
            normalize_generated_uat2(&mut fixed);
            verify_uat_has_visible_and_sealed_coverage(&fixed)?;
            Ok(ContractAuditDecision::ContractBug {
                reason,
                fixed_uat: fixed,
            })
        }
        other => bail!("invalid contract audit verdict `{other}`"),
    }
}

// ---------------------------------------------------------------------------
// Multi-File Builder & Self-Healing Loop
// ---------------------------------------------------------------------------

const MULTI_FILE_BUILDER_SYSTEM: &str = "\
You are an expert software engineer building one milestone of a verified software project.
Output EVERY created or updated source file using this EXACT format (complete file contents, no placeholders or `...`):

=== FILE: relative/path/to/file ===
<complete file contents>
=== END FILE ===

HARD RULES:
1. NEVER write or modify any file under `.takt/` or `.git/` or using `..`.
2. Preserve full backwards compatibility with all earlier features described in ARCHITECTURE.md.
3. For HTTP servers:
   - Bind to `127.0.0.1` on the port given in `sys.argv[1]` / `process.argv[2]` / `${PORT}`
   - Serve `/health` returning HTTP `200` JSON `{\"ok\": true}`
   - Persist state cleanly to the path given in `DB_PATH` (so it survives process restarts!)
   - Enable SQLite foreign keys (`PRAGMA foreign_keys = ON`) on every connection when using relational tables.
   - Validate EVERY JSON body, missing field, wrong type, empty string, huge integer, and unknown route — return orderly `400`/`401`/`403`/`404`/`422` JSON, NEVER crash or return HTTP `500`!
4. Keep code self-contained with zero un-installed third-party packages unless already present in the project.
5. ZERO HOLLOW UI STUBS & AUTO-SEEDED STARTER DATA:
   - Whenever building or updating a web UI (`GET /`, `index.html`, templates), you MUST deliver a COMPLETE, rich, immediately playable interactive UI covering EVERY feature/game mode in `ARCHITECTURE.md` — NEVER an empty `<div id=\"quiz\"></div>` or 2-heading placeholder!
   - Include visible, working interactive controls (buttons, inputs, game boards, timers, score trackers, forms, modals/tabs) with inline CSS and inline `<script>` wired to all live `/api/*` endpoints (or ensure every referenced `/static/*` asset actually exists and returns HTTP 200).
   - Auto-seed rich, realistic starter content into the database on first startup when tables are empty (e.g., real trivia questions, word/number/association puzzles, sample boards/items matching the user's language) so opening the app in Live App is immediately alive and playable.
6. Output ONLY `=== FILE: ... ===` blocks (no extra chatter outside blocks).";

/// Parses `=== FILE: path === ... === END FILE ===` blocks from an LLM builder response.
/// Rejects path traversal, absolute paths, and any `.takt/` or `.git/` targets.
pub fn parse_multi_file_output(raw: &str) -> Result<(BTreeMap<String, String>, Vec<String>)> {
    let mut files = BTreeMap::new();
    let mut blocked = Vec::new();
    let mut current_path: Option<String> = None;
    let mut buf: Vec<&str> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("=== FILE:")
            && let Some(path_part) = rest.strip_suffix("===")
        {
            if let Some(prev) = current_path.take() {
                insert_parsed_file(&prev, &buf, &mut files, &mut blocked);
                buf.clear();
            }
            current_path = Some(path_part.trim().replace('\\', "/"));
            continue;
        }
        if trimmed == "=== END FILE ===" {
            if let Some(prev) = current_path.take() {
                insert_parsed_file(&prev, &buf, &mut files, &mut blocked);
                buf.clear();
            }
            continue;
        }
        if current_path.is_some() {
            buf.push(line);
        }
    }
    if let Some(prev) = current_path.take() {
        insert_parsed_file(&prev, &buf, &mut files, &mut blocked);
    }

    if files.is_empty() {
        bail!("builder response did not contain any `=== FILE: path ===` blocks");
    }
    Ok((files, blocked))
}

fn insert_parsed_file(
    raw_path: &str,
    lines: &[&str],
    files: &mut BTreeMap<String, String>,
    blocked: &mut Vec<String>,
) {
    let clean = raw_path.trim().trim_start_matches("./");
    if clean.is_empty()
        || clean.starts_with('/')
        || clean.contains(':')
        || clean.split('/').any(|seg| seg == "..")
        || clean == ".takt"
        || clean.starts_with(".takt/")
        || clean == ".git"
        || clean.starts_with(".git/")
    {
        blocked.push(raw_path.to_string());
        return;
    }
    let mut slice = lines;
    if slice.len() >= 2
        && slice.first().is_some_and(|l| l.trim().starts_with("```"))
        && slice.last().is_some_and(|l| l.trim() == "```")
    {
        slice = &slice[1..slice.len() - 1];
    }
    let mut text = slice.join("\n");
    if !text.ends_with('\n') {
        text.push('\n');
    }
    files.insert(clean.to_string(), text);
}

fn collect_workspace_snapshot(project_dir: &Path, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut used = 0usize;
    for entry in WalkDir::new(project_dir).min_depth(1).sort_by_file_name() {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(project_dir) else {
            continue;
        };
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if is_snapshot_excluded(&rel_s) || rel_s == "ARCHITECTURE.md" {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        if used + content.len() > max_bytes {
            continue;
        }
        used += content.len();
        out.push_str(&format!("\n--- EXISTING FILE: {rel_s} ---\n{content}\n"));
    }
    if out.is_empty() {
        "(empty workspace — create the initial project files)".to_string()
    } else {
        out
    }
}

/// Backwards-compatible wrapper using adaptive self-healing options.
pub async fn build_milestone_with_llm(
    project_dir: &Path,
    milestone_id: &str,
    cfg: &TaktConfig,
    max_attempts: usize,
    run_probe: bool,
    on_log: &(dyn Fn(LiveLogEvent) + Send + Sync),
) -> Result<LlmMilestoneBuildReport> {
    let opts = MilestoneBuildOptions {
        max_attempts: max_attempts.max(1),
        run_probe,
        ..Default::default()
    };
    build_milestone_self_healing(project_dir, milestone_id, cfg, opts, on_log).await
}

/// Full adaptive self-healing builder loop for one milestone:
/// stays in the loop with monotonic ratchet, root-cause diagnosis, gearbox escalation,
/// strict independent contract audit, scar memory, and live cooperative cancellation.
pub async fn build_milestone_self_healing(
    project_dir: &Path,
    milestone_id: &str,
    cfg: &TaktConfig,
    opts: MilestoneBuildOptions,
    on_log: &(dyn Fn(LiveLogEvent) + Send + Sync),
) -> Result<LlmMilestoneBuildReport> {
    validate_sovereign_and_gears(cfg).map_err(|e| anyhow::anyhow!("{e:?}"))?;

    if opts.is_cancelled() {
        on_log(LiveLogEvent::new(
            "cancelled",
            format!("Build cancelled before starting {milestone_id}."),
            None,
        ));
        return Ok(LlmMilestoneBuildReport {
            milestone_id: milestone_id.to_string(),
            attempts: 0,
            files_written: Vec::new(),
            verification: None,
            accepted: false,
            cancelled: true,
            escalations: 0,
            contract_healed: false,
        });
    }

    // Record user hint as a project scar right away so future bricks benefit too
    if let Some(ref hint) = opts.user_hint
        && !hint.trim().is_empty()
    {
        record_project_scar(
            project_dir,
            milestone_id,
            &format!("hint-{milestone_id}"),
            hint,
            "user_hint",
        );
        on_log(LiveLogEvent::new(
            "steer",
            format!("Applying user guidance for {milestone_id}"),
            Some(hint.trim().to_string()),
        ));
    }

    // 1. Ensure milestone has a validated `takt-uat/2` contract (auto-generate if missing)
    let rec = load_project(project_dir)?;
    let milestone = rec
        .milestones
        .iter()
        .find(|m| m.id == milestone_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("milestone `{milestone_id}` not found"))?;
    if milestone.uat_file.is_none() {
        generate_milestone_uat_with_hint(
            project_dir,
            milestone_id,
            cfg,
            opts.user_hint.as_deref(),
            &opts.capabilities,
            on_log,
        )
        .await?;
    }

    let rec = load_project(project_dir)?;
    let milestone = rec
        .milestones
        .iter()
        .find(|m| m.id == milestone_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("milestone `{milestone_id}` not found"))?;
    let uat_rel = milestone
        .uat_file
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("milestone `{milestone_id}` still missing UAT contract"))?
        .to_string();

    let arch_md =
        std::fs::read_to_string(project_dir.join(&rec.architecture_doc)).unwrap_or_default();

    let cap_corpus = format!(
        "{}\n{}\n{}\n{}",
        rec.goal,
        milestone.title,
        milestone.goal,
        opts.user_hint.as_deref().unwrap_or("")
    );
    let resolved_caps = resolve_capabilities(
        Some(project_dir),
        &cap_corpus,
        Some(rec.stack.as_str()),
        &opts.capabilities,
    );
    if !resolved_caps.is_empty() {
        on_log(LiveLogEvent::new(
            "skills",
            format!("Inline model context: {}", resolved_caps.summary_line()),
            None,
        ));
    }
    let skills_sec = format_skills_prompt_section(&resolved_caps);
    let conns_sec = format_connectors_prompt_section(&resolved_caps);

    let initial_gear_name = opts
        .gear_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "auto")
        .unwrap_or(&cfg.build.builder);
    let mut active_gear = gear_name_to_enum(initial_gear_name).unwrap_or(Gear::G1Local);
    if cfg.general.is_llm_local_only() && active_gear != Gear::G1Local {
        active_gear = Gear::G1Local;
    }
    let analyst_gear = gear_name_to_enum(&cfg.build.analyst).unwrap_or(Gear::G1Local);
    let router = GearboxRouter::new(cfg.clone());

    let tries = opts.max_attempts.max(1);
    let mut feedback: Option<String> = None;
    let mut diagnosis_note: Option<String> = None;
    let mut all_written: Vec<String> = Vec::new();
    let mut last_ver: Option<MilestoneVerificationReport> = None;

    // Safe content-addressed blob checkpoint ratchet (ZERO NTFS hard links, >512KB files & SQLite VACUUM INTO!)
    let mut best_checkpoint =
        crate::checkpoint::capture_blob_checkpoint(project_dir, &format!("{milestone_id}-init"))?;
    let mut best_fitness: Option<(usize, usize, usize, usize, usize, isize)> = None;
    let mut last_err_sig: Option<String> = None;
    let mut same_err_streak: usize = 0;
    let mut seen_sigs: BTreeSet<String> = BTreeSet::new();
    let mut escalations: usize = 0;
    let mut contract_healed = false;
    let mut first_failure_lesson: Option<(String, String)> = None;
    let mut connector_cache: Vec<(String, String, String)> = Vec::new();

    // If an existing unaccepted milestone already has code & failures, seed initial feedback
    if let Some(ref prev_ver) = milestone.last_verification
        && !prev_ver.accepted
    {
        feedback = Some(format_safe_repair_feedback(prev_ver));
    }

    for attempt in 1..=tries {
        if opts.is_cancelled() {
            on_log(LiveLogEvent::new(
                "cancelled",
                format!(
                    "Stopped self-healing loop on {milestone_id} before attempt {attempt}/{tries}."
                ),
                None,
            ));
            return Ok(LlmMilestoneBuildReport {
                milestone_id: milestone_id.to_string(),
                attempts: attempt - 1,
                files_written: all_written,
                verification: last_ver,
                accepted: false,
                cancelled: true,
                escalations,
                contract_healed,
            });
        }

        // Reload visible contract each turn in case contract self-heal updated it
        let full_doc = load_and_validate_v2(&project_dir.join(&uat_rel), true)
            .map_err(|p| anyhow::anyhow!("{}", p.join("; ")))?;
        let visible_doc = strip_sealed_v2(&full_doc);
        let visible_json = serde_json::to_string_pretty(&visible_doc)?;
        let visible_plain = format_show_v2(&visible_doc, SetFilter::Visible);

        let builder_model = cfg
            .gear_endpoint(gear_to_name(active_gear))
            .map(|e| e.model.clone())
            .unwrap_or_else(|_| gear_to_name(active_gear).to_string());
        let temp = match same_err_streak {
            0 => 0.2,
            1 => 0.35,
            _ => 0.5,
        };

        let snapshot_text = {
            let policy = takt_core::PolicyConfig::load_or_default(project_dir).unwrap_or_default();
            if let Ok(sync) = takt_graph::sync_incremental_graph(project_dir, &policy)
                && (sync.stats.total_files > 12 || sync.stats.total_raw_bytes > 32_000)
            {
                let focus = format!("{} {} {}", milestone.title, milestone.goal, rec.goal);
                let (capsule, _) = takt_graph::build_repo_symbol_capsule(
                    &sync.graph,
                    project_dir,
                    &focus,
                    &[],
                    48_000,
                );
                capsule
            } else {
                collect_workspace_snapshot(project_dir, 48_000)
            }
        };
        let scars_text = format_project_scars_section(project_dir);
        let prior_locked_vis =
            format_prior_locked_visible_contracts(project_dir, &rec, milestone_id);
        on_log(LiveLogEvent::new(
            "coding",
            format!(
                "Attempt {attempt}/{tries} [{} / {builder_model}]: Writing/repairing code for {milestone_id}...",
                gear_to_name(active_gear)
            ),
            None,
        ));

        let design_kit = crate::design_kits::DesignKit::select_for_prompt(
            &format!("{} {} {}", rec.name, rec.goal, milestone.goal),
            None,
        );
        let design_kit_block = if rec.stack != crate::project::StackProfile::RustCli {
            format!("\n{}\n", design_kit.prompt_directive())
        } else {
            String::new()
        };

        let mut prompt = format!(
            "Project: {} (stack: {})\nMilestone {}: {}\nGoal: {}\n\n\
             ## Architecture Contract\n{}\n\n\
             ## Target & Visible Checks (hidden checks exist too — handle all edge cases & persistence!)\n{}\n\n\
             Visible contract JSON:\n{}\n\
             {}{}{}{}{}\n\
             ## Current Workspace Files\n{}\n",
            rec.name,
            rec.stack.as_str(),
            milestone.id,
            milestone.title,
            milestone.goal,
            arch_md.chars().take(4000).collect::<String>(),
            visible_plain,
            visible_json,
            prior_locked_vis,
            design_kit_block,
            skills_sec,
            conns_sec,
            scars_text,
            snapshot_text
        );
        if !connector_cache.is_empty() {
            prompt.push_str("\n## Cached Live Connector Results (Already Fetched This Run)\n");
            for (cid, tool, out) in &connector_cache {
                prompt.push_str(&format!("### @{cid}.{tool}\n{out}\n"));
            }
        }
        if let Some(ref hint) = opts.user_hint
            && !hint.trim().is_empty()
        {
            prompt.push_str(&format!("\n## Mandatory User Guidance\n{}\n", hint.trim()));
        }
        if let Some(ref fb) = feedback {
            prompt.push_str("\n## Verification Failures To Fix Now\n");
            prompt.push_str(fb);
        }
        if let Some(ref diag) = diagnosis_note {
            prompt.push_str("\n## Root-Cause Diagnosis & Mandatory Strategy Change\n");
            prompt.push_str(diag);
            prompt.push_str(
                "\nPROHIBITED: Do NOT repeat your previous failing patch. Apply the concrete fix plan above.\n",
            );
        }

        let t_code = std::time::Instant::now();
        let messages = vec![
            ChatMessage::system(MULTI_FILE_BUILDER_SYSTEM),
            ChatMessage::user(prompt),
        ];
        let resp = send_with_inline_connectors_cached(
            &router,
            active_gear,
            &messages,
            12288,
            temp,
            &resolved_caps,
            project_dir,
            &cfg.general,
            opts.cancel.as_ref(),
            &mut connector_cache,
            on_log,
        )
        .await?;
        let code_secs = t_code.elapsed().as_secs_f32();

        let (parsed_files, blocked) = match parse_multi_file_output(&resp.content) {
            Ok(pair) => pair,
            Err(e) => {
                on_log(LiveLogEvent::new(
                    "repair",
                    format!(
                        "Attempt {attempt}/{tries}: Builder output had no valid file blocks ({e}); retrying..."
                    ),
                    None,
                ));
                feedback = Some(format!(
                    "Your previous answer was not in `=== FILE: path === ... === END FILE ===` format ({e}). Output complete source files using that exact delimiter."
                ));
                continue;
            }
        };

        if !blocked.is_empty() {
            on_log(LiveLogEvent::new(
                "guard",
                format!(
                    "Blocked unsafe path write attempt(s): {}",
                    blocked.join(", ")
                ),
                None,
            ));
        }

        let mut written_this_round = Vec::new();
        let mut diff_preview_lines: Vec<String> = Vec::new();
        for (rel, content) in &parsed_files {
            if !matches!(
                takt_sec::PolicyGate::check_path_in_repo(project_dir, Path::new(rel)),
                takt_sec::GateDecision::AllowAuto
            ) {
                continue;
            }
            let dst = project_dir.join(rel);
            let prev = std::fs::read_to_string(&dst).unwrap_or_default();
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&dst, content.as_bytes())?;
            let (added_n, removed_n, snippet) = summarize_unified_diff(rel, &prev, content, 22);
            written_this_round.push(format!("{rel} (+{added_n}/-{removed_n})"));
            if diff_preview_lines.len() < 48 && !snippet.is_empty() {
                for l in snippet.lines() {
                    if diff_preview_lines.len() < 48 {
                        diff_preview_lines.push(l.to_string());
                    }
                }
            }
            if !all_written.contains(rel) {
                all_written.push(rel.clone());
            }
        }
        on_log(LiveLogEvent::new(
            "coding",
            format!(
                "Wrote {} file(s) in {:.1}s: {}",
                written_this_round.len(),
                code_secs,
                written_this_round.join(", ")
            ),
            if diff_preview_lines.is_empty() {
                None
            } else {
                Some(diff_preview_lines.join("\n"))
            },
        ));

        on_log(LiveLogEvent::new(
            "verify",
            format!(
                "Running locked prior guards, visible + hidden checks, and hostile probe for {milestone_id}..."
            ),
            None,
        ));

        let proj_owned = project_dir.to_path_buf();
        let mid_owned = milestone_id.to_string();
        let run_probe = opts.run_probe;
        let ver = tokio::task::spawn_blocking(move || {
            verify_milestone(&proj_owned, &mid_owned, run_probe)
        })
        .await??;

        emit_verification_log(&ver, on_log);

        if ver.accepted {
            if let Some((sig, lesson)) = first_failure_lesson.take() {
                record_project_scar(project_dir, milestone_id, &sig, &lesson, "self_heal");
            }
            on_log(LiveLogEvent::new(
                "done",
                format!("Milestone {milestone_id} ACCEPTED and BLAKE3 guard locked!"),
                None,
            ));
            return Ok(LlmMilestoneBuildReport {
                milestone_id: milestone_id.to_string(),
                attempts: attempt,
                files_written: all_written,
                verification: Some(ver),
                accepted: true,
                cancelled: false,
                escalations,
                contract_healed,
            });
        }

        // --- SELF-HEALING RECOVERY ENGINE ---
        let fit = verification_fitness(&ver);
        let sig = failure_signature(&ver);
        let safe_fb = format_safe_repair_feedback(&ver);
        if first_failure_lesson.is_none() {
            let short_reason = ver
                .refusal_reason
                .clone()
                .unwrap_or_else(|| "verification failure".into());
            first_failure_lesson = Some((
                sig.clone(),
                format!("Cured in {milestone_id}: {short_reason}"),
            ));
        }

        // 1. Monotonic Best-Attempt Ratchet: preserve best snapshot, revert regressions!
        match best_fitness {
            None => {
                best_fitness = Some(fit);
                if let Ok(chk) = crate::checkpoint::capture_blob_checkpoint(
                    project_dir,
                    &format!("{milestone_id}-a{attempt}"),
                ) {
                    best_checkpoint = chk;
                }
            }
            Some(prev_best) if fit >= prev_best => {
                best_fitness = Some(fit);
                if let Ok(chk) = crate::checkpoint::capture_blob_checkpoint(
                    project_dir,
                    &format!("{milestone_id}-a{attempt}"),
                ) {
                    best_checkpoint = chk;
                }
            }
            Some(_) => {
                let _ = crate::checkpoint::restore_blob_checkpoint(project_dir, &best_checkpoint);
                on_log(LiveLogEvent::new(
                    "ratchet",
                    format!(
                        "Attempt {attempt} regressed below best passing score — restored best source snapshot before next repair."
                    ),
                    None,
                ));
            }
        }

        // 2. Deterministic Thrash / Stuck-Loop Detection
        let repeated_now =
            last_err_sig.as_deref() == Some(sig.as_str()) || seen_sigs.contains(&sig);
        if repeated_now {
            same_err_streak += 1;
        } else {
            same_err_streak = 0;
        }
        seen_sigs.insert(sig.clone());
        last_err_sig = Some(sig.clone());

        feedback = Some(safe_fb.clone());
        last_ver = Some(ver.clone());

        if attempt == tries || opts.is_cancelled() {
            break;
        }

        // 3. Tier 1 Recovery: Independent Clean-Context Root-Cause Analyst on thrashing
        if same_err_streak >= 1 {
            on_log(LiveLogEvent::new(
                "diagnose",
                format!(
                    "Stuck pattern detected (sig {sig}, repeat #{}) — running clean-context Root-Cause Analyst...",
                    same_err_streak + 1
                ),
                None,
            ));
            let diag_prompt = format!(
                "Milestone {}: {}\nGoal: {}\n\n## Architecture\n{}\n\n## Repeated Failure Diagnostics\n{}\n\n## Current Files\n{}",
                milestone.id,
                milestone.title,
                milestone.goal,
                arch_md.chars().take(3000).collect::<String>(),
                safe_fb,
                collect_workspace_snapshot(project_dir, 32_000)
            );
            let diag_msgs = vec![
                ChatMessage::system(ROOT_CAUSE_SYSTEM),
                ChatMessage::user(diag_prompt),
            ];
            if let Ok(d_resp) = send_with_transient_retry(
                &router,
                analyst_gear,
                &diag_msgs,
                1024,
                0.2,
                opts.cancel.as_ref(),
                on_log,
            )
            .await
            {
                let text = d_resp.content.trim().to_string();
                if !text.is_empty() {
                    on_log(LiveLogEvent::new(
                        "diagnose",
                        "Root-cause analysis complete — injecting mandatory strategy shift.",
                        Some(text.clone()),
                    ));
                    diagnosis_note = Some(text);
                }
            }
        }

        // 4. Tier 2 Recovery: Automatic Gearbox Escalation (when sovereign == false)
        if opts.auto_escalate
            && same_err_streak >= 2
            && let Some((next_g, next_name)) = next_escalation_gear(cfg, active_gear)
        {
            let prev_name = gear_to_name(active_gear);
            active_gear = next_g;
            escalations += 1;
            on_log(LiveLogEvent::new(
                "escalate",
                format!(
                    "Auto-escalating builder from `{prev_name}` -> `{next_name}` to break thrash loop."
                ),
                None,
            ));
        }

        // 5. Tier 3 Recovery: Strict Independent Contract Audit (at most ONCE, unlocked brick only!)
        // Triggers both when own contract fails repeatedly OR when unlocked contract contradicts
        // an immutable prior locked guard (e.g. M2 expects 200 on DELETE while locked M1 demands 204).
        let guards_failed = ver.prior_guards.iter().any(|g| !g.ok);
        if opts.allow_contract_heal
            && !contract_healed
            && same_err_streak >= 2
            && (ver.own_visible_failed > 0 || ver.own_sealed_failed > 0 || guards_failed)
        {
            on_log(LiveLogEvent::new(
                "contract_heal",
                format!(
                    "Auditing visible contract `{milestone_id}` vs ARCHITECTURE.md & locked prior guards (sealed cases stripped)..."
                ),
                None,
            ));
            // SECURITY (WO-010 3.6): NEVER pass raw UAT JSON containing sealed cases to ANY LLM prompt!
            // Strip all sealed cases before constructing the audit prompt, and NEVER feed audit output
            // verbatim back into the builder prompt.
            let visible_only_uat = load_and_validate_v2(&project_dir.join(&uat_rel), true)
                .ok()
                .and_then(|doc| serde_json::to_string_pretty(&strip_sealed_v2(&doc)).ok())
                .unwrap_or_default();
            let prior_locked_vis =
                format_prior_locked_visible_contracts(project_dir, &rec, milestone_id);
            let mut all_fails = ver
                .own_failures
                .iter()
                .filter(|f| !f.to_ascii_lowercase().contains("sealed"))
                .cloned()
                .collect::<Vec<_>>()
                .join("\n");
            for g in &ver.prior_guards {
                if !g.ok {
                    all_fails.push_str(&format!(
                        "\nPRIOR LOCKED GUARD {} REGRESSION: {}\n",
                        g.milestone_id, g.summary
                    ));
                    for vf in &g.visible_failures {
                        all_fails.push_str(&format!("  {vf}\n"));
                    }
                }
            }
            let audit_prompt = format!(
                "Milestone {}: {}\nGoal: {}\n\n## ARCHITECTURE.md\n{}\n{}\n\n## Current Visible Contract JSON for {}\n{}\n\n## Observed Visible Verification Failures\n{}\n",
                milestone.id,
                milestone.title,
                milestone.goal,
                arch_md.chars().take(3500).collect::<String>(),
                prior_locked_vis,
                milestone.id,
                visible_only_uat,
                all_fails
            );
            let audit_msgs = vec![
                ChatMessage::system(CONTRACT_AUDIT_SYSTEM),
                ChatMessage::user(audit_prompt),
            ];
            if let Ok(a_resp) = send_with_transient_retry(
                &router,
                analyst_gear,
                &audit_msgs,
                4096,
                0.1,
                opts.cancel.as_ref(),
                on_log,
            )
            .await
            {
                match parse_contract_audit_decision(&a_resp.content) {
                    Ok(ContractAuditDecision::ContractBug { reason, fixed_uat }) => {
                        if let Ok(tmp) = tempfile::Builder::new().prefix("uat2-heal-").tempfile()
                            && let Ok(pretty) = serde_json::to_string_pretty(&fixed_uat)
                            && std::fs::write(tmp.path(), pretty).is_ok()
                            && attach_milestone_uat(project_dir, milestone_id, tmp.path()).is_ok()
                        {
                            contract_healed = true;
                            same_err_streak = 0;
                            seen_sigs.clear();
                            on_log(LiveLogEvent::new(
                                "contract_heal",
                                format!(
                                    "Healed objective defect in unlocked contract {milestone_id} (all visible+sealed coverage preserved). Re-verifying..."
                                ),
                                Some(reason.clone()),
                            ));
                            record_project_scar(
                                project_dir,
                                milestone_id,
                                &format!("contract-heal-{milestone_id}"),
                                &format!("Contract fix: {reason}"),
                                "contract_heal",
                            );
                            // Re-verify existing code immediately against the healed contract!
                            let p2 = project_dir.to_path_buf();
                            let m2 = milestone_id.to_string();
                            let rp2 = opts.run_probe;
                            if let Ok(Ok(re_ver)) =
                                tokio::task::spawn_blocking(move || verify_milestone(&p2, &m2, rp2))
                                    .await
                            {
                                emit_verification_log(&re_ver, on_log);
                                if re_ver.accepted {
                                    on_log(LiveLogEvent::new(
                                        "done",
                                        format!(
                                            "Milestone {milestone_id} ACCEPTED and BLAKE3 guard locked after contract heal!"
                                        ),
                                        None,
                                    ));
                                    return Ok(LlmMilestoneBuildReport {
                                        milestone_id: milestone_id.to_string(),
                                        attempts: attempt,
                                        files_written: all_written,
                                        verification: Some(re_ver),
                                        accepted: true,
                                        cancelled: false,
                                        escalations,
                                        contract_healed: true,
                                    });
                                }
                                feedback = Some(format_safe_repair_feedback(&re_ver));
                                last_ver = Some(re_ver);
                            }
                        }
                    }
                    Ok(ContractAuditDecision::CodeBug(_diag)) => {
                        on_log(LiveLogEvent::new(
                            "contract_heal",
                            "Contract Audit confirmed contract is valid (code bug); continuing repair without exposing audit output.",
                            None,
                        ));
                        contract_healed = true; // audit once per run
                    }
                    Err(e) => {
                        on_log(LiveLogEvent::new(
                            "contract_heal",
                            format!("Contract Audit skipped ({e}); continuing code repair."),
                            None,
                        ));
                        contract_healed = true;
                    }
                }
            }
        }
    }

    // Always leave disk at the highest-fitness snapshot if loop ended unaccepted
    if let Some(best) = best_fitness
        && last_ver
            .as_ref()
            .is_some_and(|v| verification_fitness(v) < best)
    {
        let _ = crate::checkpoint::restore_blob_checkpoint(project_dir, &best_checkpoint);
    }

    on_log(LiveLogEvent::new(
        "error",
        format!(
            "Milestone {milestone_id} was not accepted after {tries} self-healing attempt(s). Use Steer/Hint, Escalate Model, or Edit Code to unblock."
        ),
        last_ver.as_ref().map(format_safe_repair_feedback),
    ));
    Ok(LlmMilestoneBuildReport {
        milestone_id: milestone_id.to_string(),
        attempts: tries,
        files_written: all_written,
        verification: last_ver,
        accepted: false,
        cancelled: opts.is_cancelled(),
        escalations,
        contract_healed,
    })
}

fn summarize_unified_diff(
    rel: &str,
    old: &str,
    new: &str,
    max_lines: usize,
) -> (usize, usize, String) {
    let diff = similar::TextDiff::from_lines(old, new);
    let mut added = 0usize;
    let mut removed = 0usize;
    for ch in diff.iter_all_changes() {
        match ch.tag() {
            similar::ChangeTag::Insert => added += 1,
            similar::ChangeTag::Delete => removed += 1,
            similar::ChangeTag::Equal => {}
        }
    }
    let unified = diff
        .unified_diff()
        .context_radius(2)
        .header(&format!("a/{rel}"), &format!("b/{rel}"))
        .to_string();
    let lines: Vec<&str> = unified.lines().collect();
    let snippet = if lines.len() <= max_lines {
        unified.trim_end().to_string()
    } else {
        let mut head = lines[..max_lines].join("\n");
        head.push_str(&format!(
            "\n... ({} more diff lines)",
            lines.len() - max_lines
        ));
        head
    };
    (added, removed, snippet)
}

fn emit_verification_log(
    ver: &MilestoneVerificationReport,
    on_log: &(dyn Fn(LiveLogEvent) + Send + Sync),
) {
    let guard_summary = if ver.prior_guards.is_empty() {
        "none yet".to_string()
    } else {
        let ok_n = ver.prior_guards.iter().filter(|g| g.ok).count();
        format!("{ok_n}/{} passed", ver.prior_guards.len())
    };
    let probe_summary = match (ver.probe_ran, ver.probe_died) {
        (Some(r), Some(d)) => format!(" | Hostile probe: {d}/{r} died"),
        _ => String::new(),
    };
    let diag_detail = if ver.accepted {
        None
    } else {
        Some(format_safe_repair_feedback(ver))
    };
    on_log(LiveLogEvent::new(
        if ver.accepted { "done" } else { "verify" },
        format!(
            "Verification: visible {}/{}, hidden {}/{}, prior guards: {}{}",
            ver.own_visible_passed,
            ver.own_visible_passed + ver.own_visible_failed,
            ver.own_sealed_passed,
            ver.own_sealed_passed + ver.own_sealed_failed,
            guard_summary,
            probe_summary
        ),
        diag_detail,
    ));
}

/// Continuously builds, self-heals, and BLAKE3-locks every remaining milestone (`M1 -> MN`)
/// in dependency order until the entire project is complete (or stopped/blocked).
pub async fn build_project_all_with_llm(
    project_dir: &Path,
    cfg: &TaktConfig,
    opts: MilestoneBuildOptions,
    on_log: &(dyn Fn(LiveLogEvent) + Send + Sync),
) -> Result<ProjectBuildAllReport> {
    let mut completed = Vec::new();
    loop {
        if opts.is_cancelled() {
            on_log(LiveLogEvent::new(
                "cancelled",
                "Autonomous project build stopped by user.",
                None,
            ));
            return Ok(ProjectBuildAllReport {
                completed,
                all_accepted: false,
                cancelled: true,
                stopped_at: None,
            });
        }
        let rec = load_project(project_dir)?;
        let Some(next) = next_ready_milestone(&rec).cloned() else {
            let all_ok = !rec.milestones.is_empty()
                && rec
                    .milestones
                    .iter()
                    .all(|m| m.status == MilestoneStatus::Accepted);
            on_log(LiveLogEvent::new(
                if all_ok { "done" } else { "verify" },
                if all_ok {
                    format!(
                        "All {} milestone(s) of `{}` are ACCEPTED and BLAKE3 GUARD LOCKED!",
                        rec.milestones.len(),
                        rec.name
                    )
                } else {
                    "No more ready milestones to build.".to_string()
                },
                None,
            ));
            return Ok(ProjectBuildAllReport {
                completed,
                all_accepted: all_ok,
                cancelled: false,
                stopped_at: None,
            });
        };

        on_log(LiveLogEvent::new(
            "start",
            format!(
                "=== Autonomous Loop: Starting {} ({}) ===",
                next.id, next.title
            ),
            None,
        ));
        let mut step_opts = opts.clone();
        // Only apply a one-shot user hint to the first pending brick
        if !completed.is_empty() {
            step_opts.user_hint = None;
        }
        let rep =
            build_milestone_self_healing(project_dir, &next.id, cfg, step_opts, on_log).await?;
        let ok = rep.accepted;
        let cancelled = rep.cancelled;
        let mid = rep.milestone_id.clone();
        completed.push(rep);
        if cancelled {
            return Ok(ProjectBuildAllReport {
                completed,
                all_accepted: false,
                cancelled: true,
                stopped_at: Some(mid),
            });
        }
        if !ok {
            return Ok(ProjectBuildAllReport {
                completed,
                all_accepted: false,
                cancelled: false,
                stopped_at: Some(mid),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::GuardCheckResult;

    #[test]
    fn parses_multi_file_blocks_and_blocks_takt_tampering() {
        let raw = "\
=== FILE: app.py ===
```python
print('hello')
```
=== END FILE ===
=== FILE: .takt/project/guards/M1.uat.json ===
{\"pwned\": true}
=== END FILE ===
=== FILE: ../escape.txt ===
bad
=== END FILE ===
";
        let (files, blocked) = parse_multi_file_output(raw).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files["app.py"], "print('hello')\n");
        assert_eq!(blocked.len(), 2);
    }

    #[test]
    fn monotonic_fitness_prefers_more_passing_checks_and_guards() {
        let base = MilestoneVerificationReport {
            milestone_id: "M2".into(),
            verified_at: "2026-12-30T00:00:00Z".into(),
            own_visible_passed: 1,
            own_visible_failed: 2,
            own_sealed_passed: 0,
            own_sealed_failed: 2,
            own_failures: vec!["[visible] AC-1.v1: fail".into()],
            prior_guards: vec![GuardCheckResult {
                milestone_id: "M1".into(),
                guard_path: ".takt/project/guards/M1.uat.json".into(),
                passed: 5,
                failed: 0,
                ok: true,
                summary: "5 passed".into(),
                visible_failures: Vec::new(),
            }],
            probe_planned: None,
            probe_ran: None,
            probe_died: None,
            probe_failures: Vec::new(),
            accepted: false,
            refusal_reason: Some("own contract failed".into()),
        };
        let mut better = base.clone();
        better.own_visible_passed = 3;
        better.own_visible_failed = 0;
        let mut regressed = better.clone();
        regressed.prior_guards[0].ok = false;
        regressed.prior_guards[0].failed = 1;

        assert!(verification_fitness(&better) > verification_fitness(&base));
        assert!(verification_fitness(&better) > verification_fitness(&regressed));
        assert_eq!(failure_signature(&base), failure_signature(&base));
    }

    #[test]
    fn snapshot_ratchet_restores_best_state_without_touching_takt() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join(".takt/project/guards")).unwrap();
        std::fs::write(root.join(".takt/project/guards/M1.uat.json"), b"LOCKED").unwrap();
        std::fs::write(root.join("app.py"), b"good_v1").unwrap();

        let snap = capture_source_snapshot(root);
        assert!(snap.contains_key("app.py"));
        assert!(!snap.keys().any(|k| k.starts_with(".takt")));

        std::fs::write(root.join("app.py"), b"broken_v2").unwrap();
        std::fs::write(root.join("junk.py"), b"remove_me").unwrap();

        restore_source_snapshot(root, &snap).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("app.py")).unwrap(),
            "good_v1"
        );
        assert!(!root.join("junk.py").exists());
        assert_eq!(
            std::fs::read_to_string(root.join(".takt/project/guards/M1.uat.json")).unwrap(),
            "LOCKED"
        );
    }

    #[test]
    fn escalation_respects_sovereign_lock_and_advances_gears_when_unlocked() {
        let mut cfg = TaktConfig::default();
        cfg.general.sovereign = true;
        let ep = cfg.gearbox.gear1_local.clone();
        cfg.gearbox.gear2_fast = Some(ep.clone());
        cfg.gearbox.gear3_frontier = Some(ep);
        assert!(next_escalation_gear(&cfg, Gear::G1Local).is_none());

        cfg.general.sovereign = false;
        assert_eq!(
            next_escalation_gear(&cfg, Gear::G1Local),
            Some((Gear::G2FastCloud, "gear2_fast"))
        );
        assert_eq!(
            next_escalation_gear(&cfg, Gear::G2FastCloud),
            Some((Gear::G3Frontier, "gear3_frontier"))
        );
        assert!(next_escalation_gear(&cfg, Gear::G3Frontier).is_none());
    }

    #[test]
    fn contract_audit_rejects_weakened_contract_missing_sealed_case() {
        let bad_heal = serde_json::json!({
            "verdict": "contract_bug",
            "reason": "dropping sealed tests",
            "fixed_uat": {
                "format": "takt-uat/2",
                "project": "demo",
                "target": {"kind": "http", "start_cmd": ["python", "app.py"], "health_path": "/health"},
                "criteria": [{"id": "AC-1", "text": "Works"}],
                "cases": [{
                    "id": "AC-1.v1",
                    "criterion": "AC-1",
                    "sealed": false,
                    "steps": [{"http": {"method": "GET", "path": "/health"}, "expect": {"status": 200}}]
                }]
            }
        });
        assert!(parse_contract_audit_decision(&bad_heal.to_string()).is_err());

        let code_bug = r#"{"verdict":"code_bug","diagnosis":"Enable PRAGMA foreign_keys = ON"}"#;
        match parse_contract_audit_decision(code_bug).unwrap() {
            ContractAuditDecision::CodeBug(d) => assert!(d.contains("foreign_keys")),
            _ => panic!("expected code_bug"),
        }
    }
}
