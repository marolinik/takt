//! Multi-milestone project orchestration (`takt project`, TAKT v2 Phase 2).
//!
//! Decomposes complex full-stack applications into ordered vertical milestones (`M1..MN`)
//! backed by a shared `ARCHITECTURE.md` and **Cumulative Locked Regression Guards (Law L8-Multi)**:
//! once Milestone `Mk` is accepted, its full `takt-uat/2` contract (visible + sealed cases) is
//! cryptographically sealed with BLAKE3 into `.takt/project/guards/Mk.uat.json`. Every subsequent
//! milestone `Mj` (`j > k`) must pass all prior locked guards with zero regressions, pass its own
//! visible + sealed contract, and pass the HTTP Hostile Probe (`0 died`) before being accepted.

use crate::model::{make_build_id, now_rfc3339_utc};
use crate::prompts::{append_correction, extract_json_object};
use crate::runner::{is_valid_program_name, validate_sovereign_and_gears};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use takt_core::{Gear, TaktConfig};
use takt_router::{ChatMessage, GearboxRouter};
use takt_uat::{
    SetFilter, UatDocV2, load_and_validate_v2, run_http_probe, run_selected_v2, run_ui_smoke_audit,
};

pub const PROJECT_FORMAT_ID: &str = "takt-project/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StackProfile {
    RustAxumSqlite,
    NodeTsSqlite,
    PythonFastapi,
    RustCli,
    Custom,
}

impl StackProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RustAxumSqlite => "rust-axum-sqlite",
            Self::NodeTsSqlite => "node-ts-sqlite",
            Self::PythonFastapi => "python-fastapi",
            Self::RustCli => "rust-cli",
            Self::Custom => "custom",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rust-axum-sqlite" | "rust-web" | "axum" => Ok(Self::RustAxumSqlite),
            "node-ts-sqlite" | "node" | "ts" | "typescript" => Ok(Self::NodeTsSqlite),
            "python-fastapi" | "python" | "fastapi" => Ok(Self::PythonFastapi),
            "rust-cli" | "rust" | "cli" => Ok(Self::RustCli),
            "custom" => Ok(Self::Custom),
            other => bail!(
                "unknown stack profile `{other}` (use rust-axum-sqlite, node-ts-sqlite, python-fastapi, rust-cli, or custom)"
            ),
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::RustAxumSqlite => "Rust + Axum HTTP server + SQLite + static/SPA frontend",
            Self::NodeTsSqlite => "Node.js + TypeScript + SQLite + web frontend",
            Self::PythonFastapi => "Python + FastAPI/stdlib HTTP + SQLite + web frontend",
            Self::RustCli => "Pure Rust CLI workspace",
            Self::Custom => "Custom polyglot stack",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MilestoneStatus {
    Pending,
    Active,
    Accepted,
    NotAccepted,
}

impl MilestoneStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Accepted => "accepted",
            Self::NotAccepted => "not_accepted",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardCheckResult {
    pub milestone_id: String,
    pub guard_path: String,
    pub passed: usize,
    pub failed: usize,
    pub ok: bool,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub visible_failures: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MilestoneVerificationReport {
    pub milestone_id: String,
    pub verified_at: String,
    pub own_visible_passed: usize,
    pub own_visible_failed: usize,
    pub own_sealed_passed: usize,
    pub own_sealed_failed: usize,
    pub own_failures: Vec<String>,
    pub prior_guards: Vec<GuardCheckResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_planned: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_ran: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_died: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probe_failures: Vec<String>,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MilestoneRecord {
    pub id: String,
    pub title: String,
    pub goal: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uat_file: Option<String>,
    pub status: MilestoneStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verification: Option<MilestoneVerificationReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectRecord {
    pub format: String,
    pub id: String,
    pub name: String,
    pub stack: StackProfile,
    pub goal: String,
    pub created_at: String,
    pub updated_at: String,
    pub architecture_doc: String,
    #[serde(default)]
    pub milestones: Vec<MilestoneRecord>,
}

pub fn project_meta_dir(project_dir: &Path) -> PathBuf {
    project_dir.join(".takt").join("project")
}

pub fn project_record_path(project_dir: &Path) -> PathBuf {
    project_meta_dir(project_dir).join("project.json")
}

pub fn milestone_uat_rel_path(id: &str) -> String {
    format!(".takt/project/milestones/{id}.uat.json")
}

pub fn milestone_guard_rel_path(id: &str) -> String {
    format!(".takt/project/guards/{id}.uat.json")
}

pub fn is_valid_milestone_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(path);
        std::fs::rename(&tmp, path).with_context(|| format!("atomic write failed: {err}"))?;
    }
    Ok(())
}

pub fn load_project(project_dir: &Path) -> Result<ProjectRecord> {
    let path = project_record_path(project_dir);
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("no TAKT project found at {}", path.display()))?;
    let rec: ProjectRecord =
        serde_json::from_str(&raw).with_context(|| format!("corrupt {}", path.display()))?;
    if rec.format != PROJECT_FORMAT_ID {
        bail!(
            "unsupported project format `{}` (expected `{}`)",
            rec.format,
            PROJECT_FORMAT_ID
        );
    }
    Ok(rec)
}

pub fn save_project(project_dir: &Path, rec: &ProjectRecord) -> Result<()> {
    let json = serde_json::to_string_pretty(rec)?;
    atomic_write_bytes(&project_record_path(project_dir), json.as_bytes())?;
    let report = render_project_report_md(rec);
    atomic_write_bytes(&project_meta_dir(project_dir).join("REPORT.md"), report.as_bytes())?;
    Ok(())
}

fn render_initial_architecture_md(name: &str, stack: StackProfile, goal: &str) -> String {
    format!(
        "# {name} — Architecture Contract\n\n\
         - **Stack profile:** `{}` ({})\n\
         - **Goal:** {}\n\n\
         ## Invariants\n\
         1. All persistent state survives clean process restarts.\n\
         2. Every write endpoint validates inputs and returns orderly `4xx` responses (never HTTP `5xx` or crashes).\n\
         3. Every accepted milestone locks its `takt-uat/2` visible + sealed contract as a permanent regression guard.\n\n\
         ## Milestones\n\
         _(Populated by `takt project plan` or `takt project add-milestone`.)_\n",
        stack.as_str(),
        stack.description(),
        goal.trim()
    )
}

/// Initializes a new multi-milestone TAKT project in `project_dir`.
pub fn init_project(
    project_dir: &Path,
    name: &str,
    stack: StackProfile,
    goal: &str,
) -> Result<ProjectRecord> {
    if !is_valid_program_name(name) {
        bail!(
            "invalid project name `{name}` (use 1-32 lowercase a-z, 0-9, - or _, starting with a letter)"
        );
    }
    if goal.trim().is_empty() {
        bail!("project goal cannot be empty");
    }
    if project_record_path(project_dir).exists() {
        bail!(
            "a TAKT project already exists in {}",
            project_dir.display()
        );
    }

    let meta = project_meta_dir(project_dir);
    std::fs::create_dir_all(meta.join("milestones"))?;
    std::fs::create_dir_all(meta.join("guards"))?;
    std::fs::create_dir_all(meta.join("verifications"))?;

    let arch_rel = "ARCHITECTURE.md".to_string();
    let arch_path = project_dir.join(&arch_rel);
    if !arch_path.exists() {
        std::fs::write(&arch_path, render_initial_architecture_md(name, stack, goal))?;
    }

    let now = now_rfc3339_utc();
    let rec = ProjectRecord {
        format: PROJECT_FORMAT_ID.to_string(),
        id: make_build_id(name),
        name: name.to_string(),
        stack,
        goal: goal.trim().to_string(),
        created_at: now.clone(),
        updated_at: now,
        architecture_doc: arch_rel,
        milestones: Vec::new(),
    };
    save_project(project_dir, &rec)?;
    Ok(rec)
}

/// Registers a milestone and validates/copies its `takt-uat/2` contract into `.takt/project/milestones/`.
pub fn add_milestone(
    project_dir: &Path,
    id: &str,
    title: &str,
    goal: &str,
    depends_on: Vec<String>,
    uat_source_path: Option<&Path>,
) -> Result<ProjectRecord> {
    if !is_valid_milestone_id(id) {
        bail!("invalid milestone id `{id}` (use 1-32 ASCII letters, digits, - or _)");
    }
    if title.trim().is_empty() {
        bail!("milestone title cannot be empty");
    }
    if goal.trim().is_empty() {
        bail!("milestone goal cannot be empty");
    }

    let mut rec = load_project(project_dir)?;
    if rec.milestones.iter().any(|m| m.id == id) {
        bail!("milestone `{id}` already exists");
    }
    for dep in &depends_on {
        if !rec.milestones.iter().any(|m| m.id == *dep) {
            bail!("milestone `{id}` depends on unknown milestone `{dep}`");
        }
    }

    let uat_file = if let Some(src) = uat_source_path {
        if let Err(probs) = load_and_validate_v2(src, true) {
            bail!(
                "invalid takt-uat/2 contract `{}`:\n{}",
                src.display(),
                probs.join("\n")
            );
        }
        let rel = milestone_uat_rel_path(id);
        let dst = project_dir.join(&rel);
        let bytes = std::fs::read(src)
            .with_context(|| format!("failed to read {}", src.display()))?;
        atomic_write_bytes(&dst, &bytes)?;
        Some(rel)
    } else {
        None
    };

    rec.milestones.push(MilestoneRecord {
        id: id.to_string(),
        title: title.trim().to_string(),
        goal: goal.trim().to_string(),
        depends_on,
        uat_file,
        status: MilestoneStatus::Pending,
        guard_hash: None,
        accepted_at: None,
        last_verification: None,
    });
    rec.updated_at = now_rfc3339_utc();
    save_project(project_dir, &rec)?;
    Ok(rec)
}

/// Appends the next compounding feature milestone (`M{N+1}`) onto an existing project,
/// automatically depending on the latest milestone so all previously locked BLAKE3 guards
/// protect existing features against regressions, and appends the feature to `ARCHITECTURE.md`.
pub fn append_feature_milestone(
    project_dir: &Path,
    title: &str,
    goal: &str,
) -> Result<(ProjectRecord, MilestoneRecord)> {
    let clean_goal = goal.trim();
    if clean_goal.is_empty() {
        bail!("feature description cannot be empty");
    }
    let clean_title = if title.trim().is_empty() {
        clean_goal.chars().take(54).collect::<String>()
    } else {
        title.trim().to_string()
    };

    let rec = load_project(project_dir)?;
    let mut next_num = rec.milestones.len() + 1;
    let mut next_id = format!("M{next_num}");
    while rec.milestones.iter().any(|m| m.id == next_id) {
        next_num += 1;
        next_id = format!("M{next_num}");
    }
    let depends_on = rec
        .milestones
        .last()
        .map(|m| vec![m.id.clone()])
        .unwrap_or_default();

    let updated = add_milestone(
        project_dir,
        &next_id,
        &clean_title,
        clean_goal,
        depends_on,
        None,
    )?;

    // Append feature contract to ARCHITECTURE.md so UAT generator & Builder stay aligned
    let arch_path = project_dir.join(&updated.architecture_doc);
    let mut arch = std::fs::read_to_string(&arch_path).unwrap_or_default();
    if !arch.ends_with('\n') {
        arch.push('\n');
    }
    arch.push_str(&format!(
        "\n## Feature Extension {next_id}: {clean_title}\n{clean_goal}\n"
    ));
    let _ = atomic_write_bytes(&arch_path, arch.as_bytes());

    let added = updated
        .milestones
        .iter()
        .find(|m| m.id == next_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("failed locating newly added milestone {next_id}"))?;
    Ok((updated, added))
}

/// Attaches or updates the `takt-uat/2` contract file of a non-accepted milestone.
pub fn attach_milestone_uat(
    project_dir: &Path,
    id: &str,
    uat_source_path: &Path,
) -> Result<ProjectRecord> {
    if let Err(probs) = load_and_validate_v2(uat_source_path, true) {
        bail!(
            "invalid takt-uat/2 contract `{}`:\n{}",
            uat_source_path.display(),
            probs.join("\n")
        );
    }
    let mut rec = load_project(project_dir)?;
    let Some(m) = rec.milestones.iter_mut().find(|m| m.id == id) else {
        bail!("milestone `{id}` not found");
    };
    if m.status == MilestoneStatus::Accepted {
        bail!(
            "milestone `{id}` is already accepted and locked; create a new milestone instead of mutating a locked guard"
        );
    }
    let rel = milestone_uat_rel_path(id);
    let bytes = std::fs::read(uat_source_path)
        .with_context(|| format!("failed to read {}", uat_source_path.display()))?;
    atomic_write_bytes(&project_dir.join(&rel), &bytes)?;
    m.uat_file = Some(rel);
    rec.updated_at = now_rfc3339_utc();
    save_project(project_dir, &rec)?;
    Ok(rec)
}

/// Audits cryptographic integrity of every accepted milestone's locked guard file.
pub fn audit_locked_guards(project_dir: &Path, rec: &ProjectRecord) -> Result<()> {
    for m in &rec.milestones {
        if m.status != MilestoneStatus::Accepted {
            continue;
        }
        let Some(ref expected_hash) = m.guard_hash else {
            bail!(
                "integrity error: accepted milestone `{}` is missing its sealed guard_hash",
                m.id
            );
        };
        let guard_rel = milestone_guard_rel_path(&m.id);
        let guard_path = project_dir.join(&guard_rel);
        let bytes = std::fs::read(&guard_path).with_context(|| {
            format!(
                "locked guard tampered or missing for accepted milestone `{}` ({})",
                m.id,
                guard_path.display()
            )
        })?;
        let actual_hash = blake3::hash(&bytes).to_hex().to_string();
        if actual_hash != *expected_hash {
            bail!(
                "locked guard tampered for accepted milestone `{}`: expected blake3 {}, got {}",
                m.id,
                expected_hash,
                actual_hash
            );
        }
    }
    Ok(())
}

/// Detects when an HTTP milestone is responsible for delivering a user-facing HTML UI
/// (so TAKT can enforce the Anti-Hollow-UI browser/DOM completeness gate automatically).
fn detect_milestone_ui_route(m: &MilestoneRecord, doc: &UatDocV2) -> Option<String> {
    if doc.target.kind != "http" {
        return None;
    }
    let meta = format!("{} {}", m.title, m.goal).to_ascii_lowercase();
    let ui_meta = [
        "ui",
        "frontend",
        "dashboard",
        "html",
        "page",
        "quiz",
        "kviz",
        "game",
        "igra",
        "board",
        "interface",
        "polish",
        "screen",
        "slagalica",
        "play",
        "kanban",
        "spa",
    ]
    .iter()
    .any(|kw| meta.contains(kw));

    for case in &doc.cases {
        for step in &case.steps {
            let Some(ref req) = step.http else { continue };
            if !req.method.eq_ignore_ascii_case("GET") {
                continue;
            }
            let path = req.path.trim();
            if path != "/" && path != "/index.html" && !path.ends_with(".html") {
                continue;
            }
            let expects_json = step.expect.as_ref().is_some_and(|e| {
                e.json_equals.is_some() || e.json_contains.is_some() || !e.json_paths.is_empty()
            });
            if expects_json {
                continue;
            }
            let expects_html = step.expect.as_ref().is_some_and(|e| {
                e.body
                    .as_ref()
                    .and_then(|b| b.contains.as_ref())
                    .is_some_and(|v| {
                        v.iter()
                            .any(|s| s.to_ascii_lowercase().contains("html") || s.contains('<'))
                    })
                    || e.headers.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("content-type")
                            && v.contains
                                .as_ref()
                                .is_some_and(|arr| arr.iter().any(|s| s.to_ascii_lowercase().contains("html")))
                    })
            });
            if ui_meta || expects_html {
                return Some(path.to_string());
            }
        }
    }
    None
}

/// Verifies milestone `id` under **Cumulative Locked Guards (Law L8-Multi)**:
/// 1. All `depends_on` milestones must already be `Accepted`.
/// 2. All previously accepted milestones' locked guard files must match their BLAKE3 digests (no tampering).
/// 3. Every previously accepted milestone's locked guard (`visible + sealed`) must pass with 0 regressions.
/// 4. Milestone `id`'s own `takt-uat/2` contract (`visible + sealed`) must pass with 0 failures.
/// 5. If `run_probe` is true and target kind is `"http"`, the HTTP Hostile Probe must finish with `0 died`.
///
/// Only when ALL gates pass is milestone `id` marked `Accepted` and sealed into `.takt/project/guards/<id>.uat.json`.
pub fn verify_milestone(
    project_dir: &Path,
    id: &str,
    run_probe: bool,
) -> Result<MilestoneVerificationReport> {
    let mut rec = load_project(project_dir)?;
    let target_idx = rec
        .milestones
        .iter()
        .position(|m| m.id == id)
        .ok_or_else(|| anyhow::anyhow!("milestone `{id}` not found"))?;

    // 1. Check dependencies are accepted.
    for dep in &rec.milestones[target_idx].depends_on {
        let dep_ok = rec
            .milestones
            .iter()
            .find(|m| m.id == *dep)
            .is_some_and(|m| m.status == MilestoneStatus::Accepted);
        if !dep_ok {
            bail!(
                "cannot verify milestone `{id}`: dependency `{dep}` is not accepted yet"
            );
        }
    }

    // 2. Cryptographic integrity check on all existing locked guards.
    audit_locked_guards(project_dir, &rec)?;

    let uat_rel = rec.milestones[target_idx]
        .uat_file
        .clone()
        .ok_or_else(|| anyhow::anyhow!("milestone `{id}` has no takt-uat/2 contract attached"))?;
    let uat_path = project_dir.join(&uat_rel);
    let own_doc = load_and_validate_v2(&uat_path, true).map_err(|probs| {
        anyhow::anyhow!(
            "invalid takt-uat/2 contract for `{id}`:\n{}",
            probs.join("\n")
        )
    })?;

    // 3. Run every previously accepted milestone's locked guard (visible + sealed).
    let mut prior_guards = Vec::new();
    let mut guard_regressions = Vec::new();
    for (idx, prev) in rec.milestones.iter().enumerate() {
        if idx == target_idx || prev.status != MilestoneStatus::Accepted {
            continue;
        }
        let guard_rel = milestone_guard_rel_path(&prev.id);
        let guard_path = project_dir.join(&guard_rel);
        let guard_doc = load_and_validate_v2(&guard_path, true).map_err(|probs| {
            anyhow::anyhow!(
                "locked guard `{}` failed validation:\n{}",
                prev.id,
                probs.join("\n")
            )
        })?;
        let rep = run_selected_v2(&guard_doc, project_dir, SetFilter::All, None)
            .map_err(|e| anyhow::anyhow!("failed running locked guard `{}`: {e}", prev.id))?;
        let ok = rep.summary.failed == 0;
        let mut visible_failures = Vec::new();
        let summary = if ok {
            format!("{} passed, 0 failed", rep.summary.passed)
        } else {
            let failed_ids: Vec<String> = rep
                .cases
                .iter()
                .filter(|c| !c.passed)
                .map(|c| {
                    let why = c.reason.as_deref().unwrap_or("failed");
                    if !c.sealed {
                        visible_failures.push(format!(
                            "[{} visible] {}: {}",
                            prev.id,
                            c.id,
                            c.explanation.as_deref().unwrap_or(why)
                        ));
                    }
                    format!("{} ({why})", c.id)
                })
                .collect();
            let msg = format!(
                "{} passed, {} failed [{}]",
                rep.summary.passed,
                rep.summary.failed,
                failed_ids.join(", ")
            );
            guard_regressions.push(format!("{}: {msg}", prev.id));
            msg
        };
        prior_guards.push(GuardCheckResult {
            milestone_id: prev.id.clone(),
            guard_path: guard_rel,
            passed: rep.summary.passed,
            failed: rep.summary.failed,
            ok,
            summary,
            visible_failures,
        });
    }

    // 4. Run this milestone's own visible + sealed contract.
    let own_rep = run_selected_v2(&own_doc, project_dir, SetFilter::All, None)
        .map_err(|e| anyhow::anyhow!("failed running milestone `{id}` contract: {e}"))?;

    let mut own_visible_passed = 0usize;
    let mut own_visible_failed = 0usize;
    let mut own_sealed_passed = 0usize;
    let mut own_sealed_failed = 0usize;
    let mut own_failures = Vec::new();
    for c in &own_rep.cases {
        match (c.sealed, c.passed) {
            (false, true) => own_visible_passed += 1,
            (false, false) => {
                own_visible_failed += 1;
                own_failures.push(format!(
                    "[visible] {}: {}",
                    c.id,
                    c.explanation
                        .as_deref()
                        .or(c.reason.as_deref())
                        .unwrap_or("failed")
                ));
            }
            (true, true) => own_sealed_passed += 1,
            (true, false) => {
                own_sealed_failed += 1;
                own_failures.push(format!(
                    "[sealed] {}: {}",
                    c.id,
                    c.explanation
                        .as_deref()
                        .or(c.reason.as_deref())
                        .unwrap_or("failed")
                ));
            }
        }
    }

    // 5. Run HTTP Hostile Probe when target is an HTTP service.
    let (probe_planned, probe_ran, probe_died, probe_err, probe_failures) =
        if run_probe && own_doc.target.kind == "http" && own_visible_failed == 0 {
            match run_http_probe(&own_doc, project_dir, SetFilter::Visible) {
                Ok(pr) => {
                    let details: Vec<String> = pr
                        .calls
                        .iter()
                        .take(5)
                        .map(|c| {
                            let req_s = c.args.join(" ");
                            let lbl = c.stdin.as_deref().unwrap_or("");
                            format!("{req_s} [{lbl}] -> {}: {}", c.how, c.said)
                        })
                        .collect();
                    (Some(pr.planned), Some(pr.ran), Some(pr.died), None, details)
                }
                Err(e) => (None, None, Some(1), Some(e.clone()), vec![e]),
            }
        } else {
            (None, None, None, None, Vec::new())
        };

    // 5b. Anti-Hollow-UI Smoke Audit for frontend/UI HTTP milestones (catches blank heading-only stubs!).
    let mut ui_audit_failure: Option<String> = None;
    let is_early_bootstrap = {
        let low = rec.milestones[target_idx].title.to_ascii_lowercase();
        let has_later_ui = rec.milestones[target_idx + 1..].iter().any(|later| {
            let lm = format!("{} {}", later.title, later.goal).to_ascii_lowercase();
            ["ui", "frontend", "dashboard", "polish", "interface", "screen", "board", "play"]
                .iter()
                .any(|kw| lm.contains(kw))
        });
        has_later_ui
            && (low.contains("bootstrap") || low.contains("scaffold") || low.contains("health"))
    };
    if run_probe
        && own_visible_failed == 0
        && !is_early_bootstrap
        && let Some(ui_route) = detect_milestone_ui_route(&rec.milestones[target_idx], &own_doc)
    {
        match run_ui_smoke_audit(&own_doc, project_dir, &ui_route) {
            Ok(audit) if !audit.passed => {
                let msg = format!(
                    "UI Smoke Audit failed on `GET {}` ({} bytes, {} visible interactive controls, browser_checked={}): {}",
                    audit.path,
                    audit.html_bytes,
                    audit.visible_controls,
                    audit.browser_checked,
                    audit.issues.join(" | ")
                );
                own_failures.push(format!("[visible] UI-AUDIT: {msg}"));
                ui_audit_failure = Some(msg);
            }
            Err(e) => {
                let msg = format!("UI Smoke Audit error on `GET {ui_route}`: {e}");
                own_failures.push(format!("[visible] UI-AUDIT: {msg}"));
                ui_audit_failure = Some(msg);
            }
            _ => {}
        }
    }

    let mut refusal_parts = Vec::new();
    if !guard_regressions.is_empty() {
        refusal_parts.push(format!(
            "regression in locked prior guard(s): {}",
            guard_regressions.join("; ")
        ));
    }
    if own_visible_failed > 0 || own_sealed_failed > 0 {
        refusal_parts.push(format!(
            "own contract failed (visible: {} failed, sealed: {} failed)",
            own_visible_failed, own_sealed_failed
        ));
    }
    if let Some(d) = probe_died
        && d > 0
    {
        if let Some(pe) = probe_err {
            refusal_parts.push(format!("HTTP hostile probe error: {pe}"));
        } else {
            refusal_parts.push(format!(
                "HTTP hostile probe failed: {d} hostile call(s) crashed, hung, or returned HTTP 5xx"
            ));
        }
    }
    if let Some(ui_err) = ui_audit_failure {
        refusal_parts.push(ui_err);
    }

    let accepted = refusal_parts.is_empty();
    let refusal_reason = if accepted {
        None
    } else {
        Some(refusal_parts.join(" | "))
    };

    let verified_at = now_rfc3339_utc();
    let report = MilestoneVerificationReport {
        milestone_id: id.to_string(),
        verified_at: verified_at.clone(),
        own_visible_passed,
        own_visible_failed,
        own_sealed_passed,
        own_sealed_failed,
        own_failures,
        prior_guards,
        probe_planned,
        probe_ran,
        probe_died,
        probe_failures,
        accepted,
        refusal_reason,
    };

    // 6. Seal guard on acceptance, or record NotAccepted.
    if accepted {
        let uat_bytes = std::fs::read(&uat_path)?;
        let digest = blake3::hash(&uat_bytes).to_hex().to_string();
        let guard_rel = milestone_guard_rel_path(id);
        atomic_write_bytes(&project_dir.join(&guard_rel), &uat_bytes)?;
        let m = &mut rec.milestones[target_idx];
        m.status = MilestoneStatus::Accepted;
        m.guard_hash = Some(digest);
        m.accepted_at = Some(verified_at);
        m.last_verification = Some(report.clone());
    } else {
        let m = &mut rec.milestones[target_idx];
        if m.status != MilestoneStatus::Accepted {
            m.status = MilestoneStatus::NotAccepted;
        }
        m.last_verification = Some(report.clone());
    }

    rec.updated_at = now_rfc3339_utc();
    let ver_path = project_meta_dir(project_dir)
        .join("verifications")
        .join(format!("{id}.json"));
    atomic_write_bytes(&ver_path, serde_json::to_string_pretty(&report)?.as_bytes())?;
    save_project(project_dir, &rec)?;
    Ok(report)
}

/// Returns the next milestone ready to work on (status Pending/NotAccepted with all dependencies Accepted).
pub fn next_ready_milestone(rec: &ProjectRecord) -> Option<&MilestoneRecord> {
    let accepted: HashSet<&str> = rec
        .milestones
        .iter()
        .filter(|m| m.status == MilestoneStatus::Accepted)
        .map(|m| m.id.as_str())
        .collect();
    rec.milestones.iter().find(|m| {
        matches!(
            m.status,
            MilestoneStatus::Pending | MilestoneStatus::Active | MilestoneStatus::NotAccepted
        ) && m.depends_on.iter().all(|d| accepted.contains(d.as_str()))
    })
}

/// Scans `workspace` for subdirectories (or the workspace itself) containing `.takt/project/project.json`.
pub fn scan_workspace_projects(workspace: &Path) -> Vec<(PathBuf, ProjectRecord)> {
    let mut out = Vec::new();
    if let Ok(rec) = load_project(workspace) {
        out.push((workspace.to_path_buf(), rec));
    }
    if let Ok(rd) = std::fs::read_dir(workspace) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.'))
                && let Ok(rec) = load_project(&p)
            {
                out.push((p, rec));
            }
        }
    }
    out.sort_by(|a, b| b.1.updated_at.cmp(&a.1.updated_at));
    out
}

// ---------------------------------------------------------------------------
// LLM Milestone Planner (`takt project plan`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct PlannedMilestoneSpec {
    pub id: String,
    pub title: String,
    pub goal: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MilestonePlanPayload {
    #[serde(default)]
    pub architecture_md: Option<String>,
    pub milestones: Vec<PlannedMilestoneSpec>,
}

pub const PROJECT_PLAN_SYSTEM: &str = "\
TAKT-BUILD-ROLE: project_plan
You are a senior software architect decomposing a complex software specification into vertical, \
independently testable milestones (`M1`, `M2`, ...).
Each milestone MUST deliver a working end-to-end vertical slice (data persistence + API/CLI + tests) \
whose contract can be permanently locked as a regression guard for all later milestones.

CRITICAL QUALITY RULES:
1. DOMAIN FIDELITY: Preserve ALL iconic mechanics, game modes, domain workflows, and language of the user's request. \
   Never reduce a rich interactive app (e.g., TV quiz Slagalica with its iconic rounds: Slagalica letters, Moj broj, \
   Skocko, Spojnice, Ko zna zna, Asocijacije; or Kanban / CRM / Spreadsheet / Game) into a bare generic CRUD stub.
2. AUTOMATIC STARTER SEED DATA: Explicitly require in `architecture_md` and the core data milestone that the database \
   auto-seeds realistic, rich starter content on startup whenever tables are empty (questions, puzzles, game rounds, \
   sample records — in the user's language) so opening the Live App works immediately with zero empty screens.
3. COMPLETE PLAYABLE INTERACTIVE UI: When the app is a web application, dedicate a clear frontend milestone (and wire \
   real screens in `architecture_md`) specifying concrete playable controls (buttons, inputs, game boards, timers, \
   scoreboards, forms, tabs) connected to the real backend APIs — NEVER a hollow `<div id=\"app\"></div>` placeholder.

Return ONLY a single JSON object (no surrounding markdown prose, and do NOT put triple-backtick code fences inside the `architecture_md` string):
{
  \"architecture_md\": \"Markdown document with stack, file layout, database schema, auto-seeded starter data, exact API routes, interactive UI screens, and invariants\",
  \"milestones\": [
    { \"id\": \"M1\", \"title\": \"...\", \"goal\": \"...\", \"depends_on\": [] },
    { \"id\": \"M2\", \"title\": \"...\", \"goal\": \"...\", \"depends_on\": [\"M1\"] }
  ]
}
Keep 3 to 6 milestones. Milestone IDs must be M1, M2, ... in dependency order.";

fn extract_plan_value(raw: &str) -> Result<serde_json::Value> {
    if let Ok(v) = extract_json_object(raw) {
        return Ok(v);
    }
    // Fallback when `architecture_md` embeds triple-backtick code fences inside a JSON string:
    // slice from the first `{` to the last `}` and verify it parses cleanly as a JSON object.
    if let (Some(start), Some(end)) = (raw.find('{'), raw.rfind('}'))
        && start < end
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw[start..=end])
        && v.is_object()
    {
        return Ok(v);
    }
    extract_json_object(raw).map_err(|e| anyhow::anyhow!("{e}"))
}

pub fn parse_milestone_plan_json(raw: &str) -> Result<MilestonePlanPayload> {
    let val = extract_plan_value(raw)?;
    let payload: MilestonePlanPayload = serde_json::from_value(val)
        .with_context(|| "failed to parse milestone plan JSON")?;
    if payload.milestones.is_empty() {
        bail!("milestone plan contained 0 milestones");
    }
    let mut seen = HashSet::new();
    for m in &payload.milestones {
        if !is_valid_milestone_id(&m.id) {
            bail!("invalid planned milestone id `{}`", m.id);
        }
        if !seen.insert(m.id.clone()) {
            bail!("duplicate planned milestone id `{}`", m.id);
        }
        for dep in &m.depends_on {
            if !seen.contains(dep) {
                bail!(
                    "planned milestone `{}` depends on `{dep}` which is not earlier in the plan",
                    m.id
                );
            }
        }
    }
    Ok(payload)
}

/// Uses the configured analyst model gear to decompose `project.goal` into `ARCHITECTURE.md` + `M1..MN`.
pub async fn plan_project_with_llm(
    project_dir: &Path,
    cfg: &TaktConfig,
) -> Result<ProjectRecord> {
    plan_project_with_llm_and_capabilities(
        project_dir,
        cfg,
        &crate::capabilities::CapabilitySelection::default(),
        &|_| {},
    )
    .await
}

/// Plans `ARCHITECTURE.md` + `M1..MN` with inline on-demand Skills and live Connector tool-calling.
pub async fn plan_project_with_llm_and_capabilities(
    project_dir: &Path,
    cfg: &TaktConfig,
    selection: &crate::capabilities::CapabilitySelection,
    on_log: &(dyn Fn(crate::llm_builder::LiveLogEvent) + Send + Sync),
) -> Result<ProjectRecord> {
    validate_sovereign_and_gears(cfg).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let mut rec = load_project(project_dir)?;
    if !rec.milestones.is_empty() {
        bail!(
            "project `{}` already has {} milestone(s); refusing to overwrite existing milestones",
            rec.name,
            rec.milestones.len()
        );
    }

    let resolved = crate::capabilities::resolve_capabilities(
        Some(project_dir),
        &rec.goal,
        Some(rec.stack.as_str()),
        selection,
    );
    if !resolved.is_empty() {
        on_log(crate::llm_builder::LiveLogEvent::new(
            "skills",
            format!("Inline planner context: {}", resolved.summary_line()),
            None,
        ));
    }
    let skills_sec = crate::capabilities::format_skills_prompt_section(&resolved);
    let conns_sec = crate::capabilities::format_connectors_prompt_section(&resolved);

    let gear = crate::runner::gear_name_to_enum(&cfg.build.analyst).unwrap_or(Gear::G1Local);
    let router = GearboxRouter::new(cfg.clone());
    let user_msg = format!(
        "Project name: {}\nStack profile: {} ({})\n\nSpecification:\n{}\n{}{}",
        rec.name,
        rec.stack.as_str(),
        rec.stack.description(),
        rec.goal,
        skills_sec,
        conns_sec
    );
    let mut messages = vec![
        ChatMessage::system(PROJECT_PLAN_SYSTEM),
        ChatMessage::user(user_msg),
    ];
    let mut last_err = String::new();
    let mut parsed_plan = None;
    for attempt in 0..2 {
        let resp = crate::llm_builder::send_with_inline_connectors(
            &router,
            gear,
            &messages,
            4096,
            0.2,
            &resolved,
            project_dir,
            cfg.general.sovereign,
            None,
            on_log,
        )
        .await?;
        match parse_milestone_plan_json(&resp.content) {
            Ok(p) => {
                parsed_plan = Some(p);
                break;
            }
            Err(e) => {
                last_err = e.to_string();
                if attempt == 0 {
                    append_correction(&mut messages, "project_plan", &resp.content, &last_err);
                }
            }
        }
    }
    let payload = parsed_plan.ok_or_else(|| anyhow::anyhow!("{last_err}"))?;

    if let Some(arch) = payload.architecture_md
        && !arch.trim().is_empty()
    {
        atomic_write_bytes(&project_dir.join(&rec.architecture_doc), arch.as_bytes())?;
    }

    for pm in payload.milestones {
        rec.milestones.push(MilestoneRecord {
            id: pm.id,
            title: pm.title.trim().to_string(),
            goal: pm.goal.trim().to_string(),
            depends_on: pm.depends_on,
            uat_file: None,
            status: MilestoneStatus::Pending,
            guard_hash: None,
            accepted_at: None,
            last_verification: None,
        });
    }
    rec.updated_at = now_rfc3339_utc();
    save_project(project_dir, &rec)?;
    Ok(rec)
}

// ---------------------------------------------------------------------------
// Human-readable formatting & Markdown report
// ---------------------------------------------------------------------------

pub fn format_project_status_plain(rec: &ProjectRecord) -> String {
    let accepted = rec
        .milestones
        .iter()
        .filter(|m| m.status == MilestoneStatus::Accepted)
        .count();
    let total = rec.milestones.len();
    let mut out = String::new();
    out.push_str(&format!(
        "Project: {} ({})\nStack: {}\nProgress: {}/{} milestones accepted & locked\n",
        rec.name,
        rec.id,
        rec.stack.as_str(),
        accepted,
        total
    ));
    if rec.milestones.is_empty() {
        out.push_str("  (no milestones defined yet — run `takt project plan` or `takt project add-milestone`)\n");
        return out;
    }
    for m in &rec.milestones {
        let lock = if m.guard_hash.is_some() {
            " [GUARD LOCKED]"
        } else {
            ""
        };
        let deps = if m.depends_on.is_empty() {
            String::new()
        } else {
            format!(" (after {})", m.depends_on.join(", "))
        };
        out.push_str(&format!(
            "  - {} [{}]{}{} — {}\n",
            m.id,
            m.status.as_str().to_uppercase(),
            lock,
            deps,
            m.title
        ));
        if let Some(ref v) = m.last_verification {
            let probe_txt = match (v.probe_ran, v.probe_died) {
                (Some(r), Some(d)) => format!(", probe {d}/{r} died"),
                _ => String::new(),
            };
            let guards_ok = v.prior_guards.iter().filter(|g| g.ok).count();
            let guards_txt = if v.prior_guards.is_empty() {
                String::new()
            } else {
                format!(", prior guards {guards_ok}/{}", v.prior_guards.len())
            };
            out.push_str(&format!(
                "      visible {}/{}, sealed {}/{}{}{}\n",
                v.own_visible_passed,
                v.own_visible_passed + v.own_visible_failed,
                v.own_sealed_passed,
                v.own_sealed_passed + v.own_sealed_failed,
                guards_txt,
                probe_txt
            ));
            if let Some(ref why) = v.refusal_reason {
                out.push_str(&format!("      refused: {why}\n"));
            }
        }
    }
    out
}

pub fn render_project_report_md(rec: &ProjectRecord) -> String {
    let accepted = rec
        .milestones
        .iter()
        .filter(|m| m.status == MilestoneStatus::Accepted)
        .count();
    let mut md = String::new();
    md.push_str(&format!("# TAKT Project Report — {}\n\n", rec.name));
    md.push_str(&format!("- **Project ID:** `{}`\n", rec.id));
    md.push_str(&format!("- **Stack:** `{}`\n", rec.stack.as_str()));
    md.push_str(&format!(
        "- **Milestones accepted & locked:** {accepted}/{}\n",
        rec.milestones.len()
    ));
    md.push_str(&format!("- **Updated:** {}\n\n", rec.updated_at));
    md.push_str("## Goal\n\n");
    md.push_str(&rec.goal);
    md.push_str("\n\n## Milestones\n\n");
    md.push_str("| ID | Title | Status | Guard Lock | Dependencies |\n");
    md.push_str("|---|---|---|---|---|\n");
    for m in &rec.milestones {
        let lock = m
            .guard_hash
            .as_deref()
            .map(|h| format!("`{}...`", &h[..12.min(h.len())]))
            .unwrap_or_else(|| "—".into());
        let deps = if m.depends_on.is_empty() {
            "—".into()
        } else {
            m.depends_on.join(", ")
        };
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            m.id,
            m.title.replace('|', "/"),
            m.status.as_str(),
            lock,
            deps
        ));
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_milestone_plan_and_rejects_forward_dependencies() {
        let raw = r##"
Here is the plan:
```json
{
  "architecture_md": "# Mini-Linear\nSQLite + HTTP",
  "milestones": [
    { "id": "M1", "title": "Core API", "goal": "Create and persist issues", "depends_on": [] },
    { "id": "M2", "title": "Auth", "goal": "Team login and scoping", "depends_on": ["M1"] }
  ]
}
```
"##;
        let parsed = parse_milestone_plan_json(raw).unwrap();
        assert_eq!(parsed.milestones.len(), 2);
        assert_eq!(parsed.milestones[1].depends_on, vec!["M1"]);

        let bad = r#"{"milestones":[{"id":"M1","title":"A","goal":"B","depends_on":["M2"]},{"id":"M2","title":"C","goal":"D","depends_on":[]}]}"#;
        assert!(parse_milestone_plan_json(bad).is_err());

        // Real local LLMs often embed markdown code fences inside `architecture_md` strings:
        let nested = "```json\n{\"architecture_md\":\"# App\\n```sql\\nCREATE TABLE t(id INT);\\n```\",\"milestones\":[{\"id\":\"M1\",\"title\":\"Core\",\"goal\":\"CRUD\",\"depends_on\":[]}]}\n```";
        let ok_nested = parse_milestone_plan_json(nested).unwrap();
        assert_eq!(ok_nested.milestones.len(), 1);
    }
}
