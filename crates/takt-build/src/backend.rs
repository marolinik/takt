//! Pluggable `BuilderBackend` for `takt project run` (TAKT v2 Phase 3).
//!
//! Decouples *who writes the code* from *who verifies and seals the contract*:
//! - Built-in TAKT inner loop (`takt-engine`), OR
//! - Any external coding CLI agent (`claude`, `codex`, `aider`, custom local agent wrapper)
//!
//! **Law L8-Backend (Shadow & Sealed Isolation):**
//! 1. The builder runs inside a clean shadow staging copy of the project that NEVER contains
//!    `.takt/project/guards/` or any sealed acceptance cases (`sealed: true`).
//! 2. The builder receives ONLY `ARCHITECTURE.md`, the milestone's visible-only contract
//!    (`visible.uat.json`), and safe failure feedback (never sealed test inputs or assertions).
//! 3. Any edits the builder attempts under `.takt/` are stripped and blocked before syncing
//!    changed source files back to the real project directory.
//! 4. Acceptance is decided solely by `verify_milestone` (BLAKE3 guard integrity + all locked
//!    prior guards + own visible & sealed contract + HTTP hostile probe).

use crate::project::{
    MilestoneRecord, MilestoneVerificationReport, load_project, next_ready_milestone,
    verify_milestone,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use takt_uat::{SetFilter, UatDocV2, format_show_v2, load_and_validate_v2};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct MilestoneBuildInput {
    pub staging_dir: PathBuf,
    pub milestone: MilestoneRecord,
    pub architecture_md: String,
    pub visible_uat_path: PathBuf,
    pub task_file_path: PathBuf,
    pub attempt: usize,
    pub feedback: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuilderAttemptResult {
    pub backend_name: String,
    pub attempt: usize,
    pub exit_code: i32,
    pub changed_files: Vec<String>,
    pub tamper_blocked: Vec<String>,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub duration_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MilestoneRunSummary {
    pub milestone_id: String,
    pub backend: String,
    pub attempts: Vec<BuilderAttemptResult>,
    pub final_verification: Option<MilestoneVerificationReport>,
    pub accepted: bool,
}

pub trait BuilderBackend: Send + Sync {
    fn name(&self) -> &str;

    fn execute_milestone<'a>(
        &'a self,
        input: &'a MilestoneBuildInput,
    ) -> Pin<Box<dyn Future<Output = Result<BuilderAttemptResult>> + Send + 'a>>;
}

/// Runs an external coding CLI command inside TAKT's isolated staging workspace.
///
/// The command receives:
/// - Working directory: isolated staging copy (`TAKT_WORKSPACE`) with NO `.takt/` directory
/// - `TAKT_TASK_FILE`: path to generated `TASK.md` (outside workspace, read-only instructions)
/// - `TAKT_VISIBLE_UAT`: path to stripped visible-only `takt-uat/2` JSON (outside workspace)
/// - `TAKT_MILESTONE_ID`, `TAKT_MILESTONE_TITLE`, `TAKT_MILESTONE_GOAL`, `TAKT_ATTEMPT`
#[derive(Debug, Clone)]
pub struct ExternalCommandBackend {
    pub label: String,
    pub command_line: String,
    pub timeout_s: u64,
}

impl ExternalCommandBackend {
    pub fn new(command_line: impl Into<String>, timeout_s: u64) -> Self {
        Self {
            label: "external-command".into(),
            command_line: command_line.into(),
            timeout_s: timeout_s.max(5),
        }
    }
}

fn tail_chars(s: &str, max: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max {
        s.to_string()
    } else {
        chars[chars.len() - max..].iter().collect()
    }
}

fn kill_child_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        let pid = child.id();
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

impl BuilderBackend for ExternalCommandBackend {
    fn name(&self) -> &str {
        &self.label
    }

    fn execute_milestone<'a>(
        &'a self,
        input: &'a MilestoneBuildInput,
    ) -> Pin<Box<dyn Future<Output = Result<BuilderAttemptResult>> + Send + 'a>> {
        let cmd_str = self.command_line.clone();
        let label = self.label.clone();
        let timeout_s = self.timeout_s;
        let staging_dir = input.staging_dir.clone();
        let task_file = input.task_file_path.clone();
        let visible_uat = input.visible_uat_path.clone();
        let milestone_id = input.milestone.id.clone();
        let milestone_title = input.milestone.title.clone();
        let milestone_goal = input.milestone.goal.clone();
        let attempt = input.attempt;

        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let t0 = Instant::now();
                #[cfg(windows)]
                let mut cmd = {
                    use std::os::windows::process::CommandExt;
                    let mut c = Command::new("cmd");
                    c.arg("/C").raw_arg(&cmd_str);
                    c
                };
                #[cfg(not(windows))]
                let mut cmd = {
                    let mut c = Command::new("sh");
                    c.args(["-c", &cmd_str]);
                    c
                };
                cmd.current_dir(&staging_dir)
                    .env("TAKT_WORKSPACE", &staging_dir)
                    .env("TAKT_TASK_FILE", &task_file)
                    .env("TAKT_VISIBLE_UAT", &visible_uat)
                    .env("TAKT_MILESTONE_ID", &milestone_id)
                    .env("TAKT_MILESTONE_TITLE", &milestone_title)
                    .env("TAKT_MILESTONE_GOAL", &milestone_goal)
                    .env("TAKT_ATTEMPT", attempt.to_string())
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());

                let mut child = cmd
                    .spawn()
                    .with_context(|| format!("failed to spawn builder command `{cmd_str}`"))?;
                let mut stdout_pipe = child.stdout.take();
                let mut stderr_pipe = child.stderr.take();
                let out_h = std::thread::spawn(move || {
                    let mut s = String::new();
                    if let Some(ref mut p) = stdout_pipe {
                        let _ = std::io::Read::read_to_string(p, &mut s);
                    }
                    s
                });
                let err_h = std::thread::spawn(move || {
                    let mut s = String::new();
                    if let Some(ref mut p) = stderr_pipe {
                        let _ = std::io::Read::read_to_string(p, &mut s);
                    }
                    s
                });

                let deadline = Instant::now() + Duration::from_secs(timeout_s);
                let exit_code = loop {
                    match child.try_wait()? {
                        Some(st) => break st.code().unwrap_or(-1),
                        None if Instant::now() >= deadline => {
                            kill_child_tree(&mut child);
                            break -124;
                        }
                        None => std::thread::sleep(Duration::from_millis(25)),
                    }
                };
                let stdout = out_h.join().unwrap_or_default();
                let stderr = err_h.join().unwrap_or_default();

                Ok(BuilderAttemptResult {
                    backend_name: label,
                    attempt,
                    exit_code,
                    changed_files: Vec::new(),
                    tamper_blocked: Vec::new(),
                    stdout_tail: tail_chars(&stdout, 1500),
                    stderr_tail: tail_chars(&stderr, 1500),
                    duration_ms: t0.elapsed().as_millis(),
                })
            })
            .await?
        })
    }
}

fn is_excluded_sync_component(rel: &Path) -> bool {
    rel.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        matches!(
            s.as_ref(),
            ".takt" | ".git" | "target" | "node_modules" | "__pycache__" | ".venv"
        )
    })
}

/// Copies all non-excluded project files into `dst_staging` (explicitly omitting `.takt/`!).
fn copy_workspace_to_staging(src_project: &Path, dst_staging: &Path) -> Result<()> {
    for entry in WalkDir::new(src_project).min_depth(1) {
        let entry = entry?;
        let rel = entry.path().strip_prefix(src_project)?;
        if is_excluded_sync_component(rel) {
            continue;
        }
        let target = dst_staging.join(rel);
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Syncs builder edits from `src_staging` back to `dst_project`.
/// Enforces **Law L8-Backend**: anything under `.takt/` or `.git/` is NEVER copied back and is
/// recorded in `tamper_blocked`.
fn sync_staging_back_safely(
    src_staging: &Path,
    dst_project: &Path,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut changed = Vec::new();
    let mut tamper_blocked = Vec::new();
    let mut staged_files = BTreeSet::new();

    for entry in WalkDir::new(src_staging).min_depth(1) {
        let entry = entry?;
        let rel = entry.path().strip_prefix(src_staging)?;
        let rel_norm = rel.to_string_lossy().replace('\\', "/");

        if rel_norm == ".takt"
            || rel_norm.starts_with(".takt/")
            || rel_norm == ".git"
            || rel_norm.starts_with(".git/")
        {
            if entry.file_type().is_file() {
                tamper_blocked.push(rel_norm);
            }
            continue;
        }
        if is_excluded_sync_component(rel) {
            continue;
        }
        if entry.file_type().is_file() {
            staged_files.insert(rel_norm.clone());
            let dst = dst_project.join(rel);
            let new_bytes = std::fs::read(entry.path())?;
            let unchanged = std::fs::read(&dst)
                .map(|old| old == new_bytes)
                .unwrap_or(false);
            if !unchanged {
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&dst, &new_bytes)?;
                changed.push(rel_norm);
            }
        }
    }

    // Remove deleted non-excluded source files cleanly
    let mut to_remove = Vec::new();
    for entry in WalkDir::new(dst_project).min_depth(1) {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry.path().strip_prefix(dst_project)?;
        if is_excluded_sync_component(rel) {
            continue;
        }
        let rel_norm = rel.to_string_lossy().replace('\\', "/");
        if !staged_files.contains(&rel_norm) {
            to_remove.push((entry.path().to_path_buf(), rel_norm));
        }
    }
    for (p, rel_norm) in to_remove {
        let _ = std::fs::remove_file(p);
        changed.push(format!("(deleted) {rel_norm}"));
    }

    Ok((changed, tamper_blocked))
}

/// Strips all `sealed: true` cases from a `takt-uat/2` document so a builder can NEVER inspect
/// hidden verification cases.
pub fn strip_sealed_v2(doc: &UatDocV2) -> UatDocV2 {
    let mut visible = doc.clone();
    visible.cases.retain(|c| !c.sealed);
    visible
}

/// Builds a strictly safe feedback summary for the next repair attempt.
/// Never leaks sealed test payloads, assertions, or expected values!
pub fn format_safe_repair_feedback(report: &MilestoneVerificationReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Previous verification for milestone {} was NOT ACCEPTED.\n",
        report.milestone_id
    ));
    if let Some(ref why) = report.refusal_reason {
        out.push_str(&format!("Summary: {why}\n"));
    }
    for g in &report.prior_guards {
        if !g.ok {
            out.push_str(&format!(
                "- REGRESSION in locked prior milestone {}: {} failed case(s). Restore compatibility without breaking earlier features.\n",
                g.milestone_id, g.failed
            ));
            for vf in &g.visible_failures {
                out.push_str(&format!("  * {vf}\n"));
            }
        }
    }
    for f in &report.own_failures {
        if f.starts_with("[visible]") {
            out.push_str(&format!("- {f}\n"));
        }
    }
    if report.own_sealed_failed > 0 {
        out.push_str(&format!(
            "- {} hidden acceptance check(s) for this milestone failed. Re-check persistence, edge cases, auth/error handling, and all criteria in ARCHITECTURE.md.\n",
            report.own_sealed_failed
        ));
    }
    if let Some(died) = report.probe_died
        && died > 0
    {
        out.push_str(&format!(
            "- HTTP Hostile Probe found {died} call(s) that crashed, timed out (>5s), or returned HTTP 5xx. Validate all inputs and return orderly 4xx responses.\n"
        ));
        for pf in &report.probe_failures {
            out.push_str(&format!("  * {pf}\n"));
        }
    }
    out
}

/// Runs a single milestone through `backend` → safe sync → `verify_milestone` with up to `max_attempts`.
pub async fn run_project_milestone(
    project_dir: &Path,
    milestone_id: &str,
    backend: &dyn BuilderBackend,
    max_attempts: usize,
    run_probe: bool,
) -> Result<MilestoneRunSummary> {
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
        .ok_or_else(|| anyhow::anyhow!("milestone `{milestone_id}` has no takt-uat/2 contract"))?;
    let full_doc = load_and_validate_v2(&project_dir.join(uat_rel), true)
        .map_err(|p| anyhow::anyhow!("invalid takt-uat/2 contract:\n{}", p.join("\n")))?;
    let visible_doc = strip_sealed_v2(&full_doc);
    let visible_plain = format_show_v2(&visible_doc, SetFilter::Visible);

    let arch_md =
        std::fs::read_to_string(project_dir.join(&rec.architecture_doc)).unwrap_or_default();

    let mut attempts = Vec::new();
    let mut feedback: Option<String> = None;
    let mut final_verification: Option<MilestoneVerificationReport> = None;
    let max_tries = max_attempts.max(1);

    for attempt in 1..=max_tries {
        let sandbox_root = tempfile::Builder::new().prefix("takt-builder-").tempdir()?;
        let staging_dir = sandbox_root.path().join("workspace");
        let meta_dir = sandbox_root.path().join("brief");
        std::fs::create_dir_all(&staging_dir)?;
        std::fs::create_dir_all(&meta_dir)?;

        copy_workspace_to_staging(project_dir, &staging_dir)?;

        let visible_uat_path = meta_dir.join("visible.uat.json");
        std::fs::write(
            &visible_uat_path,
            serde_json::to_string_pretty(&visible_doc)?,
        )?;

        let mut task_md = format!(
            "# TAKT Milestone Brief — {} ({})\n\n\
             ## Milestone Goal\n{}\n\n\
             ## Architecture Contract\n{}\n\n\
             ## Visible Acceptance Checks\n{}\n",
            milestone.id, milestone.title, milestone.goal, arch_md, visible_plain
        );
        if let Some(ref fb) = feedback {
            task_md.push_str("\n## Repair Feedback From Previous Verification\n");
            task_md.push_str(fb);
        }
        let task_file_path = meta_dir.join("TASK.md");
        std::fs::write(&task_file_path, &task_md)?;

        let input = MilestoneBuildInput {
            staging_dir: staging_dir.clone(),
            milestone: milestone.clone(),
            architecture_md: arch_md.clone(),
            visible_uat_path,
            task_file_path,
            attempt,
            feedback: feedback.clone(),
        };

        let mut attempt_res = backend.execute_milestone(&input).await?;
        let (changed, tamper_blocked) = sync_staging_back_safely(&staging_dir, project_dir)?;
        attempt_res.changed_files = changed;
        attempt_res.tamper_blocked = tamper_blocked;
        attempts.push(attempt_res);

        let ver = verify_milestone(project_dir, milestone_id, run_probe)?;
        let ok = ver.accepted;
        if !ok {
            feedback = Some(format_safe_repair_feedback(&ver));
        }
        final_verification = Some(ver);
        if ok {
            return Ok(MilestoneRunSummary {
                milestone_id: milestone_id.to_string(),
                backend: backend.name().to_string(),
                attempts,
                final_verification,
                accepted: true,
            });
        }
    }

    Ok(MilestoneRunSummary {
        milestone_id: milestone_id.to_string(),
        backend: backend.name().to_string(),
        attempts,
        final_verification,
        accepted: false,
    })
}

/// Runs all ready pending milestones in dependency order until all are accepted or one fails.
pub async fn run_project_all(
    project_dir: &Path,
    backend: &dyn BuilderBackend,
    max_attempts: usize,
    run_probe: bool,
) -> Result<Vec<MilestoneRunSummary>> {
    let mut results = Vec::new();
    loop {
        let rec = load_project(project_dir)?;
        let Some(next) = next_ready_milestone(&rec).cloned() else {
            break;
        };
        if next.uat_file.is_none() {
            bail!(
                "milestone `{}` is ready but has no takt-uat/2 contract attached (use `takt project attach-uat`)",
                next.id
            );
        }
        let summary =
            run_project_milestone(project_dir, &next.id, backend, max_attempts, run_probe).await?;
        let ok = summary.accepted;
        results.push(summary);
        if !ok {
            break;
        }
    }
    Ok(results)
}
